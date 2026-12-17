package hostagent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"sort"
	"strings"
	"sync/atomic"
	"time"
)

const nftTable = "donghuang_host"
const nftOwner = "Donghuang host agent v1"

var errInvalidBlockExpiry = errors.New("封禁有效期无效")

type CommandRunner interface {
	Run(context.Context, []string, string) ([]byte, error)
}
type NFTRunner struct{ Path string }
type nftStarting struct{}

func nftTimeout(ctx context.Context) time.Duration {
	if ctx.Value(nftStarting{}) == true {
		return 20 * time.Second
	}
	return 5 * time.Second
}

type boundedOutput struct{ bytes.Buffer }

func (b *boundedOutput) Write(p []byte) (int, error) {
	if b.Len()+len(p) > 1<<20 {
		return 0, errors.New("command output exceeds limit")
	}
	return b.Buffer.Write(p)
}
func (r NFTRunner) Run(ctx context.Context, args []string, input string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, nftTimeout(ctx))
	defer cancel()
	cmd := exec.CommandContext(ctx, r.Path, args...)
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	cmd.Stdin = strings.NewReader(input)
	var out, stderr boundedOutput
	cmd.Stdout = &out
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("nftables operation interrupted: %w", ctx.Err())
		}
		return nil, fmt.Errorf("nftables operation failed: %w (%s)", err, strings.TrimSpace(stderr.String()))
	}
	return out.Bytes(), nil
}

// Only an explicit parser/feature rejection justifies testing a compatibility
// variant. A timeout, cancellation or local resource failure says nothing about
// which kernel features are available.
func nftFeatureRejected(ctx context.Context, err error) bool {
	if err == nil || ctx.Err() != nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() < 0 {
		return false
	}
	s := strings.ToLower(err.Error())
	return strings.Contains(s, "syntax error, unexpected") || strings.Contains(s, "operation not supported") || strings.Contains(s, "feature not supported")
}

type Firewall struct {
	PortRestrictions map[string]PortRestriction
	Config           Config
	Runner           CommandRunner
	ManualBlocks     map[string]time.Time
}

// Block sets count the packets each blocked source keeps sending, which is
// the only direct evidence that a block did anything. Per-element counters
// need nftables 0.9.5 and Linux 5.7; on an older host the first preflight
// fails, this is set, and the sets are declared without them.
var plainBlockSets atomic.Bool

// The outbound watch remembers which internal address and port were already
// reported in a set the packet path adds to. Where the kernel or nft cannot
// do that, the preflight fails, this is set, and the watch is left out.
var noEgressWatch atomic.Bool

func setCounter() string {
	if plainBlockSets.Load() {
		return ""
	}
	return " counter;"
}

// Rules only add an independent input hook. Other firewall tables and their
// default policies remain authoritative. Logged new connections are rate-limited.
func (f *Firewall) Rules(replace bool) string {
	var b strings.Builder
	if replace {
		fmt.Fprintf(&b, "delete table inet %s\n", nftTable)
	}
	fmt.Fprintf(&b, "table inet %s {\n comment \"%s\"\n", nftTable, nftOwner)
	counter := setCounter()
	writeProbeMeters(&b)
	fmt.Fprintf(&b, " set blocked_v4 { type ipv4_addr; flags timeout;%s timeout 10m; size 4096; }\n set blocked_v6 { type ipv6_addr; flags timeout;%s timeout 10m; size 4096; }\n", counter, counter)
	if len(f.ManualBlocks) > 0 {
		fmt.Fprintf(&b, " set manual_v4 { type ipv4_addr; flags timeout;%s size 1024; }\n set manual_v6 { type ipv6_addr; flags timeout;%s size 1024; }\n", counter, counter)
	}
	policies := permittedPortRestrictions(f.Config, f.PortRestrictions, time.Now())
	policyIDs := []string{}
	for id := range policies {
		policyIDs = append(policyIDs, id)
	}
	sort.Strings(policyIDs)
	for _, id := range policyIDs {
		b.WriteString(portSetLine(policies[id], time.Now()))
	}
	writeChain := func(name, hook, device string) {
		fmt.Fprintf(&b, " chain %s { type filter hook %s priority -5; policy accept;\n", name, hook)
		if device != "" {
			fmt.Fprintf(&b, "  %s return\n", device)
		}
		for _, raw := range f.Config.ManagementAllowlist {
			p, err := netip.ParsePrefix(raw)
			if err != nil {
				continue
			}
			family := "ip6"
			if p.Addr().Is4() {
				family = "ip"
			}
			// A management address is never blocked, but it is still seen: the
			// machine-speed exercise showed a scan from the administrator's own
			// address (which is the allowlist) went unrecorded — and would be
			// just as invisible from anyone who had taken that machine over.
			fmt.Fprintf(&b, "  %s saddr %s ct state new meta l4proto tcp jump probe_tcp\n  %s saddr %s ct state new meta l4proto udp jump probe_udp\n", family, p.String(), family, p.String())
			// Protection must not depend on conntrack state or log sampling:
			// established management traffic must also bypass port restrictions.
			fmt.Fprintf(&b, "  %s saddr %s return\n", family, p.String())
		}
		if f.Config.Mode == "enforce" {
			b.WriteString("  ip saddr @blocked_v4 counter drop\n  ip6 saddr @blocked_v6 counter drop\n")
		}
		if len(f.ManualBlocks) > 0 {
			b.WriteString("  ip saddr @manual_v4 counter drop\n  ip6 saddr @manual_v6 counter drop\n")
		}
		if hook == "input" {
			for _, id := range policyIDs {
				p := policies[id]
				set := "pr_" + p.ID
				v4, v6 := []string{}, []string{}
				for _, raw := range p.AllowedSources {
					prefix, _ := netip.ParsePrefix(raw)
					if prefix.Addr().Is4() {
						v4 = append(v4, raw)
					} else {
						v6 = append(v6, raw)
					}
				}
				if len(v4) > 0 {
					fmt.Fprintf(&b, "  %s dport @%s ip saddr { %s } return\n", p.Protocol, set, strings.Join(v4, ", "))
				}
				if len(v6) > 0 {
					fmt.Fprintf(&b, "  %s dport @%s ip6 saddr { %s } return\n", p.Protocol, set, strings.Join(v6, ", "))
				}
				if p.Mode == portModeRate {
					// New connections only: established traffic is untouched.
					// One dynamic meter entry per source address, which expires
					// when that source goes idle.
					fmt.Fprintf(&b, "  %s dport @%s ct state new meter %s_v4 { ip saddr timeout 60s limit rate over %d/second burst %d packets } counter drop\n", p.Protocol, set, set, p.RatePerSecond, rateBurst(p.RatePerSecond))
					fmt.Fprintf(&b, "  %s dport @%s ct state new meter %s_v6 { ip6 saddr timeout 60s limit rate over %d/second burst %d packets } counter drop\n", p.Protocol, set, set, p.RatePerSecond, rateBurst(p.RatePerSecond))
				} else {
					fmt.Fprintf(&b, "  %s dport @%s counter drop\n", p.Protocol, set)
				}
			}
		}
		b.WriteString("  ct state new meta l4proto tcp jump probe_tcp\n  ct state new meta l4proto udp jump probe_udp\n  ip protocol icmp jump probe_icmp\n  ip6 nexthdr icmpv6 jump probe_icmp\n }\n")
	}
	writeChain("input", "input", "iifname \"lo\"")
	if f.Config.ForwardMonitor {
		writeChain("forward", "forward", "")
	}
	if !noEgressWatch.Load() {
		// 横向移动: the first connection this host opens to each internal
		// address on a management or database port is logged, once per ten
		// minutes. Nothing is dropped.
		fmt.Fprintf(&b, " set out_seen { type ipv4_addr . inet_service; flags dynamic,timeout; timeout 10m; size 4096; }\n")
		fmt.Fprintf(&b, " chain output { type filter hook output priority -5; policy accept;\n  oifname \"lo\" return\n  ct state new ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } tcp dport { %s } ip daddr . tcp dport != @out_seen limit rate 20/second burst 40 packets add @out_seen { ip daddr . tcp dport } log prefix \"DH-OUT \" flags skuid\n }\n", watchedPortList())
	}
	b.WriteString("}\n")
	return b.String()
}

// TCP is isolated from UDP/ICMP log floods. No TCP listening port is excluded:
// non-Web exposed services still produce network_probe/service_connect evidence.
// Limits suppress log copies only, never accept/drop the packet itself.
func writeProbeMeters(b *strings.Builder) {
	for _, p := range []struct {
		name                             string
		rate, burst, global, globalBurst int
	}{
		// Both TCP bursts must exceed the 32-port automatic blocking floor.
		{"tcp", 60, 40, 4, 40}, {"udp", 6, 3, 1, 5}, {"icmp", 2, 2, 1, 4},
	} {
		for _, suffix := range []string{"eligible", "source_pass", "source_suppressed", "emitted", "global_suppressed"} {
			fmt.Fprintf(b, " counter probe_%s_%s {}\n", p.name, suffix)
		}
		fmt.Fprintf(b, " chain probe_%s_emit {\n  limit rate %d/second burst %d packets counter name probe_%s_emitted log prefix \"DH-PROBE \" return\n  counter name probe_%s_global_suppressed\n }\n", p.name, p.global, p.globalBurst, p.name, p.name)
		fmt.Fprintf(b, " chain probe_%s {\n  counter name probe_%s_eligible\n", p.name, p.name)
		for _, family := range []struct{ nf, ip, suffix string }{{"ipv4", "ip", "v4"}, {"ipv6", "ip6", "v6"}} {
			fmt.Fprintf(b, "  meta nfproto %s meter probe_%s_%s size 4096 { %s saddr timeout 60s limit rate %d/minute burst %d packets } counter name probe_%s_source_pass goto probe_%s_emit\n", family.nf, p.name, family.suffix, family.ip, p.rate, p.burst, p.name, p.name)
		}
		fmt.Fprintf(b, "  counter name probe_%s_source_suppressed\n }\n", p.name)
	}
}

type nftDocument struct {
	NFTables []struct {
		Table *struct {
			Family  string `json:"family"`
			Name    string `json:"name"`
			Comment string `json:"comment"`
		} `json:"table"`
	} `json:"nftables"`
}

func (f *Firewall) ownsTable(ctx context.Context) (bool, error) {
	data, err := f.Runner.Run(ctx, []string{"-j", "list", "tables"}, "")
	if err != nil {
		return false, err
	}
	var tables nftDocument
	if err = json.Unmarshal(data, &tables); err != nil {
		return false, err
	}
	replace := false
	for _, item := range tables.NFTables {
		if item.Table != nil && item.Table.Family == "inet" && item.Table.Name == nftTable {
			replace = true
		}
	}
	if replace {
		data, err = f.Runner.Run(ctx, []string{"-j", "list", "table", "inet", nftTable}, "")
		if err != nil {
			return false, err
		}
		tables = nftDocument{}
		if err = json.Unmarshal(data, &tables); err != nil {
			return false, err
		}
		owned := false
		missingComment := false
		for _, item := range tables.NFTables {
			if item.Table != nil && item.Table.Name == nftTable && item.Table.Family == "inet" {
				owned = item.Table.Comment == nftOwner
				missingComment = item.Table.Comment == ""
			}
		}
		// Some distribution builds (including alinux nftables 1.0.4) omit
		// table comments in JSON even though the kernel retains them. Require
		// the exact table-level marker in nft's canonical text output; never
		// infer ownership from a chain, a rule comment or the table name alone.
		if !owned && missingComment {
			text, readErr := f.Runner.Run(ctx, []string{"list", "table", "inet", nftTable}, "")
			if readErr != nil {
				return false, readErr
			}
			owned = ownsTextTable(string(text))
		}
		if !owned {
			return false, errors.New("拒绝操作没有东皇钟标记的同名 nftables 表")
		}
	}
	return replace, nil
}

func ownsTextTable(text string) bool {
	lines := []string{}
	for _, line := range strings.Split(strings.TrimSpace(text), "\n") {
		if line = strings.TrimSpace(line); line != "" {
			lines = append(lines, line)
		}
	}
	return len(lines) >= 3 && lines[0] == "table inet "+nftTable+" {" &&
		strings.TrimSuffix(lines[1], ";") == "comment \""+nftOwner+"\"" && lines[len(lines)-1] == "}"
}

// Preflight and mutation are separate. Rules and all still-permitted blocks
// enter one nft batch so configuration saves do not silently release them.
func (f *Firewall) Prepare(ctx context.Context, blocks map[string]time.Time) (string, error) {
	if err := f.Config.Validate(); err != nil {
		return "", err
	}
	owned, err := f.ownsTable(ctx)
	if err != nil {
		return "", err
	}
	rules, err := f.compose(owned, blocks)
	if err != nil {
		return "", err
	}
	if rules != "" {
		if _, err = f.Runner.Run(ctx, []string{"--check", "-f", "-"}, rules); nftFeatureRejected(ctx, err) && f.Config.NetworkMonitor {
			// Perhaps only the counters or the outbound watch are unsupported:
			// give up the least that makes the rules load.
			plain, bare := plainBlockSets.Load(), noEgressWatch.Load()
			for _, without := range [][2]bool{{plain, true}, {true, bare}, {true, true}} {
				if without[0] == plain && without[1] == bare {
					continue
				}
				plainBlockSets.Store(without[0])
				noEgressWatch.Store(without[1])
				reduced, composeErr := f.compose(owned, blocks)
				if composeErr == nil {
					if _, reducedErr := f.Runner.Run(ctx, []string{"--check", "-f", "-"}, reduced); reducedErr == nil {
						return reduced, nil
					} else if !nftFeatureRejected(ctx, reducedErr) {
						err = reducedErr
						break
					}
				}
			}
			plainBlockSets.Store(plain)
			noEgressWatch.Store(bare)
		}
		if err != nil {
			return "", err
		}
	}
	return rules, nil
}

// compose builds the full rule batch: the table plus every still-permitted
// block, so a configuration save does not silently release them.
func (f *Firewall) compose(owned bool, blocks map[string]time.Time) (string, error) {
	rules := ""
	if f.Config.NetworkMonitor {
		rules = f.Rules(owned)
		keys := make([]string, 0, len(blocks))
		for ip := range blocks {
			keys = append(keys, ip)
		}
		sort.Strings(keys)
		for _, source := range keys {
			if !blocks[source].After(time.Now().Add(time.Second)) {
				continue
			}
			command, err := f.blockCommand(source, blocks[source])
			if err != nil {
				return "", err
			}
			rules += command
		}
		manualKeys := make([]string, 0, len(f.ManualBlocks))
		for ip := range f.ManualBlocks {
			manualKeys = append(manualKeys, ip)
		}
		sort.Strings(manualKeys)
		for _, source := range manualKeys {
			if !manualBlocked(f.ManualBlocks, source, time.Now().Add(time.Second)) {
				continue
			}
			command, err := f.elementCommand(source, f.ManualBlocks[source], "manual")
			if err != nil {
				return "", err
			}
			rules += command
		}
	} else if owned {
		rules = fmt.Sprintf("delete table inet %s\n", nftTable)
	}
	return rules, nil
}

// Dropped reads, per blocked source, how many packets the kernel has dropped
// since the element was added. counted is false when the sets carry no
// counters, in which case the map is empty and nothing can be said.
func (f *Firewall) Dropped(ctx context.Context) (dropped map[string]uint64, counted bool, err error) {
	dropped = map[string]uint64{}
	if plainBlockSets.Load() || !f.Config.NetworkMonitor {
		return dropped, false, nil
	}
	sets := []string{"blocked_v4", "blocked_v6"}
	if len(f.ManualBlocks) > 0 {
		sets = append(sets, "manual_v4", "manual_v6")
	}
	for _, name := range sets {
		data, runErr := f.Runner.Run(ctx, []string{"-j", "list", "set", "inet", nftTable, name}, "")
		if runErr != nil {
			return dropped, counted, runErr
		}
		var doc struct {
			NFTables []struct {
				Set *struct {
					Elem []json.RawMessage `json:"elem"`
				} `json:"set"`
			} `json:"nftables"`
		}
		if err = json.Unmarshal(data, &doc); err != nil {
			return dropped, counted, err
		}
		for _, item := range doc.NFTables {
			if item.Set == nil {
				continue
			}
			for _, raw := range item.Set.Elem {
				// An element with a timeout or counter is {"elem": {...}}; a
				// bare one is just its address.
				var entry struct {
					Elem struct {
						Val     string `json:"val"`
						Counter *struct {
							Packets uint64 `json:"packets"`
						} `json:"counter"`
					} `json:"elem"`
				}
				if json.Unmarshal(raw, &entry) != nil || entry.Elem.Counter == nil {
					continue
				}
				ip, parseErr := netip.ParseAddr(entry.Elem.Val)
				if parseErr != nil {
					continue
				}
				counted = true
				dropped[ip.Unmap().String()] += entry.Elem.Counter.Packets
			}
		}
	}
	return dropped, counted, nil
}

func (f *Firewall) Apply(ctx context.Context, rules string) error {
	if rules == "" {
		return nil
	}
	lines := strings.Split(rules, "\n")
	for _, p := range f.PortRestrictions {
		if !validPolicyID(p.ID) {
			continue
		}
		prefix := " set pr_" + p.ID + " "
		for i, line := range lines {
			if strings.HasPrefix(line, prefix) {
				lines[i] = strings.TrimSuffix(portSetLine(p, time.Now()), "\n")
			}
		}
	}
	rules = strings.Join(lines, "\n")
	_, err := f.Runner.Run(ctx, []string{"-f", "-"}, rules)
	return err
}

func (f *Firewall) Init(ctx context.Context) error {
	rules, err := f.Prepare(ctx, nil)
	if err != nil {
		return err
	}
	return f.Apply(ctx, rules)
}

func (f *Firewall) Remove(ctx context.Context) error {
	owned, err := f.ownsTable(ctx)
	if err != nil {
		return err
	}
	if !owned {
		return nil
	}
	return f.Apply(ctx, fmt.Sprintf("delete table inet %s\n", nftTable))
}

func (f *Firewall) Block(ctx context.Context, source string, until time.Time) error {
	command, err := f.blockCommand(source, until)
	if err != nil {
		return err
	}
	return f.Apply(ctx, command)
}

func (f *Firewall) blockCommand(source string, until time.Time) (string, error) {
	if f.Config.Mode != "enforce" {
		return "", errors.New("观察模式禁止执行封禁")
	}
	return f.elementCommand(source, until, "blocked")
}

func (f *Firewall) elementCommand(source string, until time.Time, prefix string) (string, error) {
	ip, err := netip.ParseAddr(source)
	if err != nil || f.Config.Protected(ip) {
		return "", errors.New("来源无效或属于受保护管理范围")
	}
	if prefix == "manual" && until.IsZero() {
		set := "manual_v6"
		if ip.Unmap().Is4() {
			set = "manual_v4"
		}
		return fmt.Sprintf("add element inet %s %s { %s }\n", nftTable, set, ip.Unmap()), nil
	}
	remaining := time.Until(until)
	// The ladder ends at maxBlockSeconds; the same bound is applied when a
	// saved block is rebuilt after a restart, so a long block must be valid.
	if remaining < time.Second || remaining > time.Duration(maxBlockSeconds)*time.Second {
		return "", errInvalidBlockExpiry
	}
	seconds := int(remaining / time.Second)
	set := prefix + "_v6"
	if ip.Unmap().Is4() {
		set = prefix + "_v4"
	}
	// IP is parsed and TTL is bounded; no shell or log-derived command is executed.
	command := fmt.Sprintf("add element inet %s %s { %s timeout %ds }\n", nftTable, set, ip.Unmap(), seconds)
	return command, nil
}

// RollbackRules is deliberately scoped; an operator can remove only this table.
func RollbackRules(w io.Writer) { fmt.Fprintf(w, "delete table inet %s\n", nftTable) }

// rateBurst allows a short burst so a normal browser opening several
// connections at once is not penalised by a low steady-state rate.
func rateBurst(rate int) int {
	burst := rate * 2
	if burst < 5 {
		burst = 5
	}
	if burst > 2000 {
		burst = 2000
	}
	return burst
}

package hostagent

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"sort"
	"time"
)

// Automatic blocking. An enforcing host answers two kinds of attack by
// itself: repeated SSH password failures and, when the owner opts in, a
// source that keeps probing a website. Every block is temporary, never
// touches a management source, and is recorded before it is applied.

const (
	// webProbeBlockThreshold is how many attack-shaped requests one source
	// must send to one service within a minute before it is blocked.
	webProbeBlockThreshold = 5
	// portScanBlockPorts is how many distinct TCP ports one source must reach
	// before its scan is acted on, whether it arrived inside one short window
	// or was paced out over hours. The kernel log is rate-limited, so this is
	// a floor, not a measurement: a stray browser, a CDN health check or a
	// monitoring probe can reach the 16 that raises the alert, and a bare SYN
	// carries a forgeable source. Twice that, TCP only, is the weakest shape
	// that is still a scan rather than a coincidence. ICMP never counts:
	// anybody can forge its source.
	portScanBlockPorts = 32
	// maxBlockSeconds is the top rung of the backoff ladder. Repeats inside
	// blockStrikeWindow climb 1h → 6h → 24h; nothing is longer than this.
	maxBlockSeconds = 24 * 3600
	// blockStrikeWindow is how long a source's previous blocks count toward
	// the ladder. Outside it the source starts again at the first rung.
	blockStrikeWindow = 7 * 24 * time.Hour
	// blockHistoryLimit bounds the persisted ladder state.
	blockHistoryLimit = 4096
)

var sharedAddressSpace = netip.MustParsePrefix("100.64.0.0/10")

// hasSourceRestriction is a fresh kernel observation, not a state-file claim.
// It is called with processMu held and a.mu released. An unowned/missing table
// or unreadable set is unknown, never evidence that a source is protected.
func (f *Firewall) hasSourceRestriction(ctx context.Context, source, prefix string) (bool, error) {
	ip, err := netip.ParseAddr(source)
	if err != nil || f.Config.Protected(ip) || prefix != "blocked" && prefix != "manual" {
		return false, errors.New("invalid or protected restriction target")
	}
	owned, err := f.ownsTable(ctx)
	if err != nil {
		return false, err
	}
	if !owned {
		return false, errors.New("owned firewall table is absent")
	}
	name := prefix + "_v6"
	if ip.Unmap().Is4() {
		name = prefix + "_v4"
	}
	b, err := f.Runner.Run(ctx, []string{"-j", "list", "set", "inet", nftTable, name}, "")
	if err != nil {
		return false, err
	}
	var doc struct {
		NFTables []struct {
			Set *struct {
				Family string            `json:"family"`
				Table  string            `json:"table"`
				Name   string            `json:"name"`
				Elem   []json.RawMessage `json:"elem"`
			} `json:"set"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return false, err
	}
	for _, item := range doc.NFTables {
		if item.Set == nil || item.Set.Name != name || item.Set.Table != nftTable || item.Set.Family != "inet" {
			continue
		}
		for _, raw := range item.Set.Elem {
			var address string
			if json.Unmarshal(raw, &address) != nil {
				var entry struct {
					Elem struct {
						Val string `json:"val"`
					} `json:"elem"`
				}
				if err := json.Unmarshal(raw, &entry); err != nil || entry.Elem.Val == "" {
					return false, errors.New("unrecognized firewall element")
				}
				address = entry.Elem.Val
			}
			member, err := netip.ParseAddr(address)
			if err != nil {
				return false, errors.New("invalid firewall member")
			}
			if member.Unmap() == ip.Unmap() {
				return true, nil
			}
		}
		return false, nil
	}
	return false, errors.New("firewall set not returned")
}

// Baseline learning quiets changes to existing files/processes, not observed
// authentication failures or incoming probes. This does not grant a new kind
// of enforcement: the separate SSH/Web policies still choose whether to act.
func learningSuppressesAlert(kind string) bool {
	switch kind {
	case "ssh_bruteforce", "ssh_success_after_failures", "ssh_spray", "ssh_success_after_spray", "port_scan", "web_probe", "web_recon", "web_honeypot", "web_login_failure", webLoginAfterGuesses, "web_error_burst", "service_connect", "web_blind_probe", "service_auth_attack", "service_login_after_failures":
		return false
	default:
		return true
	}
}

// privateSource reports an address that cannot be an internet client. In a
// web log such an address is nearly always a reverse proxy, a load balancer
// or a container bridge standing in front of the real visitors, so blocking
// it would take the site down for everyone.
func privateSource(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.IsPrivate() || sharedAddressSpace.Contains(ip)
}

// blockLadder is the backoff shape the owner asked for, borrowed from a phone
// lock screen: the configured duration for the first offence, then 1h, 6h and
// 24h for repeats. A rung is never shorter than the one below it, so a host
// configured at 1h starts at 1h rather than dropping to a "first" rung of 10m.
func blockLadder(c Config, strikes int) int {
	base := c.BlockSeconds
	if base < 30 || base > 3600 {
		base = 600
	}
	rungs := []int{}
	for _, r := range []int{base, 3600, 6 * 3600, maxBlockSeconds} {
		if len(rungs) == 0 || r > rungs[len(rungs)-1] {
			rungs = append(rungs, r)
		}
	}
	if strikes < 0 {
		strikes = 0
	}
	if strikes >= len(rungs) {
		return rungs[len(rungs)-1]
	}
	return rungs[strikes]
}

// permanentAfterStrikes is the rung above the ladder. An address that has
// already been banned four separate times inside blockStrikeWindow has been
// told, at 10m, 1h, 6h and 24h, and came back each time. The next ban does not
// expire.
//
// This only ever holds one address, never a port or a service: a repeat
// offender costs the host nothing to refuse, which is why the owner asked for
// this and explicitly ruled out the alternative of closing ports. A shared
// carrier NAT or CDN edge can land here too; the console shows the ban and the
// owner can lift it in one action.
const permanentAfterStrikes = 4

// blockOutcome is what one automatic ban should do: either an expiry, or a
// permanent ban recorded in the manual set.
type blockOutcome struct {
	Until     time.Time
	Permanent bool
}

// planBlock decides the ban for one source. Callers that need a plain duration
// (nothing else uses the permanent rung) get blockSeconds instead.
func planBlock(c Config, state *State, source string, now time.Time) blockOutcome {
	strikes := strikesFor(state, source, now)
	if strikes >= permanentAfterStrikes {
		return blockOutcome{Permanent: true}
	}
	return blockOutcome{Until: now.Add(time.Duration(blockLadder(c, strikes)) * time.Second)}
}

// strikesFor counts a source's earlier independent automatic blocks inside the
// window. The explicit history is authoritative; the alert scan is the upgrade
// path for states written before the history existed. A block covered by a
// still-live restriction (ActionReused) is not another ban and does not count.
func strikesFor(state *State, source string, now time.Time) int {
	strikes := 0
	if h, ok := state.BlockHistory[source]; ok && !h.Last.IsZero() && now.Sub(h.Last) <= blockStrikeWindow {
		strikes = h.Strikes
	}
	seen := map[time.Time]bool{}
	fromAlerts := 0
	for _, alert := range state.Alerts {
		if alert.Source != source || alert.Action != "blocked" || alert.ActionReused {
			continue
		}
		if !alert.Time.IsZero() && now.Sub(alert.Time) > blockStrikeWindow {
			continue
		}
		if !alert.Expires.IsZero() {
			if seen[alert.Expires] {
				continue
			}
			seen[alert.Expires] = true
		}
		fromAlerts++
	}
	return max(strikes, fromAlerts)
}

func blockSeconds(c Config, state *State, source string) int {
	return blockLadder(c, strikesFor(state, source, time.Now()))
}

// recordBlockStrike advances the ladder after a block is actually applied.
// Reusing a live restriction must never advance it.
func recordBlockStrike(state *State, source string, now time.Time) {
	if state.BlockHistory == nil {
		state.BlockHistory = map[string]BlockHistory{}
	}
	if len(state.BlockHistory) >= blockHistoryLimit {
		pruneBlockHistory(state, now)
		if len(state.BlockHistory) >= blockHistoryLimit {
			return
		}
	}
	h := state.BlockHistory[source]
	if !h.Last.IsZero() && now.Sub(h.Last) > blockStrikeWindow {
		h.Strikes = 0
	}
	h.Strikes++
	h.Last = now
	state.BlockHistory[source] = h
}

func pruneBlockHistory(state *State, now time.Time) {
	for source, h := range state.BlockHistory {
		if h.Last.IsZero() || now.Sub(h.Last) > blockStrikeWindow {
			delete(state.BlockHistory, source)
		}
	}
}

// ownerCalledItFalsePositive reports that the owner has already judged this
// source's records benign inside the ladder's memory window. The automation
// must not overrule that call, or a marked scanner keeps coming back and the
// ladder punishes the owner's own decision.
func ownerCalledItFalsePositive(state *State, source string, now time.Time) bool {
	for _, alert := range state.Alerts {
		if alert.Source != source || alert.Time.IsZero() || now.Sub(alert.Time) > blockStrikeWindow {
			continue
		}
		if state.Reviews[alert.ID].Status == "false_positive" {
			return true
		}
	}
	return false
}

// webReconBlockable decides whether long-window recon is enough to block on.
// Only the levels that carry intent are accepted: a hit on paths that exist
// solely in attack wordlists, upload attempts, or several deliberate secret /
// backup / diagnostic paths. Plain "many different 404s" is not enough — a
// shared outlet, a stale external link or a crawler builds that up without
// anyone probing — so it stays a record the owner can read.
func webReconBlockable(alert *Alert) bool {
	if alert.Kind != "web_recon" {
		return false
	}
	switch alert.Pattern {
	case "recon_sensitive", "recon_confirmed_sensitive":
		return true
	default:
		return false
	}
}

// widePortScan requires the sample to be far above the alerting floor and to
// be TCP-only. The kernel log is rate-limited and a bare SYN's source can be
// forged; 32 distinct ports with no ICMP mixed in is the narrowest shape that
// is still a scan, and it is still recorded rather than trusted when the
// evidence is ICMP or IPv6-neighbour discovery.
func widePortScan(alert *Alert) bool {
	// Transport is the count of distinct TCP ports behind the alert: the
	// short-window detector sets it from the same sample that raised the
	// alert, and the long-window sweep sets it from hours of memory, where
	// one event stands for the whole sweep and the evidence list is a single
	// item. Scanning evidence IDs for "icmp" never matched anything — they
	// are hashes — so the transport has to be counted where it is known. An
	// alert written before Transport existed reads as zero and is a record,
	// not an authorisation.
	return alert.Kind == "port_scan" && alert.Transport >= portScanBlockPorts
}

// webProbeBlockable applies the per-source rule to one minute of requests: a
// source is a scanner when it sent enough attack-shaped requests and they
// make up at least half of what it sent. A shared address carrying mostly
// ordinary visitors stays below that share.
func webProbeBlockable(client ClientObservation) bool {
	return client.Probes >= webProbeBlockThreshold && client.Probes*2 >= client.Requests
}

// autoBlockWebSources blocks the sources the log reader flagged, after their
// evidence has been saved. The caller holds processMu.
func (a *Agent) autoBlockWebSources(ctx context.Context, candidates map[string]bool, now time.Time) {
	sources := make([]string, 0, len(candidates))
	for source := range candidates {
		sources = append(sources, source)
	}
	sort.Strings(sources)
	for _, source := range sources {
		ip, err := netip.ParseAddr(source)
		if err != nil {
			continue
		}
		a.mu.Lock()
		config := a.config.Clone()
		enabled := config.Mode == "enforce" && config.AutoBlockWeb && !a.status.Replay && a.status.StorageOK
		ready := a.status.Network == "active" && a.firewall != nil
		firewall := a.firewall
		state := a.stateCopyLocked(a.effectiveCursorLocked())
		a.mu.Unlock()
		if !enabled || config.Protected(ip) || state.Blocks[source].After(now) || manualBlocked(state.ManualBlocks, source, now) {
			continue
		}
		if ownerCalledItFalsePositive(&state, source, now) {
			continue
		}
		previousExpiry := state.Blocks[source]
		for _, receipt := range state.Alerts {
			if receipt.Source == source && receipt.Action == "blocked" && !receipt.Expires.After(now) && receipt.Expires.After(previousExpiry) {
				previousExpiry = receipt.Expires
			}
		}
		index := -1
		for i := len(state.Alerts) - 1; i >= 0; i-- {
			if alert := state.Alerts[i]; (alert.Kind == "web_probe" || alert.Kind == "web_honeypot" || webReconBlockable(&alert)) && alert.Source == source && alert.Action == "observe" && openReview(&state, alert.ID) && !alert.Time.After(now.Add(time.Minute)) && now.Sub(alert.Time) <= 5*time.Minute {
				// A delayed pre-expiry request is not new offending behaviour.
				// Compare the observed event time, never the ingestion time.
				if !previousExpiry.IsZero() && !alert.Time.After(previousExpiry) {
					continue
				}
				index = i
				break
			}
		}
		if index < 0 {
			continue
		}
		alert := &state.Alerts[index]
		switch {
		case privateSource(ip):
			if alert.ActionDetail == privateSourceDetail {
				continue
			}
			alert.ActionDetail = privateSourceDetail
		case !ready:
			alert.Action, alert.ActionDetail = "failed", "存储或网络执行器不可用，未执行封禁"
		default:
			expires := now.Add(time.Duration(blockSeconds(config, &state, source)) * time.Second)
			if err := firewall.Block(ctx, source, expires); err != nil {
				alert.Action, alert.ActionDetail = "failed", "内核未确认封禁成功，请检查执行器"
				a.mu.Lock()
				a.status.Network = "error"
				a.status.NetworkDetail = "临时封禁执行失败，自动处置暂停，需核对规则后重新保存配置"
				a.touchReadModelLocked()
				a.mu.Unlock()
			} else {
				alert.Action, alert.Expires = "blocked", expires
				alert.ActionDetail = "一分钟内多次试探网站，已自动临时封禁该来源；到期由内核移除"
				if alert.Kind == "web_honeypot" {
					alert.ActionDetail = "请求了只有攻击工具才会访问的路径，已自动临时封禁该来源；到期由内核移除"
				}
				if webReconBlockable(alert) {
					alert.ActionDetail = "同一来源在长时间窗口内多次探测敏感路径，已自动临时封禁；到期由内核移除"
				}
				alert.ActionDetail += sharedSourceWarning
				state.Blocks = permittedBlocks(config, state.Blocks, now)
				state.Blocks[source] = expires
				state.Blocks = capBlocks(state.Blocks)
				recordBlockStrike(&state, source, now)
			}
		}
		recorded := *alert
		recordAutomaticBlock(&state, recorded, now)
		if a.commitEvidenceFor(saveWebActionReceipt, state, now) != nil {
			return
		}
		logAlert(recorded)
	}
}

const privateSourceDetail = "来源是内网地址，多半是网站前面的反向代理或负载均衡，封禁它会让所有访客都打不开网站，因此只提醒、不自动封禁"

// Client-provided headers never confer trusted-proxy identity. Explain the
// shared-address impact without claiming that an unverified address is a CDN.
const sharedSourceWarning = "。若此地址属于你使用的 CDN 或共享出口，封禁可能影响正常访客；请在「来源保护」核对归属，按需解除限制或加入白名单"

// maxHostBlocks matches the loader's ceiling for the automatic block map.
const maxHostBlocks = 1024

// capBlocks keeps the automatic block map inside the ceiling the loader
// enforces. The entries dropped are the ones expiring soonest, which are the
// closest to being released anyway; the kernel rule still protects until its
// own timeout, and a source that offends again is blocked again. Without this
// a distributed campaign with 24h rungs could write a map the next start
// refuses to load — the host would come back with no protection at all.
func capBlocks(blocks map[string]time.Time) map[string]time.Time {
	if len(blocks) <= maxHostBlocks {
		return blocks
	}
	for len(blocks) > maxHostBlocks {
		var soonest string
		var when time.Time
		for source, expires := range blocks {
			if soonest == "" || expires.Before(when) {
				soonest, when = source, expires
			}
		}
		delete(blocks, soonest)
	}
	return blocks
}

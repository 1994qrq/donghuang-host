package hostagent

import (
	"context"
	"fmt"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"donghuang/internal/inventory"
)

// enforcingAgent returns an agent in enforce mode with web blocking on, a
// management source configured and a recording firewall.
func enforcingAgent(t *testing.T) (*Agent, *fakeRunner) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "host.json")
	c := DefaultConfig()
	c.Mode, c.AutoBlockWeb = "enforce", true
	c.ManagementAllowlist = []string{"198.51.100.1/32"}
	if err := SaveConfig(path, c); err != nil {
		t.Fatal(err)
	}
	a, err := NewWithConfig(c, filepath.Join(dir, "state"), false, path)
	if err != nil {
		t.Fatal(err)
	}
	runner := &fakeRunner{}
	if err = a.InitNetwork(context.Background(), runner); err != nil {
		t.Fatal(err)
	}
	return a, runner
}

func probeAlert(id, source string, at time.Time) Alert {
	return Alert{ID: id, Kind: "web_probe", Source: source, Severity: "medium", Time: at, Count: 6, Action: "observe", ActionDetail: "记录证据，管理员核对后处置"}
}

func TestScannerRuleNeedsEnoughProbesAndAMajority(t *testing.T) {
	for name, tc := range map[string]struct {
		client ClientObservation
		want   bool
	}{
		"a scanner":                    {ClientObservation{Requests: 6, Probes: 6}, true},
		"exactly half":                 {ClientObservation{Requests: 10, Probes: 5}, true},
		"too few probes":               {ClientObservation{Requests: 4, Probes: 4}, false},
		"shared address, mostly users": {ClientObservation{Requests: 400, Probes: 9}, false},
	} {
		if webProbeBlockable(tc.client) != tc.want {
			t.Fatalf("%s: %+v", name, tc.client)
		}
	}
	for source, private := range map[string]bool{"10.2.3.4": true, "172.17.0.1": true, "192.168.200.1": true, "100.64.1.9": true, "fd00::1": true, "203.0.113.9": false, "240.0.0.8": false, "2001:db8::9": false} {
		if privateSource(netip.MustParseAddr(source)) != private {
			t.Fatal("private-range classification", source)
		}
	}
}

func TestWebScannerIsBlockedOnlyWhenTheOwnerOptedIn(t *testing.T) {
	now := time.Now().UTC()
	a, runner := enforcingAgent(t)
	seedAlerts(t, a,
		probeAlert("scanner", "203.0.113.40", now),
		probeAlert("proxy", "10.0.0.5", now),
		probeAlert("admin", "198.51.100.1", now),
	)
	a.processMu.Lock()
	a.autoBlockWebSources(context.Background(), map[string]bool{"203.0.113.40": true, "10.0.0.5": true, "198.51.100.1": true}, now)
	a.processMu.Unlock()
	a.mu.Lock()
	byID := map[string]Alert{}
	for _, alert := range a.state.Alerts {
		byID[alert.ID] = alert
	}
	blocks := len(a.state.Blocks)
	until := a.state.Blocks["203.0.113.40"]
	a.mu.Unlock()
	if byID["scanner"].Action != "blocked" || blocks != 1 || !until.After(now.Add(9*time.Minute)) || until.After(now.Add(11*time.Minute)) {
		t.Fatalf("a public scanner must be blocked for the configured time: %+v %v", byID["scanner"], until)
	}
	if byID["proxy"].Action != "observe" || !strings.Contains(byID["proxy"].ActionDetail, "内网地址") {
		t.Fatalf("an internal address is a likely proxy and must only be reported: %+v", byID["proxy"])
	}
	if byID["admin"].Action != "observe" || byID["admin"].ActionDetail != "记录证据，管理员核对后处置" {
		t.Fatalf("a management source is never blocked: %+v", byID["admin"])
	}
	all := strings.Join(runner.calls, "\n")
	if !strings.Contains(all, "add element inet donghuang_host blocked_v4 { 203.0.113.40 timeout") || strings.Contains(all, "10.0.0.5") || strings.Contains(all, "{ 198.51.100.1 ") {
		t.Fatalf("only the scanner reaches the kernel: %s", all)
	}

	// A repeat offender climbs one rung: the configured ten minutes become
	// an hour. Waiting out the ladder is not something a test can do, so the
	// strike is left in place and the duration is checked directly below.
	a.mu.Lock()
	state := a.stateCopyLocked(a.effectiveCursorLocked())
	a.mu.Unlock()
	delete(state.Blocks, "203.0.113.40")
	later := now.Add(20 * time.Minute)
	state.Alerts = append(state.Alerts, probeAlert("again", "203.0.113.40", later))
	if err := a.commitEvidence(state, later); err != nil {
		t.Fatal(err)
	}
	a.processMu.Lock()
	a.autoBlockWebSources(context.Background(), map[string]bool{"203.0.113.40": true}, later)
	a.processMu.Unlock()
	a.mu.Lock()
	until = a.state.Blocks["203.0.113.40"]
	a.mu.Unlock()
	if !until.After(later.Add(59*time.Minute)) || until.After(later.Add(61*time.Minute)) {
		t.Fatal("a second block climbs to the next rung", until.Sub(later))
	}
	// The ladder is ten minutes, one hour, six hours, one day, then it stays.
	c := DefaultConfig()
	for strikes, want := range []time.Duration{10 * time.Minute, time.Hour, 6 * time.Hour, 24 * time.Hour, 24 * time.Hour} {
		if got := blockSeconds(c, &State{BlockHistory: map[string]BlockHistory{"x": {Strikes: strikes, Last: later}}}, "x"); got != int(want.Seconds()) {
			t.Fatalf("strike %d must last %s, got %ds", strikes, want, got)
		}
	}
	// A long configured first rung still climbs and still stops at one day.
	c.BlockSeconds = 3600
	if got := blockSeconds(c, &State{BlockHistory: map[string]BlockHistory{"x": {Strikes: 3, Last: later}}}, "x"); got != maxBlockSeconds {
		t.Fatal("escalation is capped at the kernel set's ceiling", got)
	}

	// SSH-only enforcement, the state every upgraded host starts in, leaves
	// web scanners alone; so does observe mode.
	for _, mutate := range []func(c *Config){func(c *Config) { c.AutoBlockWeb = false }, func(c *Config) { c.Mode = "observe" }} {
		b, quiet := enforcingAgent(t)
		b.mu.Lock()
		mutate(&b.config)
		b.mu.Unlock()
		seedAlerts(t, b, probeAlert("scanner", "203.0.113.40", now))
		before := len(quiet.calls)
		b.processMu.Lock()
		b.autoBlockWebSources(context.Background(), map[string]bool{"203.0.113.40": true}, now)
		b.processMu.Unlock()
		if len(quiet.calls) != before || len(b.state.Blocks) != 0 || b.state.Alerts[0].Action != "observe" {
			t.Fatal("web blocking must be an explicit choice")
		}
	}
	old := DefaultConfig()
	if old.AutoBlockWeb {
		t.Fatal("a config written before the option existed must stay SSH-only")
	}
}

func TestWebLogScannerIsBlockedAfterItsEvidenceIsSaved(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("log cursors use Linux inode identity; run on the VM")
	}
	root := t.TempDir()
	name := filepath.Join(root, "var/log/lab.log")
	os.MkdirAll(filepath.Dir(name), 0700)
	os.WriteFile(name, []byte("previous content\n"), 0600)
	a, runner := enforcingAgent(t)
	a.mu.Lock()
	a.config.Sensors.LearningSeconds = 0
	a.config.Sensors.ManualLogs = []LogSource{{Path: "/var/log/lab.log", AssetID: "web", Format: "auto"}}
	a.mu.Unlock()
	if err := a.InitSensors(root); err != nil {
		t.Fatal(err)
	}
	a.inventory = inventory.Snapshot{CollectedAt: time.Now(), Assets: []inventory.Asset{{ID: "web", Namespace: "host", Protocol: "tcp", Port: 8080, ObservedType: "unknown", BindScope: "all_interfaces"}}}
	a.readWebLogs(context.Background(), root)
	lines := ""
	for i := 0; i < 4; i++ {
		lines += fmt.Sprintf("203.0.113.77 - - [%s] \"GET /.env?n=%d HTTP/1.1\" 404 0 \"-\" \"lab\"\n", time.Now().Format("02/Jan/2006:15:04:05 -0700"), i)
	}
	appendLog := func(s string) {
		f, err := os.OpenFile(name, os.O_APPEND|os.O_WRONLY, 0600)
		if err != nil {
			t.Fatal(err)
		}
		f.WriteString(s)
		f.Close()
	}
	appendLog(lines)
	a.readWebLogs(context.Background(), root)
	if len(a.state.Blocks) != 0 || a.state.Alerts[0].Action != "observe" {
		t.Fatal("four probes are below the threshold", a.state.Alerts)
	}
	// A disclosure path that is not also a decoy path: this test is about the
	// per-minute count, and a decoy hit would be blocked on its own.
	appendLog(fmt.Sprintf("203.0.113.77 - - [%s] \"GET /backup.sql HTTP/1.1\" 404 0 \"-\" \"lab\"\n", time.Now().Format("02/Jan/2006:15:04:05 -0700")))
	a.readWebLogs(context.Background(), root)
	if !a.state.Blocks["203.0.113.77"].After(time.Now()) || a.state.Alerts[0].Action != "blocked" || a.state.Alerts[0].Count != 5 {
		t.Fatalf("the fifth probe within a minute blocks the source: %+v", a.state.Alerts)
	}
	if !strings.Contains(strings.Join(runner.calls, "\n"), "blocked_v4 { 203.0.113.77 timeout") {
		t.Fatal("the block must reach the kernel")
	}
	// Same real file tail, harmless path and a synthetic user-agent marker.
	for i := 0; i < webProbeBlockThreshold; i++ {
		appendLog(fmt.Sprintf("198.51.100.1 - - [%s] \"GET /health HTTP/1.1\" 200 0 \"-\" \"nuclei fixture %d\"\n", time.Now().Format("02/Jan/2006:15:04:05 -0700"), i))
	}
	a.readWebLogs(context.Background(), root)
	admin := a.state.Alerts[len(a.state.Alerts)-1]
	if admin.Source != "198.51.100.1" || admin.Action != "protected" || len(admin.Evidence) != webProbeBlockThreshold || automaticTestWrites(runner, admin.Source) != 0 || len(a.state.Blocks) != 1 {
		t.Fatalf("whitelisted log observations need evidence with no new block: %+v", admin)
	}
}

type countingRunner struct {
	fakeRunner
	sets      map[string]string
	rejectNew bool
}

func (r *countingRunner) Run(ctx context.Context, args []string, input string) ([]byte, error) {
	if len(args) == 6 && args[0] == "-j" && args[2] == "set" {
		r.calls = append(r.calls, strings.Join(args, " "))
		if body, ok := r.sets[args[5]]; ok {
			return []byte(body), nil
		}
		return []byte(`{"nftables":[{"metainfo":{"json_schema_version":1}},{"set":{"family":"inet","name":"` + args[5] + `","table":"donghuang_host","type":"ipv4_addr"}}]}`), nil
	}
	if r.rejectNew && len(args) > 0 && args[0] == "--check" && strings.Contains(input, "counter;") {
		r.calls = append(r.calls, "--check rejected counters")
		return nil, fmt.Errorf("syntax error, unexpected counter")
	}
	return r.fakeRunner.Run(ctx, args, input)
}

func TestKernelDropCountersAreReadPerSource(t *testing.T) {
	c := DefaultConfig()
	c.Mode = "enforce"
	c.ManagementAllowlist = []string{"198.51.100.1/32"}
	runner := &countingRunner{sets: map[string]string{
		"blocked_v4": `{"nftables":[{"metainfo":{"version":"1.0.9"}},{"set":{"family":"inet","name":"blocked_v4","table":"donghuang_host","type":"ipv4_addr","flags":["timeout"],"timeout":600,"elem":[{"elem":{"val":"203.0.113.4","timeout":600,"expires":412,"counter":{"packets":37,"bytes":2220}}},{"elem":{"val":"203.0.113.5","timeout":600,"expires":10,"counter":{"packets":0,"bytes":0}}},"203.0.113.6"],"stmt":[{"counter":null}]}}]}`,
		"blocked_v6": `{"nftables":[{"set":{"name":"blocked_v6","elem":[{"elem":{"val":"2001:db8::9","counter":{"packets":3,"bytes":240}}}]}}]}`,
	}}
	f := &Firewall{Config: c, Runner: runner}
	if rules := f.Rules(false); !strings.Contains(rules, "set blocked_v4 { type ipv4_addr; flags timeout; counter; timeout 10m; size 4096; }") {
		t.Fatalf("block sets must count per element: %s", rules)
	}
	dropped, counted, err := f.Dropped(context.Background())
	if err != nil || !counted || dropped["203.0.113.4"] != 37 || dropped["2001:db8::9"] != 3 || len(dropped) != 3 {
		t.Fatalf("counters per source: %v %v %v", dropped, counted, err)
	}
	if _, bare := dropped["203.0.113.6"]; bare {
		t.Fatal("an element without a counter says nothing")
	}

	// An older nftables rejects the counter keyword: the sets are declared
	// without it and nothing is reported rather than a false zero.
	t.Cleanup(func() { plainBlockSets.Store(false) })
	old := &countingRunner{rejectNew: true}
	g := &Firewall{Config: c, Runner: old}
	rules, err := g.Prepare(context.Background(), nil)
	if err != nil || strings.Contains(rules, "counter;") || !strings.Contains(rules, "set blocked_v4 { type ipv4_addr; flags timeout; timeout 10m; size 4096; }") || !plainBlockSets.Load() {
		t.Fatalf("fallback to plain sets: %v %s", err, rules)
	}
	if dropped, counted, _ = g.Dropped(context.Background()); counted || len(dropped) != 0 {
		t.Fatal("a host that cannot count must say so")
	}
	plainBlockSets.Store(false)
	// A failure that is not about counters is still a failure.
	broken := &countingRunner{}
	broken.failApply = true
	h := &Firewall{Config: c, Runner: broken}
	if _, err = h.Prepare(context.Background(), nil); err != nil || plainBlockSets.Load() {
		t.Fatal("a passing preflight must not disable counters", err)
	}
}

func TestBlockEffectsAccumulateAcrossCounterResets(t *testing.T) {
	now := time.Now().UTC()
	state := State{Blocks: map[string]time.Time{"203.0.113.4": now.Add(5 * time.Minute)}, ManualBlocks: map[string]time.Time{"203.0.113.9": now.Add(5 * time.Minute)}}
	if !mergeDropped(&state, map[string]uint64{"203.0.113.4": 10}, now) || state.BlockEffects["203.0.113.4"].Packets != 10 || state.BlockEffects["203.0.113.9"].Packets != 0 {
		t.Fatalf("first reading: %+v", state.BlockEffects)
	}
	if mergeDropped(&state, map[string]uint64{"203.0.113.4": 10}, now.Add(30*time.Second)) {
		t.Fatal("an unchanged reading is not worth a write")
	}
	mergeDropped(&state, map[string]uint64{"203.0.113.4": 25}, now.Add(time.Minute))
	// The table was rebuilt by a configuration save: the counter restarts.
	mergeDropped(&state, map[string]uint64{"203.0.113.4": 4}, now.Add(2*time.Minute))
	if got := state.BlockEffects["203.0.113.4"].Packets; got != 29 {
		t.Fatal("counts must add up across a reset", got)
	}
	// The block ends; a later block of the same source continues the total.
	delete(state.Blocks, "203.0.113.4")
	mergeDropped(&state, map[string]uint64{}, now.Add(10*time.Minute))
	if state.BlockEffects["203.0.113.4"].Raw != 0 || state.BlockEffects["203.0.113.4"].Packets != 29 {
		t.Fatalf("an ended block keeps its total: %+v", state.BlockEffects["203.0.113.4"])
	}
	state.Blocks["203.0.113.4"] = now.Add(40 * time.Minute)
	mergeDropped(&state, map[string]uint64{"203.0.113.4": 2}, now.Add(31*time.Minute))
	if got := state.BlockEffects["203.0.113.4"].Packets; got != 31 {
		t.Fatal("a repeat block adds to the record", got)
	}
	// Old records leave after a week.
	state.Blocks, state.ManualBlocks = nil, nil
	mergeDropped(&state, nil, now.Add(9*24*time.Hour))
	if len(state.BlockEffects) != 0 {
		t.Fatal("effects are retained for a week", state.BlockEffects)
	}
}

func TestBlockEffectsReachTheConsole(t *testing.T) {
	a, _ := enforcingAgent(t)
	now := time.Now().UTC()
	runner := &countingRunner{sets: map[string]string{"blocked_v4": `{"nftables":[{"set":{"name":"blocked_v4","elem":[{"elem":{"val":"240.0.0.136","counter":{"packets":12,"bytes":720}}}]}}]}`}}
	seedAlerts(t, a, Alert{ID: "brute", Kind: "ssh_bruteforce", Source: "240.0.0.136", Severity: "high", Time: now, Action: "blocked", Expires: now.Add(10 * time.Minute), Count: 1})
	a.mu.Lock()
	a.firewall.Runner = runner
	state := a.stateCopyLocked(a.effectiveCursorLocked())
	a.mu.Unlock()
	state.Blocks["240.0.0.136"] = now.Add(10 * time.Minute)
	if err := a.commitEvidence(state, now); err != nil {
		t.Fatal(err)
	}
	a.refreshBlockEffects(context.Background(), now)
	summary := a.Summary()
	blocks := summary["active_blocks"].([]ActiveBlock)
	protection := summary["protection"].(map[string]any)
	if len(blocks) != 1 || blocks[0].Dropped != 12 || !blocks[0].Counted || protection["dropped_packets"] != uint64(12) || protection["proven_sources"] != 1 || protection["blocked_sources"] != 1 {
		t.Fatalf("the console must show what the block did: %+v %+v", blocks, protection)
	}
	a.mu.Lock()
	inbox := a.inboxLocked(now)
	a.mu.Unlock()
	if len(inbox) != 1 || inbox[0].Kind != "handled" || inbox[0].Risk != riskRoutine || inbox[0].Sources != 1 || inbox[0].Dropped != 12 || !strings.Contains(inbox[0].Title, "已自动拦截 1 个") {
		t.Fatalf("an automatically blocked source asks for no decision: %+v", inbox)
	}
}

// Use reserved 240/4 in offline external-source tests. TEST-NET would
// deliberately route these alerts to the simulated-traffic inbox group.
func TestInboxFoldsBackgroundProbing(t *testing.T) {
	now := time.Now().UTC()
	a, _ := newConfiguredAgent(t)
	few := []Alert{}
	for i := 0; i < inboxSourceFold; i++ {
		few = append(few, Alert{ID: fmt.Sprint("few-", i), Kind: "port_scan", Source: fmt.Sprintf("240.0.0.%d", 10+i), Severity: "high", Time: now, Action: "observe", Count: 1})
	}
	seedAlerts(t, a, few...)
	a.mu.Lock()
	inbox := a.inboxLocked(now)
	a.mu.Unlock()
	if len(inbox) != inboxSourceFold || inbox[0].Kind != "source" || !inbox[0].Block {
		t.Fatalf("a few probing addresses are listed one by one: %+v", inbox)
	}
	seedAlerts(t, a,
		Alert{ID: "more", Kind: "ssh_bruteforce", Source: "240.0.0.137", Severity: "high", Time: now, Action: "observe", Count: 1},
		Alert{ID: "risky", Kind: "web_probe", Source: "240.0.0.138", Severity: "high", Time: now, Action: "observe", Count: 1, RiskEvidence: []RiskEvidence{{CVE: "CVE-X", Component: "nginx", Status: "affected"}}},
	)
	a.mu.Lock()
	inbox = a.inboxLocked(now)
	a.mu.Unlock()
	kinds := map[string]InboxGroup{}
	for _, g := range inbox {
		kinds[g.Kind] = g
	}
	background := kinds["background"]
	if len(inbox) != 2 || background.Sources != inboxSourceFold+1 || len(background.AlertIDs) != inboxSourceFold+1 || background.Risk != riskAttention || !background.Enable {
		t.Fatalf("many probing addresses become one matter that offers automatic blocking: %+v", inbox)
	}
	if kinds["source"].Source != "240.0.0.138" {
		t.Fatalf("a probe of a vulnerable service keeps its own matter: %+v", inbox)
	}
	// With automatic blocking on there is nothing to decide about the rest.
	a.mu.Lock()
	a.config.Mode = "enforce"
	inbox = a.inboxLocked(now)
	a.mu.Unlock()
	for _, g := range inbox {
		if g.Kind == "background" && (g.Risk != riskRoutine || g.Enable) {
			t.Fatalf("an enforcing host does not ask about background probing: %+v", g)
		}
	}
}

func TestProtectionDetailNamesLoginSourcesAndReplaysTheRules(t *testing.T) {
	a, _ := newConfiguredAgent(t)
	now := time.Now().UTC()
	for i, message := range []string{"Accepted publickey for devuser from 198.51.100.7 port 50000 ssh2", "Accepted password for root from 198.51.100.7 port 50001 ssh2", "Accepted publickey for deploy from 203.0.113.50 port 50002 ssh2", "Accepted publickey for devuser from 127.0.0.1 port 50003 ssh2"} {
		at := now.Add(time.Duration(i) * time.Second)
		if err := a.Process(context.Background(), journalLine(i+1, at, message, nil), at); err != nil {
			t.Fatal(err)
		}
	}
	seedAlerts(t, a,
		Alert{ID: "brute", Kind: "ssh_bruteforce", Source: "203.0.113.4", Severity: "high", Time: now, Count: 1},
		Alert{ID: "own", Kind: "ssh_bruteforce", Source: "198.51.100.7", Severity: "high", Time: now, Count: 1},
		Alert{ID: "scan", Kind: "web_probe", Source: "203.0.113.5", Severity: "medium", Time: now, Count: 9},
		Alert{ID: "proxy", Kind: "web_probe", Source: "10.0.0.5", Severity: "medium", Time: now, Count: 30},
		Alert{ID: "once", Kind: "web_probe", Source: "203.0.113.6", Severity: "medium", Time: now, Count: 1},
		Alert{ID: "scan-too", Kind: "web_recon", Pattern: "recon_sensitive", Source: "203.0.113.5", Severity: "high", Time: now, Count: 1},
		Alert{ID: "404s", Kind: "web_recon", Pattern: "recon_slow", Source: "203.0.113.7", Severity: "medium", Time: now, Count: 40},
	)
	detail := a.protectionDetail([]string{"198.51.100.7/32"}, true)
	logins := detail["login_sources"].([]loginSource)
	if len(logins) != 2 || logins[0].Source != "203.0.113.50" || logins[1].Source != "198.51.100.7" || logins[1].Count != 2 || logins[1].CIDR != "198.51.100.7/32" || logins[1].Protected {
		t.Fatalf("login sources, newest first, loopback left out: %+v", logins)
	}
	spared := map[string]string{}
	for _, c := range detail["candidates"].([]blockCandidate) {
		spared[c.Source] = c.Spared
	}
	if detail["candidates_blocked"] != 2 || detail["candidates_spared"] != 2 {
		t.Fatalf("an address is counted once, whatever it did: %+v", detail)
	}
	if len(spared) != 4 || spared["203.0.113.4"] != "" || spared["203.0.113.5"] != "" || spared["198.51.100.7"] == "" || spared["10.0.0.5"] == "" {
		t.Fatalf("the replay must show who would be blocked and who is spared: %+v", spared)
	}
	// Without the web option the scanner is spared too.
	for _, c := range a.protectionDetail(nil, false)["candidates"].([]blockCandidate) {
		if c.Source == "203.0.113.5" && c.Spared == "" {
			t.Fatal("web scanners are blocked only with the web option")
		}
	}
	// The record of logins survives a restart and event trimming.
	b, err := NewWithConfig(DefaultConfig(), filepath.Dir(a.path), false, a.configPath)
	if err != nil {
		t.Fatal(err)
	}
	b.mu.Lock()
	b.state.Events = nil
	kept := b.loginSourcesLocked()
	b.mu.Unlock()
	if len(kept) != 2 || kept[1].User != "root" {
		t.Fatalf("login sources must outlive their events: %+v", kept)
	}
	// The endpoint parses the allowlist the owner is about to save.
	rec := httptest.NewRecorder()
	a.serveV1(rec, httptest.NewRequest("GET", "/api/v1/protection?allow=198.51.100.7/32,%20203.0.113.4/32&web=1", nil), nil)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"login_sources"`) || !strings.Contains(rec.Body.String(), "在不封禁名单里") {
		t.Fatal("protection endpoint", rec.Code, rec.Body.String())
	}
}

// A single request to a path only attack tooling asks for is enough, and it
// must not need a second one to arrive.
func TestFirstDecoyHitBlocksItsSource(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("log cursors use Linux inode identity; run on the VM")
	}
	root := t.TempDir()
	name := filepath.Join(root, "var/log/lab.log")
	os.MkdirAll(filepath.Dir(name), 0700)
	os.WriteFile(name, []byte("previous content\n"), 0600)
	a, runner := enforcingAgent(t)
	a.mu.Lock()
	a.config.Sensors.LearningSeconds = 0
	a.config.Sensors.ManualLogs = []LogSource{{Path: "/var/log/lab.log", AssetID: "web", Format: "auto"}}
	a.mu.Unlock()
	if err := a.InitSensors(root); err != nil {
		t.Fatal(err)
	}
	a.inventory = inventory.Snapshot{CollectedAt: time.Now(), Assets: []inventory.Asset{{ID: "web", Namespace: "host", Protocol: "tcp", Port: 8080, ObservedType: "unknown", BindScope: "all_interfaces"}}}
	a.readWebLogs(context.Background(), root)
	f, err := os.OpenFile(name, os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(f, "203.0.113.78 - - [%s] \"GET /.git/config HTTP/1.1\" 404 0 \"-\" \"curl/8\"\n", time.Now().Format("02/Jan/2006:15:04:05 -0700"))
	f.Close()
	a.readWebLogs(context.Background(), root)

	if !a.state.Blocks["203.0.113.78"].After(time.Now()) {
		t.Fatalf("one decoy request did not block its source: %+v", a.state.Alerts)
	}
	if !strings.Contains(strings.Join(runner.calls, "\n"), "blocked_v4 { 203.0.113.78 timeout") {
		t.Fatal("the block must reach the kernel")
	}
	var blocked bool
	for _, alert := range a.state.Alerts {
		if alert.Kind == "web_honeypot" && alert.Source == "203.0.113.78" {
			if alert.Action != "blocked" || alert.Severity != "high" {
				t.Fatalf("decoy alert did not record the block: %+v", alert)
			}
			blocked = true
		}
	}
	if !blocked {
		t.Fatalf("no decoy alert was recorded: %+v", a.state.Alerts)
	}
}

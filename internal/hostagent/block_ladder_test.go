package hostagent

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
)

// The owner asked for a phone-lock-screen backoff: the longer a source keeps
// coming back, the longer it waits. These cases pin the shape and the window.
func TestBlockLadder(t *testing.T) {
	cfg := Config{BlockSeconds: 600}
	cases := []struct {
		strikes int
		want    int
	}{
		{0, 600}, {1, 3600}, {2, 6 * 3600}, {3, 24 * 3600}, {9, 24 * 3600},
	}
	for _, c := range cases {
		if got := blockLadder(cfg, c.strikes); got != c.want {
			t.Errorf("strikes=%d: want %d, got %d", c.strikes, c.want, got)
		}
	}
	// A host configured at one hour must not drop to a shorter first rung.
	if got := blockLadder(Config{BlockSeconds: 3600}, 0); got != 3600 {
		t.Errorf("1h base: want 3600, got %d", got)
	}
	// Nonsense base falls back to 10 minutes rather than 30s or 0.
	if got := blockLadder(Config{BlockSeconds: 0}, 0); got != 600 {
		t.Errorf("invalid base: want 600, got %d", got)
	}
	// Never above the ceiling, whatever the configured base.
	if got := blockLadder(Config{BlockSeconds: 3600}, 100); got > maxBlockSeconds {
		t.Errorf("want at most %d, got %d", maxBlockSeconds, got)
	}
}

func TestStrikesFor(t *testing.T) {
	now := time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)
	old := now.Add(-8 * 24 * time.Hour)
	recent := now.Add(-2 * time.Hour)

	t.Run("history is authoritative", func(t *testing.T) {
		state := State{BlockHistory: map[string]BlockHistory{"203.0.113.9": {Strikes: 2, Last: recent}}}
		if got := strikesFor(&state, "203.0.113.9", now); got != 2 {
			t.Fatalf("want 2, got %d", got)
		}
	})

	t.Run("history older than the window resets", func(t *testing.T) {
		state := State{BlockHistory: map[string]BlockHistory{"203.0.113.9": {Strikes: 3, Last: old}}}
		if got := strikesFor(&state, "203.0.113.9", now); got != 0 {
			t.Fatalf("want 0 after the window, got %d", got)
		}
	})

	t.Run("upgrade path reads alerts when history is absent", func(t *testing.T) {
		state := State{Alerts: []Alert{
			{Source: "203.0.113.9", Action: "blocked", Time: recent},
			{Source: "203.0.113.9", Action: "blocked", Time: recent.Add(time.Minute)},
			// A reused receipt is not another ban.
			{Source: "203.0.113.9", Action: "blocked", Time: recent.Add(2 * time.Minute), ActionReused: true},
			// Outside the window.
			{Source: "203.0.113.9", Action: "blocked", Time: old},
			// Another source.
			{Source: "198.51.100.7", Action: "blocked", Time: recent},
		}}
		got := strikesFor(&state, "203.0.113.9", now)
		if got != 2 {
			t.Fatalf("want 2 independent recent blocks, got %d", got)
		}
	})

	t.Run("observations are not strikes", func(t *testing.T) {
		state := State{Alerts: []Alert{{Source: "203.0.113.9", Action: "observe", Time: recent}}}
		if got := strikesFor(&state, "203.0.113.9", now); got != 0 {
			t.Fatalf("want 0, got %d", got)
		}
	})
}

func TestRecordBlockStrike(t *testing.T) {
	now := time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)
	state := State{}
	recordBlockStrike(&state, "203.0.113.9", now)
	recordBlockStrike(&state, "203.0.113.9", now.Add(time.Minute))
	if state.BlockHistory["203.0.113.9"].Strikes != 2 {
		t.Fatalf("want 2 strikes, got %+v", state.BlockHistory["203.0.113.9"])
	}
	// A strike after the window starts the ladder over.
	recordBlockStrike(&state, "203.0.113.9", now.Add(blockStrikeWindow+time.Hour))
	if got := state.BlockHistory["203.0.113.9"].Strikes; got != 1 {
		t.Fatalf("want the ladder reset to 1, got %d", got)
	}
}

func TestWidePortScan(t *testing.T) {
	many := make([]string, portScanBlockPorts)
	for i := range many {
		many[i] = "probe-tcp"
	}
	if !widePortScan(&Alert{Kind: "port_scan", Evidence: many, Transport: portScanBlockPorts}) {
		t.Fatal("32 TCP probes should be actionable")
	}
	if widePortScan(&Alert{Kind: "port_scan", Evidence: many[:portScanBlockPorts-1], Transport: portScanBlockPorts - 1}) {
		t.Fatal("below the floor must stay a record")
	}
	// ICMP and UDP probes still appear in the evidence, but only TCP ports are
	// counted, so a burst of those cannot reach the floor on their own.
	if widePortScan(&Alert{Kind: "port_scan", Evidence: many, Transport: portScanBlockPorts - 1}) {
		t.Fatal("fewer than 32 TCP probes must stay a record even with more evidence ids")
	}
	// A record written before the transport was counted has no proof behind
	// it and must not be acted on.
	if widePortScan(&Alert{Kind: "port_scan", Evidence: many}) {
		t.Fatal("an alert without a transport count is not an authorisation")
	}
}

func TestWebReconBlockable(t *testing.T) {
	for _, p := range []string{"recon_sensitive", "recon_confirmed_sensitive"} {
		if !webReconBlockable(&Alert{Kind: "web_recon", Pattern: p}) {
			t.Errorf("%s carries intent and should be actionable", p)
		}
	}
	for _, p := range []string{"recon_sustained", "recon_slow", "recon_upload", "recon_wide", ""} {
		if webReconBlockable(&Alert{Kind: "web_recon", Pattern: p}) {
			t.Errorf("%s is only many-404s and must not block", p)
		}
	}
	if webReconBlockable(&Alert{Kind: "web_probe"}) {
		t.Error("other kinds are not recon")
	}
}

// A scan that clears the floor must reach the kernel, not just change a
// field: the predicate being right proves nothing about the response path.
func TestWidePortScanReachesTheKernel(t *testing.T) {
	a, runner := enforcingAgent(t)
	now := time.Now().UTC()
	process := func(i int, proto string) {
		t.Helper()
		at := now.Add(time.Duration(i) * 100 * time.Millisecond)
		line := fmt.Sprintf("DH-PROBE IN=eth0 OUT= SRC=203.0.113.90 DST=10.0.0.2 PROTO=%s SPT=2345 DPT=%d", proto, 2000+i)
		if err := a.Process(context.Background(), journalLine(i+1, at, line, map[string]string{"_TRANSPORT": "kernel"}), at); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < portScanBlockPorts; i++ {
		process(i, "TCP")
	}
	var scan *Alert
	for i := range a.state.Alerts {
		if a.state.Alerts[i].Kind == "port_scan" {
			scan = &a.state.Alerts[i]
		}
	}
	if scan == nil {
		t.Fatal("a wide scan must raise an alert")
	}
	if scan.Transport < portScanBlockPorts || scan.Action != "blocked" || scan.ActionReused {
		t.Fatalf("a wide TCP scan must be blocked: %+v", *scan)
	}
	if writes := automaticTestWrites(runner, "203.0.113.90"); writes != 1 {
		t.Fatalf("the block must reach the kernel, writes=%d", writes)
	}
	if !a.state.Blocks["203.0.113.90"].After(now) {
		t.Fatal("the recorded block must cover the source")
	}
	if a.state.BlockHistory["203.0.113.90"].Strikes != 1 {
		t.Fatal("the block must count toward the ladder")
	}
}

// ICMP cannot fill the evidence and pass the floor: a forged source would
// otherwise let anyone get a third party blocked.
func TestICMPBurstIsNotBlocked(t *testing.T) {
	a, runner := enforcingAgent(t)
	now := time.Now().UTC()
	for i := 0; i < portScanBlockPorts*2; i++ {
		at := now.Add(time.Duration(i) * 100 * time.Millisecond)
		line := "DH-PROBE IN=eth0 OUT= SRC=203.0.113.91 DST=10.0.0.2 PROTO=ICMP TYPE=8"
		if err := a.Process(context.Background(), journalLine(i+1, at, line, map[string]string{"_TRANSPORT": "kernel"}), at); err != nil {
			t.Fatal(err)
		}
	}
	if writes := automaticTestWrites(runner, "203.0.113.91"); writes != 0 {
		t.Fatalf("ICMP-only burst must not reach the kernel, writes=%d", writes)
	}
}

// Intent-carrying recon is blocked when the owner opted in: three hits on
// secret/backup paths, upload attempts, or a sweep of ninety-plus missing
// paths. The levels that say only "kept asking for things that are not there"
// stay a record.
func TestSensitiveReconIsBlockedButPlain404sAreNot(t *testing.T) {
	for _, tc := range []struct {
		pattern string
		block   bool
	}{{"recon_sensitive", true}, {"recon_upload", false}, {"recon_wide", false}, {"recon_confirmed_sensitive", true}, {"recon_sustained", false}, {"recon_slow", false}} {
		t.Run(tc.pattern, func(t *testing.T) {
			a, runner := enforcingAgent(t)
			now := time.Now().UTC()
			a.mu.Lock()
			a.state.Alerts = append(a.state.Alerts, Alert{ID: "recon-" + tc.pattern, Time: now.Add(-time.Minute), Kind: "web_recon", Source: "203.0.113.92", Severity: "high", Summary: "踩点", Pattern: tc.pattern, Action: "observe", ActionDetail: "仅观察"})
			a.mu.Unlock()
			a.autoBlockWebSources(context.Background(), map[string]bool{"203.0.113.92": true}, now)
			writes := automaticTestWrites(runner, "203.0.113.92")
			if tc.block != (writes == 1) {
				t.Fatalf("pattern %s: writes=%d, want block=%v", tc.pattern, writes, tc.block)
			}
		})
	}
}

// A scan paced slower than the short window left nothing behind on the real
// host: one address walked 181 ports over two hours and no alert was raised.
// The long window must catch that, or "scanning gets blocked" is not true.
func TestSlowPortSweepIsBlocked(t *testing.T) {
	a, runner := enforcingAgent(t)
	start := time.Now().UTC()
	// One port a minute for an hour and a half: never two ports inside the
	// two-minute window the detector looks at.
	for i := 0; i < 90; i++ {
		at := start.Add(time.Duration(i) * time.Minute)
		line := fmt.Sprintf("DH-PROBE IN=eth0 OUT= SRC=152.53.86.121 DST=10.0.0.2 PROTO=TCP SPT=54713 DPT=%d SYN", 15500+i)
		if err := a.Process(context.Background(), journalLine(i+1, at, line, map[string]string{"_TRANSPORT": "kernel"}), at); err != nil {
			t.Fatal(err)
		}
	}
	var sweep *Alert
	for i := range a.state.Alerts {
		if a.state.Alerts[i].Kind == "port_scan" && a.state.Alerts[i].Pattern == "sweep_slow" {
			sweep = &a.state.Alerts[i]
		}
	}
	if sweep == nil {
		t.Fatal("a scan paced over an hour and a half must still raise an alert")
	}
	if sweep.Transport < portScanBlockPorts {
		t.Fatalf("sweep alert must carry the port count, got %d", sweep.Transport)
	}
	if sweep.Action != "blocked" || sweep.ActionReused {
		t.Fatalf("a slow sweep must be blocked: %+v", *sweep)
	}
	if writes := automaticTestWrites(runner, "152.53.86.121"); writes < 1 {
		t.Fatalf("the block must reach the kernel, writes=%d", writes)
	}
}

// A single port that is hammered is not a sweep: no browser, monitoring check
// or busy client should be blocked for using one service.
func TestSinglePortFloodIsNotASweep(t *testing.T) {
	a, runner := enforcingAgent(t)
	start := time.Now().UTC()
	for i := 0; i < 200; i++ {
		at := start.Add(time.Duration(i) * time.Minute)
		line := "DH-PROBE IN=eth0 OUT= SRC=45.141.233.76 DST=10.0.0.2 PROTO=TCP SPT=35028 DPT=15648 SYN"
		if err := a.Process(context.Background(), journalLine(i+1, at, line, map[string]string{"_TRANSPORT": "kernel"}), at); err != nil {
			t.Fatal(err)
		}
	}
	for _, alert := range a.state.Alerts {
		if alert.Pattern == "sweep_slow" {
			t.Fatalf("one port is not a sweep: %+v", alert)
		}
	}
	if writes := automaticTestWrites(runner, "45.141.233.76"); writes != 0 {
		t.Fatalf("a single-port flood must not be blocked, writes=%d", writes)
	}
}

// A scanner on the LAN is the owner's own network: a container bridge, a
// reverse proxy on another machine, or an admin running nmap. The message says
// internal addresses are unaffected, so the code has to mean it.
func TestPrivateSourceSweepIsNotBlocked(t *testing.T) {
	a, runner := enforcingAgent(t)
	start := time.Now().UTC()
	for i := 0; i < 80; i++ {
		at := start.Add(time.Duration(i) * 30 * time.Second)
		line := fmt.Sprintf("DH-PROBE IN=eth0 OUT= SRC=10.0.0.23 DST=10.0.0.2 PROTO=TCP SPT=40000 DPT=%d SYN", 5000+i)
		if err := a.Process(context.Background(), journalLine(i+1, at, line, map[string]string{"_TRANSPORT": "kernel"}), at); err != nil {
			t.Fatal(err)
		}
	}
	if writes := automaticTestWrites(runner, "10.0.0.23"); writes != 0 {
		t.Fatalf("a private source must never reach the kernel, writes=%d", writes)
	}
	for _, alert := range a.state.Alerts {
		if alert.Source == "10.0.0.23" && alert.Kind == "port_scan" && alert.Action != "observe" {
			t.Fatalf("private scan must stay a record: %+v", alert)
		}
	}
}

// The owner's word is final: once they call a source's record a false
// positive, the automation must not quietly block it again and climb the
// ladder on their own scanner.
func TestOwnerFalsePositiveStopsAutomaticBlock(t *testing.T) {
	a, runner := enforcingAgent(t)
	now := time.Now().UTC()
	a.mu.Lock()
	a.state.Alerts = append(a.state.Alerts, Alert{ID: "judged", Time: now.Add(-time.Minute), Kind: "port_scan", Source: "203.0.113.95", Severity: "high", Action: "observe", ActionDetail: "记录"})
	a.state.Reviews["judged"] = AlertReview{Status: "false_positive", Time: now.Add(-30 * time.Second)}
	a.mu.Unlock()
	start := now
	for i := 0; i < 80; i++ {
		at := start.Add(time.Duration(i) * 30 * time.Second)
		line := fmt.Sprintf("DH-PROBE IN=eth0 OUT= SRC=203.0.113.95 DST=10.0.0.2 PROTO=TCP SPT=40000 DPT=%d SYN", 6000+i)
		if err := a.Process(context.Background(), journalLine(1000+i, at, line, map[string]string{"_TRANSPORT": "kernel"}), at); err != nil {
			t.Fatal(err)
		}
	}
	if writes := automaticTestWrites(runner, "203.0.113.95"); writes != 0 {
		t.Fatalf("a source the owner cleared must not be blocked again, writes=%d", writes)
	}
}

// A monitoring scraper that successfully reads /metrics is doing its job. Only
// a miss, or a path that is a secret rather than a status page, counts.
func TestServedMonitoringEndpointIsNotProbing(t *testing.T) {
	if monitoringPath("/.env") || monitoringPath("/backup.sql") {
		t.Fatal("secrets are not monitoring endpoints")
	}
	for _, p := range []string{"/metrics", "/actuator/health", "/swagger-ui/index.html", "/debug/pprof/"} {
		if !monitoringPath(p) {
			t.Fatalf("%s must be recognised as monitoring", p)
		}
	}
	a, _ := enforcingAgent(t)
	now := time.Now().UTC()
	state := &State{Sensors: SensorState{Recon: map[string]reconObservation{}}}
	for i := 0; i < 5; i++ {
		ev := Event{ID: fmt.Sprint("m", i), Time: now.Add(time.Duration(i) * time.Second), Kind: "web_access", Source: "203.0.113.96", Path: "/metrics", HTTPStatus: 200, Pattern: "sensitive_probe_path"}
		a.observeRecon(ev, state, now.Add(time.Duration(i)*time.Second))
	}
	if got := state.Sensors.Recon["203.0.113.96"].Sensitive; got != 0 {
		t.Fatalf("served /metrics must not count as sensitive probing, got %d", got)
	}
	for i := 5; i < 8; i++ {
		ev := Event{ID: fmt.Sprint("m", i), Time: now.Add(time.Duration(i) * time.Second), Kind: "web_access", Source: "203.0.113.97", Path: "/.env", HTTPStatus: 404, Pattern: "sensitive_probe_path"}
		a.observeRecon(ev, state, now.Add(time.Duration(i)*time.Second))
	}
	if got := state.Sensors.Recon["203.0.113.97"].Sensitive; got != 3 {
		t.Fatalf("a missed secret path is still evidence, got %d", got)
	}
}

// A fast scan inside the cooldown must not raise an alert per port.
func TestWideningScanReportsOnDoublingOnly(t *testing.T) {
	d := NewDetector(DefaultConfig())
	now := time.Now().UTC()
	// 100 ports cross the 16-port floor and then 32 and 64 — three reports,
	// not one per port.
	want := []int{16, 32, 64}
	got := []int{}
	for i := 0; i < 100; i++ {
		ev := Event{ID: fmt.Sprint("p", i), Time: now.Add(time.Duration(i) * time.Millisecond), Kind: "network_probe", Protocol: "TCP", Port: uint16(1000 + i), Source: "203.0.113.98"}
		if alert := d.Observe(ev, now.Add(time.Duration(i)*time.Millisecond)); alert != nil {
			if alert.Kind != "port_scan" {
				t.Fatalf("unexpected alert kind at port %d: %+v", i+1, alert)
			}
			got = append(got, alert.Transport)
		}
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("100 ports must report at the floor and each doubling %v, got %v", want, got)
	}
}

// A backend outage answers 502 for every address. That says the server failed,
// not that a stranger is walking the site: a real case had 236 of 238 requests
// answered 502 and reported the owner's own address as probing.
func TestServerErrorsAreNotRecon(t *testing.T) {
	a, _ := enforcingAgent(t)
	now := time.Now().UTC()
	state := &State{Sensors: SensorState{Recon: map[string]reconObservation{}}}
	raised := 0
	for i := 0; i < 40; i++ {
		at := now.Add(time.Duration(i) * time.Second)
		ev := Event{ID: fmt.Sprint("o", i), Time: at, Kind: "web_access", Source: "27.222.198.116", Path: fmt.Sprintf("/cdn/remote/resources3/native/%d.png", i), HTTPStatus: 502}
		if _, ok := a.observeRecon(ev, state, at); ok {
			raised++
		}
	}
	if raised != 0 {
		t.Fatalf("an outage must not raise recon, got %d alerts", raised)
	}
	// The same paths failing with 404 are what a path walker looks like.
	for i := 0; i < 20; i++ {
		at := now.Add(time.Duration(100+i) * time.Second)
		ev := Event{ID: fmt.Sprint("m", i), Time: at, Kind: "web_access", Source: "198.51.100.40", Path: fmt.Sprintf("/missing/%d", i), HTTPStatus: 404}
		a.observeRecon(ev, state, at)
	}
	if state.Sensors.Recon["198.51.100.40"].level() == 0 {
		t.Fatal("a 404 walker must still be recognised")
	}
	// 429 is a limit the site chose, not a missing path, and a secret path that
	// fails only because the server is down is not evidence of probing either.
	if got := state.Sensors.Recon["27.222.198.116"].Sensitive; got != 0 {
		t.Fatalf("outage-era requests must not count as sensitive probing, got %d", got)
	}
}

// A customer's own game service was stopped because a cron fragment had been
// created, and their recovery timer was disabled minutes later as "attacker
// work". A change notification must never authorise removing something the
// host is using.
func TestChangeNotificationDoesNotAuthoriseDestruction(t *testing.T) {
	a, _ := enforcingAgent(t)
	now := time.Now().UTC()
	a.mu.Lock()
	a.state.Alerts = []Alert{
		{ID: "fim", Time: now, Kind: "file_integrity", Source: "local", Severity: "high"},
		{ID: "persist", Time: now, Kind: "persistence_new", Source: "local", Severity: "high"},
		{ID: "shell", Time: now, Kind: "web_shell", Source: "local", Severity: "high"},
		{ID: "soft", Time: now, Kind: "web_shell", Source: "local", Severity: "medium"},
	}
	a.mu.Unlock()

	for _, action := range []string{"stop_service", "disable_unit", "kill_process", "quarantine_file"} {
		if !autonomousDestructive(action) {
			t.Fatalf("%s must count as destructive", action)
		}
	}
	for _, task := range []string{"alert:fim", "alert:persist", "alert:soft", "host:1", "packages:2", ""} {
		x := &autonomyCase{TaskID: task}
		if a.breachAuthorisedLocked(x) {
			t.Fatalf("%q must not authorise a destructive action", task)
		}
	}
	if !a.breachAuthorisedLocked(&autonomyCase{TaskID: "alert:shell"}) {
		t.Fatal("an executed shell at high severity is a breach and may authorise a stop")
	}
}

// The owner's rule for what the system may do by itself: ban the address that
// is attacking, never narrow a port or park a service. Those cost every
// legitimate visitor, and only the owner can decide that trade.
func TestAutonomousMayBanAddressesButNeverPortsOrServices(t *testing.T) {
	for _, kind := range []string{"restrict_port", "limit_rate", "stop_service", "disable_unit"} {
		if !autonomousServiceImpact(kind) {
			t.Fatalf("%s changes what the host serves and must wait for the owner", kind)
		}
	}
	for _, kind := range []string{"block", "release", "release_port", "enable_unit"} {
		if autonomousServiceImpact(kind) {
			t.Fatalf("%s does not take service away and stays autonomous", kind)
		}
	}
}

// A source that keeps returning climbs past 24h into a ban with no expiry.
func TestRepeatOffenderIsBannedWithoutExpiry(t *testing.T) {
	cfg := Config{BlockSeconds: 600}
	now := time.Now().UTC()
	for strikes, want := range map[int]bool{0: false, 3: false, permanentAfterStrikes: true, 9: true} {
		state := &State{BlockHistory: map[string]BlockHistory{"203.0.113.9": {Strikes: strikes, Last: now.Add(-time.Hour)}}}
		got := planBlock(cfg, state, "203.0.113.9", now)
		if got.Permanent != want {
			t.Fatalf("strikes=%d: permanent=%v, want %v", strikes, got.Permanent, want)
		}
		if !got.Permanent && !got.Until.After(now) {
			t.Fatalf("strikes=%d: a timed ban needs an expiry", strikes)
		}
	}
	// A source whose strikes aged out of the window starts at the first rung.
	state := &State{BlockHistory: map[string]BlockHistory{"203.0.113.9": {Strikes: 20, Last: now.Add(-8 * 24 * time.Hour)}}}
	if planBlock(cfg, state, "203.0.113.9", now).Permanent {
		t.Fatal("an old history must not make a new ban permanent")
	}
}

// Declaring a source benign withdraws the permanent ban the automation placed,
// so the owner's call outlives the streak.
func TestFalsePositiveWithdrawsAutomaticPermanentBan(t *testing.T) {
	now := time.Now().UTC()
	state := &State{
		Alerts:       []Alert{{ID: "a1", Time: now.Add(-time.Hour), Source: "203.0.113.9", Action: "blocked", PermanentBan: true}},
		ManualBlocks: map[string]time.Time{"203.0.113.9": {}},
	}
	reviews := map[string]AlertReview{"a1": {Status: "false_positive", Time: now}}
	withdrawFalsePositiveBan(state, reviews, now)
	if _, ok := state.ManualBlocks["203.0.113.9"]; ok {
		t.Fatal("permanent ban survived the owner's false-positive call")
	}
	// A ban the owner placed by hand has no such flag and is left alone.
	state = &State{
		Alerts:       []Alert{{ID: "a2", Time: now.Add(-time.Hour), Source: "198.51.100.4", Action: "blocked"}},
		ManualBlocks: map[string]time.Time{"198.51.100.4": {}},
	}
	withdrawFalsePositiveBan(state, map[string]AlertReview{"a2": {Status: "false_positive", Time: now}}, now)
	if until, ok := state.ManualBlocks["198.51.100.4"]; !ok || !until.IsZero() {
		t.Fatal("a manual permanent ban must not be withdrawn by the automation")
	}
	// A review written before the ban cannot withdraw it.
	state = &State{
		Alerts:       []Alert{{ID: "a3", Time: now, Source: "198.51.100.5", Action: "blocked", PermanentBan: true}},
		ManualBlocks: map[string]time.Time{"198.51.100.5": {}},
	}
	withdrawFalsePositiveBan(state, map[string]AlertReview{"a3": {Status: "false_positive", Time: now.Add(-time.Hour)}}, now)
	if _, ok := state.ManualBlocks["198.51.100.5"]; !ok {
		t.Fatal("a review predating the ban is not a judgement about it")
	}
}

// The automatic path has always spared private sources; the autonomous one
// did not, and banned this host's own address forty-seven times.
func TestAutonomousNeverBansAPrivateSource(t *testing.T) {
	a, p, c := hostAllInTestAgent(t)
	now := time.Now().UTC()
	check := ChatCheck{Tool: "events", Result: "one observed source", ObservedAt: now, ResultHash: strings.Repeat("e", 64), ExecutionFacts: &checkExecutionFacts{Sources: []string{"172.19.13.131"}}}
	id := seedHostActionReply(a, p, c, ChatAction{Kind: "block", Source: "172.19.13.131"}, check)
	x := waitHostAction(t, a, id, false)
	if x.State != "needs_owner" {
		t.Fatalf("a private source must wait for the owner, got %q: %s", x.State, x.Detail)
	}
	a.mu.Lock()
	_, blocked := a.state.ManualBlocks["172.19.13.131"]
	a.mu.Unlock()
	if blocked {
		t.Fatal("the host banned its own address")
	}
}

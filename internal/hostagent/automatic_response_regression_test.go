package hostagent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

type automaticKernelProofRunner struct {
	*fakeRunner
	source  string
	present bool
	err     error
	probe   func()
	delay   time.Duration
}

func (r *automaticKernelProofRunner) Run(ctx context.Context, args []string, input string) ([]byte, error) {
	if r.probe != nil {
		r.probe()
	}
	if len(args) == 6 && args[0] == "-j" && args[1] == "list" && args[2] == "set" {
		r.calls = append(r.calls, strings.Join(args, " "))
		if r.delay > 0 {
			time.Sleep(r.delay)
		}
		if r.err != nil {
			return nil, r.err
		}
		elems := []any{}
		if r.present {
			elems = append(elems, map[string]any{"elem": map[string]any{"val": r.source}})
		}
		return json.Marshal(map[string]any{"nftables": []any{map[string]any{"set": map[string]any{"family": "inet", "table": nftTable, "name": args[5], "elem": elems}}}})
	}
	return r.fakeRunner.Run(ctx, args, input)
}

func automaticTestWrites(runner *fakeRunner, source string) int {
	return strings.Count(strings.Join(runner.calls, "\n"), "add element inet donghuang_host blocked_v4 { "+source+" timeout")
}

func automaticTestWebBatch(t *testing.T, a *Agent, source string, eventAt, processedAt time.Time, sequence int) {
	t.Helper()
	a.processMu.Lock()
	defer a.processMu.Unlock()
	a.mu.Lock()
	state := a.stateCopyLocked(a.effectiveCursorLocked())
	if state.Sensors.Clients == nil {
		state.Sensors.Clients = map[string]ClientObservation{}
	}
	a.mu.Unlock()
	scanners := map[string]bool{}
	for i := 0; i < webProbeBlockThreshold; i++ {
		ev := Event{ID: fmt.Sprintf("probe-%d-%d", sequence, i), Kind: "web_probe", Source: source,
			Time: eventAt.Add(time.Duration(i) * time.Millisecond), Port: 8080, AssetIDs: []string{"web"},
			Path: "/.env", Summary: "isolated probe observation"}
		a.applyWebObservation(ev, &state, processedAt, scanners, func() {})
	}
	if err := a.commitEvidence(state, processedAt); err != nil {
		t.Fatal(err)
	}
	a.autoBlockWebSources(context.Background(), scanners, processedAt)
}

func TestAutomaticWebReblocksFreshPostExpiryEvidence(t *testing.T) {
	a, runner := enforcingAgent(t)
	now, source := time.Now().UTC(), "203.0.113.77"
	a.config.BlockSeconds = 60
	a.state.Sensors.LearningUntil = now.Add(5 * time.Minute)
	automaticTestWebBatch(t, a, source, now, now, 1)
	if automaticTestWrites(runner, source) != 1 || len(a.state.Alerts) != 1 || a.state.Alerts[0].Action != "blocked" {
		t.Fatalf("fresh probes must reach the kernel even during baseline learning: %+v", a.state.Alerts)
	}
	first := a.state.Alerts[0]
	// Still within the ten-minute alert merge window, but these events happened
	// after the actual first expiry. They need their own receipt and response.
	later := now.Add(61 * time.Second)
	automaticTestWebBatch(t, a, source, later, later, 2)
	if automaticTestWrites(runner, source) != 2 || len(a.state.Alerts) != 2 {
		t.Fatalf("new post-expiry probes were not blocked: writes=%d alerts=%+v", automaticTestWrites(runner, source), a.state.Alerts)
	}
	if a.state.Alerts[0].ID != first.ID || a.state.Alerts[0].Action != "blocked" || !a.state.Alerts[0].Expires.Equal(first.Expires) || !a.state.Alerts[0].Time.Equal(first.Time) {
		t.Fatal("the historical automatic receipt was overwritten")
	}
	second := a.state.Alerts[1]
	// The repeat moved the source one rung up the ladder: the configured
	// minute became an hour, not twice the minute.
	if second.Action != "blocked" || second.ActionReused || !second.Expires.Equal(later.Add(time.Hour)) || a.state.Blocks[source] != second.Expires {
		t.Fatalf("second response must carry the escalated expiry: %+v", second)
	}
}

func TestAutomaticWebDoesNotReblockLiveOrOldEvidence(t *testing.T) {
	for _, tc := range []struct {
		name      string
		eventAge  time.Duration
		processAt time.Duration
	}{
		{"still active", 10 * time.Second, 10 * time.Second},
		{"pre-expiry evidence processed late", 30 * time.Second, 70 * time.Second},
		{"stale post-expiry log", 61 * time.Second, 7 * time.Minute},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, runner := enforcingAgent(t)
			now, source := time.Now().UTC(), "203.0.113.77"
			a.config.BlockSeconds = 60
			automaticTestWebBatch(t, a, source, now, now, 1)
			until := a.state.Blocks[source]
			automaticTestWebBatch(t, a, source, now.Add(tc.eventAge), now.Add(tc.processAt), 2)
			if automaticTestWrites(runner, source) != 1 || !a.state.Blocks[source].Equal(until) {
				t.Fatal("live rule or old event was submitted again")
			}
		})
	}
}

func TestAutomaticWebLearningPreservesProtectedAndReplayBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name, source string
		replay       bool
	}{
		{"management", "198.51.100.1", false},
		{"private proxy", "10.0.0.5", false},
		{"replay", "203.0.113.77", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, runner := enforcingAgent(t)
			now := time.Now().UTC()
			a.state.Sensors.LearningUntil = now.Add(5 * time.Minute)
			a.status.Replay = tc.replay
			automaticTestWebBatch(t, a, tc.source, now, now, 1)
			if automaticTestWrites(runner, tc.source) != 0 || len(a.state.Blocks) != 0 || len(a.state.Alerts) == 0 {
				t.Fatal("learning exemption must preserve alert evidence without granting protected/replay enforcement")
			}
		})
	}
}

func TestAutomaticWebRetainedExpiryRejectsLateEvidenceAfterBlockPruning(t *testing.T) {
	a, runner := enforcingAgent(t)
	now, source := time.Now().UTC(), "203.0.113.77"
	a.config.BlockSeconds = 1200
	automaticTestWebBatch(t, a, source, now, now, 1)
	later := now.Add(1201 * time.Second)
	a.mu.Lock()
	state := a.stateCopyLocked(a.effectiveCursorLocked())
	state.Blocks = permittedBlocks(a.config, state.Blocks, later)
	a.mu.Unlock()
	if err := a.commitEvidence(state, later); err != nil {
		t.Fatal(err)
	}
	if _, exists := a.state.Blocks[source]; exists {
		t.Fatal("fixture did not prune the expired active-block entry")
	}
	// This request is recent enough to read and beyond the merge window, but
	// actually occurred before the original block expired. The retained receipt
	// must still stop it from causing a new ban after active-state pruning.
	automaticTestWebBatch(t, a, source, now.Add(1190*time.Second), later, 2)
	if automaticTestWrites(runner, source) != 1 || len(a.state.Blocks) != 0 {
		t.Fatal("pre-expiry evidence reblocked after active-state pruning")
	}
}

func TestAutomaticSSHRespondsDuringLearningAndAfterExpiry(t *testing.T) {
	for _, tc := range []struct {
		name, source string
		replay       bool
		wantBlocks   int
	}{
		{"attacker", "203.0.113.77", false, 2},
		{"protected", "198.51.100.1", false, 0},
		{"replay", "203.0.113.77", true, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, runner := enforcingAgent(t)
			now := time.Now().UTC()
			a.config.BlockSeconds = 60
			a.detector = NewDetector(a.config)
			a.state.Sensors.LearningUntil = now.Add(5 * time.Minute)
			a.status.Replay = tc.replay
			for batch := 0; batch < 2; batch++ {
				for i := 0; i < a.config.FailureThreshold; i++ {
					at := now.Add(time.Duration(batch)*70*time.Second + time.Duration(i)*time.Second)
					message := "Failed password for invalid user admin from " + tc.source + " port 50231 ssh2"
					if err := a.Process(context.Background(), journalLine(batch*100+i+1, at, message, nil), at); err != nil {
						t.Fatal(err)
					}
				}
			}
			if writes := automaticTestWrites(runner, tc.source); writes != tc.wantBlocks {
				t.Fatalf("actual kernel block writes=%d, want %d; alerts=%+v", writes, tc.wantBlocks, a.state.Alerts)
			}
			if len(a.state.Alerts) != 2 {
				t.Fatalf("learning swallowed deterministic auth alerts: %+v", a.state.Alerts)
			}
		})
	}
}

func TestLearningStillSuppressesBaselineNoise(t *testing.T) {
	a, _ := enforcingAgent(t)
	now := time.Now().UTC()
	a.mu.Lock()
	defer a.mu.Unlock()
	state := a.stateCopyLocked(a.effectiveCursorLocked())
	state.Sensors.LearningUntil = now.Add(time.Minute)
	for i, kind := range []string{"persistence_new", "persistence_changed", "temporary_script", "suspicious_process"} {
		a.addObservationLocked(&state, Event{ID: fmt.Sprint("baseline-", i), Time: now, Kind: kind, Source: "local"}, "medium")
	}
	if len(state.Events) != 4 || len(state.Alerts) != 0 {
		t.Fatal("learning must retain baseline evidence without noisy alerts")
	}
	for i, kind := range []string{"web_probe", "web_login_failure"} {
		a.addObservationLocked(&state, Event{ID: fmt.Sprint("attack-", i), Time: now, Kind: kind, Source: "203.0.113.77"}, "medium")
	}
	if len(state.Alerts) != 2 {
		t.Fatal("learning must not hide incoming probe/auth evidence")
	}
}

func TestAutomaticSSHKeepsLiveEscalatedRestriction(t *testing.T) {
	a, runner := enforcingAgent(t)
	now, source := time.Now().UTC(), "203.0.113.77"
	a.config.BlockSeconds = 60
	a.detector = NewDetector(a.config)
	runner.table = true
	a.firewall.Runner = &automaticKernelProofRunner{fakeRunner: runner, source: source, present: true}
	for batch, delay := range []time.Duration{0, 70 * time.Second, 180 * time.Second, 191 * time.Second} {
		for i := 0; i < a.config.FailureThreshold; i++ {
			at := now.Add(delay + time.Duration(i)*time.Second)
			message := "Failed password for admin from " + source + " port 50231 ssh2"
			if err := a.Process(context.Background(), journalLine(batch*100+i+1, at, message, nil), at); err != nil {
				t.Fatal(err)
			}
		}
		if batch == 2 {
			// The second block was the ladder's second rung, so the live
			// restriction still has most of an hour left and is kept as is.
			if automaticTestWrites(runner, source) != 2 || !a.state.Blocks[source].Equal(now.Add(70*time.Second+time.Hour)) || a.state.Alerts[2].Action != "blocked" || !a.state.Alerts[2].ActionReused || !strings.Contains(a.state.Alerts[2].ActionDetail, "未重复提交") {
				t.Fatalf("new evidence must retain the live escalated restriction: %+v", a.state.Alerts)
			}
			// Waiting out an hour of kernel protection is not something a test
			// can do, so the restriction is aged to just before the next batch
			// tests it. The receipts above are untouched: only the live
			// restriction is aged, which is what an hour of waiting would do.
			a.state.Blocks[source] = now.Add(179 * time.Second)
			// The detector stays quiet while a restriction is live, which is
			// now most of an hour. Age its window as an expiry would.
			a.detector.rearmAfterRestriction(source, "ssh_bruteforce", a.state.Blocks[source])
		}
	}
	// Reused receipts are not bans: the source is on its third rung, not its
	// fourth, so this block must be six hours rather than a day.
	last := a.state.Alerts[len(a.state.Alerts)-1]
	held := a.state.Blocks[source].Sub(last.Time)
	if automaticTestWrites(runner, source) != 3 || a.status.Network != "active" || last.Action != "blocked" || last.ActionReused || a.state.Blocks[source] != last.Expires || held < 6*time.Hour || held > 6*time.Hour+2*time.Minute {
		t.Fatalf("fresh post-expiry attack must reblock without counting the reused receipt twice (held %s): %+v", held, a.state.Alerts)
	}
}

func TestAutomaticSSHExpiryDuringProofDoesNotDisableNetwork(t *testing.T) {
	a, runner := enforcingAgent(t)
	now, source := time.Now().UTC(), "203.0.113.77"
	a.config.BlockSeconds = 60
	a.detector = NewDetector(a.config)
	originalExpiry := now.Add(1500 * time.Millisecond)
	a.state.Blocks[source] = originalExpiry
	runner.table = true
	a.firewall.Runner = &automaticKernelProofRunner{fakeRunner: runner, source: source, delay: 1600 * time.Millisecond}
	for i := 0; i < a.config.FailureThreshold; i++ {
		at := time.Now().UTC()
		message := "Failed password for admin from " + source + " port 50231 ssh2"
		if err := a.Process(context.Background(), journalLine(i+1, at, message, nil), at); err != nil {
			t.Fatal(err)
		}
	}
	if len(a.state.Alerts) != 1 || a.state.Alerts[0].Action != "observe" || a.state.Alerts[0].ActionReused || !strings.Contains(a.state.Alerts[0].ActionDetail, "已到期") || a.status.Network != "active" || automaticTestWrites(runner, source) != 0 {
		t.Fatalf("natural expiry must not become failed protection or renewed authority: %+v", a.state.Alerts)
	}
	if remaining := time.Until(originalExpiry); remaining > 0 {
		time.Sleep(remaining + time.Millisecond)
	}
	for i := 0; i < a.config.FailureThreshold; i++ {
		at := time.Now().UTC()
		message := "Failed password for admin from " + source + " port 50231 ssh2"
		if err := a.Process(context.Background(), journalLine(100+i, at, message, nil), at); err != nil {
			t.Fatal(err)
		}
	}
	if len(a.state.Alerts) != 2 || a.state.Alerts[1].Action != "blocked" || a.state.Alerts[1].ActionReused || automaticTestWrites(runner, source) != 1 || a.status.Network != "active" {
		t.Fatalf("fresh post-expiry attack must not wait out an artificial cooldown: %+v", a.state.Alerts)
	}
}

func TestAutomaticSSHReuseIdentifiesManualAndPermanentRestrictions(t *testing.T) {
	for _, permanent := range []bool{false, true} {
		t.Run(fmt.Sprint("permanent=", permanent), func(t *testing.T) {
			a, runner := enforcingAgent(t)
			now, source := time.Now().UTC(), "203.0.113.77"
			until := now.Add(30 * time.Minute)
			if permanent {
				until = time.Time{}
			}
			a.state.ManualBlocks[source] = until
			runner.table = true
			a.firewall.Runner = &automaticKernelProofRunner{fakeRunner: runner, source: source, present: true}
			for i := 0; i < a.config.FailureThreshold; i++ {
				at := now.Add(time.Duration(i) * time.Second)
				message := "Failed password for admin from " + source + " port 50231 ssh2"
				if err := a.Process(context.Background(), journalLine(i+1, at, message, nil), at); err != nil {
					t.Fatal(err)
				}
			}
			if automaticTestWrites(runner, source) != 0 || len(a.state.Alerts) != 1 {
				t.Fatalf("existing restriction should not cause new kernel mutation: %+v", a.state.Alerts)
			}
			alert := a.state.Alerts[0]
			if !alert.ActionReused || alert.Action != "blocked" || !alert.Expires.Equal(until) || !strings.Contains(alert.ActionDetail, "沿用既有") || permanent && !strings.Contains(alert.ActionDetail, "永久") {
				t.Fatalf("reused manual restriction must be identified: %+v", alert)
			}
			if blockSeconds(a.config, &a.state, source) != a.config.BlockSeconds {
				t.Fatal("reused manual restriction increased automatic escalation")
			}
		})
	}
}

func TestAutomaticSSHExistingRuleNeedsFreshKernelProof(t *testing.T) {
	for _, scenario := range []string{"present", "automatic_missing", "manual_missing", "timeout", "foreign_owner"} {
		t.Run(scenario, func(t *testing.T) {
			a, runner := enforcingAgent(t)
			now, source := time.Now().UTC(), "203.0.113.77"
			until := now.Add(4 * time.Minute)
			if scenario == "manual_missing" {
				a.state.ManualBlocks[source] = time.Time{}
			} else {
				a.state.Blocks[source] = until
			}
			runner.table = true
			proof := &automaticKernelProofRunner{fakeRunner: runner, source: source, present: scenario == "present"}
			if scenario == "timeout" {
				proof.err = context.DeadlineExceeded
			}
			if scenario == "foreign_owner" {
				runner.foreign = true
			}
			proof.probe = func() {
				if !a.mu.TryLock() {
					t.Fatal("kernel proof or write ran under public state mutex")
				}
				a.mu.Unlock()
			}
			a.firewall.Runner = proof
			for i := 0; i < a.config.FailureThreshold; i++ {
				at := now.Add(time.Duration(i) * time.Second)
				message := "Failed password for admin from " + source + " port 50231 ssh2"
				if err := a.Process(context.Background(), journalLine(i+1, at, message, nil), at); err != nil {
					t.Fatal(err)
				}
			}
			alert := a.state.Alerts[len(a.state.Alerts)-1]
			switch scenario {
			case "present":
				if alert.Action != "blocked" || !alert.ActionReused || automaticTestWrites(runner, source) != 0 || !alert.Expires.Equal(until) {
					t.Fatal("present kernel rule should be reused with original expiry", alert)
				}
			case "automatic_missing":
				if alert.Action != "blocked" || alert.ActionReused || automaticTestWrites(runner, source) != 1 || !alert.Expires.Equal(until) || !strings.Contains(alert.ActionDetail, "期限未延长") {
					t.Fatal("missing authorized automatic element should be restored for remaining TTL", alert)
				}
			default:
				if alert.Action != "failed" || alert.ActionReused || automaticTestWrites(runner, source) != 0 || a.currentSourceProtection(source).State != "unknown" {
					t.Fatal("unproven rule must not appear reused or be silently recreated", alert)
				}
			}
		})
	}
}

func TestLearningAttackAlertsDoNotExpandAutomaticActions(t *testing.T) {
	for _, kind := range []string{"port_scan", "ssh_spray", "ssh_success_after_failures"} {
		t.Run(kind, func(t *testing.T) {
			a, runner := enforcingAgent(t)
			now := time.Now().UTC()
			a.state.Sensors.LearningUntil = now.Add(5 * time.Minute)
			process := func(i int, message string, metadata map[string]string) {
				t.Helper()
				at := now.Add(time.Duration(i) * time.Second)
				if err := a.Process(context.Background(), journalLine(i+1, at, message, metadata), at); err != nil {
					t.Fatal(err)
				}
			}
			switch kind {
			case "port_scan":
				for i := 0; i < a.config.ScanPorts; i++ {
					process(i, fmt.Sprintf("DH-PROBE IN=eth0 OUT= SRC=203.0.113.77 DST=10.0.0.2 PROTO=TCP SPT=2345 DPT=%d SYN", 1000+i), map[string]string{"_TRANSPORT": "kernel"})
				}
			case "ssh_spray":
				for i := 0; i < sprayFailures; i++ {
					process(i, fmt.Sprintf("Failed password for admin from 203.0.113.%d port 50231 ssh2", 70+i%spraySources), nil)
				}
			case "ssh_success_after_failures":
				for i := 0; i < a.config.FailureThreshold; i++ {
					process(i, "Failed password for admin from 203.0.113.77 port 50231 ssh2", nil)
				}
				process(a.config.FailureThreshold, "Accepted password for admin from 203.0.113.77 port 50231 ssh2", nil)
			}
			found := false
			for _, alert := range a.state.Alerts {
				if alert.Kind == kind {
					found = alert.Action == "observe"
				}
			}
			wantWrites := 0
			if kind == "ssh_success_after_failures" {
				wantWrites = 1 // The preceding brute-force, never the successful login.
			}
			if !found || automaticTestWrites(runner, "203.0.113.77") != wantWrites {
				t.Fatalf("learning exemption expanded execution or hid %s: %+v", kind, a.state.Alerts)
			}
		})
	}
}

func TestInboxOldAutomaticBlockCannotMaskNewFailure(t *testing.T) {
	for _, live := range []bool{false, true} {
		t.Run(fmt.Sprint("restriction_live=", live), func(t *testing.T) {
			a, _ := enforcingAgent(t)
			now, source := time.Now().UTC(), "93.184.216.40"
			alerts := []Alert{
				Alert{ID: "old", Kind: "ssh_bruteforce", Source: source, Severity: "high", Time: now.Add(-2 * time.Hour), Action: "blocked", Expires: now.Add(-time.Hour)},
				Alert{ID: "new", Kind: "ssh_bruteforce", Source: source, Severity: "high", Time: now.Add(-time.Second), Action: "failed", ActionDetail: "kernel execution failed"},
			}
			if live {
				alerts = append(alerts, Alert{ID: "reused", Kind: "ssh_bruteforce", Source: source, Severity: "high", Time: now, Action: "blocked", ActionReused: true, Expires: now.Add(time.Hour)})
			}
			seedAlerts(t, a, alerts...)
			a.mu.Lock()
			if live {
				a.state.ManualBlocks[source] = now.Add(time.Hour)
			}
			groups := a.inboxLocked(now)
			a.mu.Unlock()
			counts := inboxCounts(groups)
			if counts["needs_you"] == 0 {
				t.Fatalf("old success hid a newer response failure: %+v", groups)
			}
			found := false
			for _, g := range groups {
				if stringIn(g.AlertIDs, "new") {
					found = g.Risk == riskAttention && strings.Contains(g.Explain, "失败")
				}
			}
			if !found {
				t.Fatalf("new failure lacks a visible decision: %+v", groups)
			}
		})
	}
}

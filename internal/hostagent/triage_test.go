package hostagent

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"
)

func TestRetentionKeepsAlertEvidenceAheadOfBulkTelemetry(t *testing.T) {
	now := time.Now().UTC()
	state := State{Reviews: map[string]AlertReview{"open-alert": {}, "closed-alert": {Status: "resolved"}}}
	state.Events = append(state.Events, Event{ID: "open-evidence", Kind: "web_shell", Time: now}, Event{ID: "closed-evidence", Kind: "port_scan", Time: now}, Event{ID: "plain", Kind: "ssh_failure", Time: now})
	for i := 0; i < maxHostEvents; i++ {
		state.Events = append(state.Events, Event{ID: fmt.Sprintf("exec-%d", i), Kind: "audit_exec", Time: now})
	}
	state.Alerts = []Alert{{ID: "open-alert", Evidence: []string{"open-evidence"}}, {ID: "closed-alert", Evidence: []string{"closed-evidence"}}}
	trimEvents(&state)
	if len(state.Events) != eventTrimTarget {
		t.Fatalf("retained %d events, want %d", len(state.Events), eventTrimTarget)
	}
	have := map[string]bool{}
	for _, e := range state.Events {
		have[e.ID] = true
	}
	if !have["open-evidence"] || !have["closed-evidence"] || !have["plain"] {
		t.Fatalf("alert evidence or non-bulk event evicted before bulk telemetry")
	}
	if have["exec-0"] || !have[fmt.Sprintf("exec-%d", maxHostEvents-1)] {
		t.Fatalf("bulk telemetry must be evicted oldest first")
	}
	if state.Events[0].ID != "open-evidence" {
		t.Fatalf("retention must preserve chronological order")
	}
}

func TestRetentionStillBoundedWhenEverythingIsEvidence(t *testing.T) {
	state := State{Reviews: map[string]AlertReview{}}
	alert := Alert{ID: "a"}
	for i := 0; i < maxHostEvents+50; i++ {
		id := fmt.Sprintf("e-%d", i)
		state.Events = append(state.Events, Event{ID: id, Kind: "web_shell"})
		alert.Evidence = append(alert.Evidence, id)
	}
	state.Alerts = []Alert{alert}
	trimEvents(&state)
	if len(state.Events) != eventTrimTarget || state.Events[0].ID != fmt.Sprintf("e-%d", maxHostEvents+50-eventTrimTarget) {
		t.Fatalf("pinned evidence must still respect the hard bound, oldest first: %d", len(state.Events))
	}
}

func TestAlertTrimEvictsClosedBeforeOpen(t *testing.T) {
	state := State{Reviews: map[string]AlertReview{}}
	for i := 0; i < maxHostAlerts+1; i++ {
		id := fmt.Sprintf("a-%d", i)
		state.Alerts = append(state.Alerts, Alert{ID: id})
		if i >= 100 {
			state.Reviews[id] = AlertReview{Status: "suppressed"}
		}
	}
	trimAlerts(&state)
	if len(state.Alerts) != alertTrimTarget {
		t.Fatalf("retained %d alerts", len(state.Alerts))
	}
	for i := 0; i < 100; i++ {
		if state.Alerts[i].ID != fmt.Sprintf("a-%d", i) {
			t.Fatalf("open alerts must survive while closed alerts remain evictable")
		}
	}
}

func seedAlerts(t *testing.T, a *Agent, alerts ...Alert) {
	t.Helper()
	a.mu.Lock()
	state := a.stateCopyLocked(a.effectiveCursorLocked())
	a.mu.Unlock()
	for _, alert := range alerts {
		state.Events = append(state.Events, Event{ID: alert.ID + "-e", Kind: alert.Kind, Time: alert.Time})
		alert.Evidence = []string{alert.ID + "-e"}
		state.Alerts = append(state.Alerts, alert)
	}
	if err := a.commitEvidence(state, time.Now()); err != nil {
		t.Fatal(err)
	}
}

func TestSuppressionRulesScopeSafetyAndPersistence(t *testing.T) {
	a, path := newConfiguredAgent(t)
	now := time.Now().UTC().Add(-time.Minute)
	seedAlerts(t, a,
		Alert{ID: "probe-old", Kind: "web_probe", Source: "198.51.100.7", Severity: "medium", AssetIDs: []string{"tcp:0.0.0.0:80"}, Time: now},
		Alert{ID: "probe-other", Kind: "web_probe", Source: "198.51.100.8", Severity: "medium", AssetIDs: []string{"tcp:0.0.0.0:80"}, Time: now},
		Alert{ID: "shell", Kind: "web_shell", Source: "local", Severity: "high", Time: now},
		Alert{ID: "critical", Kind: "web_probe", Source: "198.51.100.9", Severity: "critical", Time: now},
		Alert{ID: "correlated", Kind: "web_probe", Source: "198.51.100.10", Severity: "high", Time: now, RiskEvidence: []RiskEvidence{{CVE: "CVE-2024-7347"}}},
	)
	ctx := context.Background()
	if _, err := a.Suppress(ctx, SuppressionRequest{AlertID: "probe-old", MatchSource: true, TTL: 86400, Reason: "内部巡检"}, 0); !errors.Is(err, ErrHostConfigConflict) {
		t.Fatalf("missing If-Match must conflict: %v", err)
	}
	for _, id := range []string{"shell", "critical", "correlated"} {
		if _, err := a.Suppress(ctx, SuppressionRequest{AlertID: id, TTL: 86400, Reason: "x"}, a.revision); err == nil {
			t.Fatalf("%s must not be suppressible", id)
		}
	}
	if _, err := a.Suppress(ctx, SuppressionRequest{AlertID: "probe-old", TTL: 60, Reason: "x"}, a.revision); err == nil {
		t.Fatal("TTL below one hour must be rejected")
	}
	receipt, err := a.Suppress(ctx, SuppressionRequest{AlertID: "probe-old", MatchSource: true, TTL: 86400, Reason: "内部巡检", ApplyExisting: true}, a.revision)
	if err != nil || receipt.Kind != "suppression_create" {
		t.Fatalf("create failed: %v %+v", err, receipt)
	}
	if a.state.Reviews["probe-old"].Status != "suppressed" || a.state.Reviews["probe-other"].Status == "suppressed" {
		t.Fatalf("source-scoped rule matched wrong alerts: %+v", a.state.Reviews)
	}
	seedAlerts(t, a,
		Alert{ID: "probe-new", Kind: "web_probe", Source: "198.51.100.7", Severity: "medium", Time: time.Now().UTC()},
		Alert{ID: "probe-new-other", Kind: "web_probe", Source: "203.0.113.5", Severity: "medium", Time: time.Now().UTC()},
	)
	if a.state.Reviews["probe-new"].Status != "suppressed" || a.state.Reviews["probe-new-other"].Status != "" {
		t.Fatalf("new alerts not evaluated against rule: %+v", a.state.Reviews)
	}
	c, _ := LoadConfig(path)
	b, err := NewWithConfig(c, filepath.Dir(a.path), false, path)
	if err != nil {
		t.Fatal(err)
	}
	if len(b.state.Suppressions) != 1 || b.state.Suppressions[0].Hits != 2 {
		t.Fatalf("rule not durable: %+v", b.state.Suppressions)
	}
	if _, err := b.Suppress(ctx, SuppressionRequest{RevokeID: b.state.Suppressions[0].ID, Reason: "巡检结束"}, b.revision); err != nil {
		t.Fatal(err)
	}
	seedAlerts(t, b, Alert{ID: "probe-after", Kind: "web_probe", Source: "198.51.100.7", Severity: "medium", Time: time.Now().UTC()})
	if b.state.Reviews["probe-after"].Status != "" || b.state.Reviews["probe-new"].Status != "suppressed" {
		t.Fatalf("revocation must stop future suppression without reopening history")
	}
}

func TestBulkReviewValidationAndReceipt(t *testing.T) {
	a, _ := newConfiguredAgent(t)
	seedAlerts(t, a, Alert{ID: "x", Kind: "port_scan", Severity: "medium", Time: time.Now()}, Alert{ID: "y", Kind: "port_scan", Severity: "medium", Time: time.Now()})
	ctx := context.Background()
	many := make([]string, 201)
	for i := range many {
		many[i] = "x"
	}
	for _, req := range []BulkReviewRequest{{IDs: []string{"x"}, Status: "delete", Reason: "r"}, {IDs: many, Status: "resolve", Reason: "r"}, {IDs: []string{"x"}, Status: "resolve"}} {
		if _, err := a.BulkReview(ctx, req, a.revision); err == nil {
			t.Fatalf("invalid request accepted: %+v", req.Status)
		}
	}
	if _, err := a.BulkReview(ctx, BulkReviewRequest{IDs: []string{"x"}, Status: "resolve", Reason: "r"}, a.revision+1); !errors.Is(err, ErrHostConfigConflict) {
		t.Fatalf("stale revision accepted: %v", err)
	}
	receipt, err := a.BulkReview(ctx, BulkReviewRequest{IDs: []string{"x", "y", "gone"}, Status: "false_positive", Reason: "测试流量"}, a.revision)
	if err != nil || receipt.Kind != "bulk_false_positive" {
		t.Fatalf("bulk review failed: %v", err)
	}
	if a.state.Reviews["x"].Status != "false_positive" || a.state.Reviews["y"].Status != "false_positive" || len(a.state.Events) != 2 {
		t.Fatalf("reviews not applied or evidence removed: %+v", a.state.Reviews)
	}
}

// Regressions from the independent review.
func TestSuppressedAlertCannotHideEscalation(t *testing.T) {
	now := time.Now().UTC()
	rule := SuppressionRule{ID: fmt.Sprintf("%032x", 1), Kind: "web_probe", Source: "198.51.100.10", Created: now.Add(-time.Hour), Expires: now.Add(time.Hour)}
	state := State{Alerts: []Alert{{ID: "old", Kind: "web_probe", Source: "198.51.100.10", AssetIDs: []string{"asset"}, Severity: "medium", Time: now.Add(-time.Minute), Evidence: []string{"old-event"}}}, Reviews: map[string]AlertReview{"old": {Status: "suppressed"}}, Suppressions: []SuppressionRule{rule}}
	mergeObservationAlert(&state, Alert{ID: "new", Kind: "web_probe", Source: "198.51.100.10", AssetIDs: []string{"asset"}, Severity: "critical", Time: now, Evidence: []string{"new-event"}, RiskEvidence: []RiskEvidence{{CVE: "SYNTHETIC"}}})
	numberEvents(&state)
	if len(state.Alerts) != 2 || !openReview(&state, "new") || state.Alerts[0].Severity != "medium" || len(state.Alerts[0].RiskEvidence) != 0 {
		t.Fatalf("escalation folded into a suppressed alert: %+v %+v", state.Alerts, state.Reviews)
	}
	quiet := State{Alerts: []Alert{state.Alerts[0]}, Reviews: map[string]AlertReview{"old": {Status: "suppressed"}}, Suppressions: []SuppressionRule{rule}}
	mergeObservationAlert(&quiet, Alert{ID: "same", Kind: "web_probe", Source: "198.51.100.10", AssetIDs: []string{"asset"}, Severity: "medium", Time: now, Evidence: []string{"same-event"}})
	if len(quiet.Alerts) != 1 || quiet.Alerts[0].Count != 2 {
		t.Fatalf("matching noise must still fold into the suppressed alert: %+v", quiet.Alerts)
	}
}

func TestRevokedOrExpiredRuleStopsFolding(t *testing.T) {
	for _, mode := range []string{"revoked", "expired"} {
		now := time.Now().UTC()
		state := State{Alerts: []Alert{{ID: "old", Kind: "web_probe", Source: "198.51.100.10", AssetIDs: []string{"asset"}, Severity: "medium", Time: now.Add(-time.Minute), Evidence: []string{"old-event"}}}, Reviews: map[string]AlertReview{"old": {Status: "suppressed"}}}
		if mode == "expired" {
			state.Suppressions = []SuppressionRule{{ID: fmt.Sprintf("%032x", 1), Kind: "web_probe", Created: now.Add(-time.Hour), Expires: now.Add(-time.Second)}}
		}
		mergeObservationAlert(&state, Alert{ID: "new", Kind: "web_probe", Source: "198.51.100.10", AssetIDs: []string{"asset"}, Severity: "medium", Time: now, Evidence: []string{"new-event"}})
		numberEvents(&state)
		if len(state.Alerts) != 2 || !openReview(&state, "new") || state.Reviews["old"].Status != "suppressed" {
			t.Fatalf("%s rule still hides new observations: %+v", mode, state.Reviews)
		}
	}
}

func TestNewObservationKeepsItsEvidenceAtCapacity(t *testing.T) {
	now := time.Now().UTC()
	state := State{Reviews: map[string]AlertReview{}}
	for i := 0; i < 100; i++ {
		alert := Alert{ID: fmt.Sprintf("old-alert-%d", i), Kind: "web_probe", Time: now.Add(-time.Minute), Severity: "medium"}
		for j := 0; j < 100; j++ {
			id := fmt.Sprintf("old-event-%d-%d", i, j)
			state.Events = append(state.Events, Event{ID: id, Kind: "web_probe", Time: now.Add(-time.Minute)})
			alert.Evidence = append(alert.Evidence, id)
		}
		state.Alerts = append(state.Alerts, alert)
	}
	a := &Agent{}
	a.addObservationLocked(&state, Event{ID: "new-critical", Kind: "web_shell", Source: "local", Time: now}, "critical")
	numberEvents(&state)
	found := false
	for _, e := range state.Events {
		found = found || e.ID == "new-critical"
	}
	if !found || len(state.Events) != eventTrimTarget {
		t.Fatalf("new critical alert lost its evidence: found=%v events=%d", found, len(state.Events))
	}
}

func TestJournalAlertKeepsEvidenceAtCapacity(t *testing.T) {
	a, _ := newConfiguredAgent(t)
	now := time.Now().UTC()
	a.mu.Lock()
	state := a.stateCopyLocked(a.effectiveCursorLocked())
	a.mu.Unlock()
	alert := Alert{ID: "pinned", Kind: "port_scan", Severity: "medium", Time: now}
	for i := 0; i < maxHostEvents; i++ {
		id := fmt.Sprintf("pinned-%d", i)
		state.Events = append(state.Events, Event{ID: id, Kind: "web_probe", Time: now.Add(-time.Hour)})
		alert.Evidence = append(alert.Evidence, id)
	}
	state.Alerts = append(state.Alerts, alert)
	if err := a.commitEvidence(state, now); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 8; i++ {
		if err := a.Process(context.Background(), journalLine(i, now, "Failed password for admin from 203.0.113.4 port 5555 ssh2", nil), now); err != nil {
			t.Fatal(err)
		}
	}
	var brute *Alert
	for i := range a.state.Alerts {
		if a.state.Alerts[i].Kind == "ssh_bruteforce" {
			brute = &a.state.Alerts[i]
		}
	}
	if brute == nil {
		t.Fatal("threshold alert not raised")
	}
	// The triggering record is referenced before trimming and must survive.
	// Earlier failures were unreferenced while the store was saturated with
	// open-alert evidence; they may rotate out and are reported as missing.
	have := map[string]bool{}
	for _, e := range a.state.Events {
		have[e.ID] = true
	}
	trigger := brute.Evidence[len(brute.Evidence)-1]
	if !have[trigger] || len(a.state.Events) > maxHostEvents {
		t.Fatalf("triggering evidence %s evicted while recording the alert", trigger)
	}
	detail, ok := a.alertDetail(brute.ID)
	if !ok || detail["missing_evidence"].(int)+len(detail["evidence"].([]Event)) != len(brute.Evidence) {
		t.Fatalf("missing evidence must be reported, not hidden: %+v", detail)
	}
}

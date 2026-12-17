package hostagent

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
)

// Feed benign access-log text into the parser, aggregation and durable response
// paths. No HTTP request is sent; only firewall system calls are substituted.
func TestManagementWebObservationAcrossPolicyChanges(t *testing.T) {
	a, runner := enforcingAgent(t)
	const source = "198.51.100.1"
	now := time.Now().UTC().Truncate(time.Second)
	sequence := 0
	feed := func(n int) {
		t.Helper()
		a.processMu.Lock()
		defer a.processMu.Unlock()
		a.mu.Lock()
		state := a.stateCopyLocked(a.effectiveCursorLocked())
		a.mu.Unlock()
		candidates := map[string]bool{}
		for i := 0; i < n; i++ {
			sequence++
			at := now.Add(time.Duration(sequence) * time.Millisecond)
			line := fmt.Sprintf(`{"remote_addr":%q,"request_method":"GET","request_uri":"/health","http_user_agent":"nuclei test fixture","status":404,"time_iso8601":%q}`, source, at.Format(time.RFC3339Nano))
			e, ok := parseWebLine([]byte(line), "auto", at)
			if !ok || e.Kind != "web_probe" {
				t.Fatal("fixture was not classified by the parser")
			}
			e.ID = fmt.Sprint("observed-", sequence)
			a.applyWebObservation(e, &state, at, candidates, func() {})
		}
		if err := a.commitEvidence(state, now); err != nil {
			t.Fatal(err)
		}
		a.autoBlockWebSources(context.Background(), candidates, now.Add(time.Duration(sequence)*time.Millisecond))
	}
	setPolicy := func(entries ...string) {
		t.Helper()
		c := a.config.Clone()
		c.ManagementAllowlist = entries
		if err := a.UpdateConfig(context.Background(), c, a.revision, runner); err != nil {
			t.Fatal(err)
		}
	}
	feed(webProbeBlockThreshold)
	first := a.state.Alerts[0]
	if first.Action != "protected" || !strings.Contains(first.ActionDetail, "白名单") || len(first.Evidence) != webProbeBlockThreshold || len(a.state.Events) != webProbeBlockThreshold || automaticTestWrites(runner, source) != 0 {
		t.Fatalf("exempt observation lost evidence or reached firewall: %+v", first)
	}
	if g := a.inboxLocked(now); len(g) != 1 || g[0].Block || g[0].Kind != "source" || g[0].Risk != riskAttention || len(g[0].Items) == 0 || !strings.Contains(g[0].Items[0].Text, "未定位目标服务") {
		t.Fatalf("inbox treated exempt observations as handled or blockable: %+v", g)
	}
	setPolicy("192.0.2.99/32")
	feed(1)
	if len(a.state.Alerts) != 2 || a.state.Alerts[1].Action != "observe" || automaticTestWrites(runner, source) != 0 {
		t.Fatal("exempt requests counted toward a post-removal ban", a.state.Alerts)
	}
	feed(webProbeBlockThreshold - 1)
	if a.state.Alerts[1].Action != "blocked" || automaticTestWrites(runner, source) != 1 {
		t.Fatal("eligible fresh requests did not block", a.state.Alerts)
	}
	prior := a.state.Alerts[1].ActionDetail
	setPolicy("198.51.100.0/24")
	feed(1)
	rows := a.state.Alerts
	if len(rows) != 3 || rows[0].ID != first.ID || rows[0].Count != first.Count || rows[1].Action != "released" || !strings.Contains(rows[1].ActionDetail, prior) || rows[2].Action != "protected" || len(a.state.Blocks) != 0 || automaticTestWrites(runner, source) != 1 {
		t.Fatalf("history or rule not reconciled: %+v", rows)
	}
}

func TestManagementWebEvidenceAndCorrelationStayIndependent(t *testing.T) {
	a := pendingTestAgent(t)
	a.config.ManagementAllowlist = []string{"198.51.100.0/24"}
	state, first := makePendingObservation(t, a, "mgmt-pending")
	savePendingState(t, a, state)
	view, err := a.buildCurrentGroup(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err = a.queueCorrelationForView(context.Background(), view); err != nil {
		t.Fatal(err)
	}
	if err = a.commitCorrelationBatch(context.Background(), time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	got := currentTestAlert(t, a, first.ID)
	if first.Action != "protected" || got.Action != first.Action || got.ActionDetail != first.ActionDetail || got.Severity != "high" || len(got.RiskEvidence) != 1 || got.Compromise != "unconfirmed" || !strings.Contains(got.Recommendation, "修复") {
		t.Fatalf("positive correlation lost risk or invented a response: %+v", got)
	}
	if ids := a.suggestedStrategiesLocked(got); len(ids) != 1 || ids[0] != 9 {
		t.Fatal("ineffective network rule suggested", ids)
	}
	for _, action := range []string{"blocked", "failed", "released"} {
		copy := first
		copy.Action, copy.ActionDetail = action, "original execution receipt"
		applyCorrelationDelta(&copy, decideCorrelation(view, copy, time.Now().UTC()))
		if copy.Action != action || copy.ActionDetail != "original execution receipt" || len(copy.RiskEvidence) == 0 {
			t.Fatal("receipt overwritten", copy)
		}
	}
	for _, tc := range []struct{ kind, category, source, action string }{
		{"web_login_failure", "", "198.51.100.8", "protected"}, {"web_error_burst", "", "198.51.100.8", "protected"},
		{"web_probe", "delayed_log", "198.51.100.8", "observed_late"}, {"web_probe", "assistant_check", "198.51.100.8", "observe"}, {"web_probe", "", "127.0.0.1", "observe"},
	} {
		st := State{}
		ev := Event{ID: "boundary", Kind: tc.kind, Category: tc.category, Source: tc.source, Time: time.Now().UTC()}
		a.mu.Lock()
		a.addObservationLocked(&st, ev, "medium")
		a.mu.Unlock()
		if len(st.Alerts) != 1 || st.Alerts[0].Action != tc.action {
			t.Fatal(tc, st.Alerts)
		}
	}
}

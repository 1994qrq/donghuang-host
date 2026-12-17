package hostagent

import (
	"fmt"
	"testing"
	"time"
)

func TestSourceSchedulerCountsActualModelRequests(t *testing.T) {
	a, _, _ := hostAllInTestAgent(t)
	source := "198.51.100.20"
	alias := newAliaser(nil, nil).ip(source)
	server, m := fakeChatModel(t, map[string]any{"analysis": "依据已读取的原始事件，临时限制该来源。", "suggestions": []map[string]any{{"title": "临时封禁来源", "detail": "隔离测试，短时限制该来源。", "action": map[string]any{"kind": "block", "target": alias, "ttl_seconds": 600}}}})
	m.script = []string{fmt.Sprintf(`{"investigate":[{"tool":"events","source":%q}]}`, alias)}
	a.config.AI = modelConfig(server.URL + "/v1/chat/completions").AI
	a.config.AI.Routes.Analysis = []string{"spare"}
	if err := a.SetModelKey("spare", "isolated-fixture"); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	a.inventory.Status = "ready"
	a.inventory.CollectedAt = now
	// Unrelated periodic host audits are already scheduled for tomorrow.
	tick := func() {
		a.readGeneration.Add(1)
		a.reconcileAutonomyTasksLocked(now)
		for i := range a.autonomy.Tasks {
			if a.autonomy.Tasks[i].Kind != "alert" {
				a.autonomy.Tasks[i].NextDue = now.Add(24 * time.Hour)
			}
		}
		a.autonomyTick(now)
		for end := time.Now().Add(4 * time.Second); ; {
			a.chatMu.Lock()
			busy := a.chatRunning > 0
			a.chatMu.Unlock()
			if !busy {
				break
			}
			if time.Now().After(end) {
				t.Fatal("model timeout")
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	count := func() int { m.mu.Lock(); defer m.mu.Unlock(); return len(m.inputs) }
	for i := 0; i < 40; i++ {
		ev := Event{ID: fmt.Sprint("503-", i), Kind: "web_access", Source: source, Time: now, HTTPStatus: 503, Path: "/service", AssetIDs: []string{"site"}, Request: &HTTPRequestFacts{LogPath: "/fixture/access.log"}}
		a.applyWebObservation(ev, &a.state, now, map[string]bool{}, func() {})
	}
	if len(a.state.Alerts) == 0 {
		t.Fatal("missing original 503 alert")
	}
	tick()
	if count() != 0 || len(a.autonomy.Cases) != 0 {
		t.Fatal("pure 503 called model", count(), a.autonomy.Status)
	}
	event := Event{ID: "original", Time: now.Add(-2 * time.Minute), Kind: "web_probe", Source: source, Pattern: "sensitive_probe_path", Path: "/.env"}
	a.state.Events = append(a.state.Events, event)
	al := Alert{ID: "security", Kind: event.Kind, Severity: "high", Evidence: []string{event.ID}, Time: event.Time, Source: source, Action: "observe"}
	a.state.Alerts = append(a.state.Alerts, al)
	a.state.Blocks[source] = now.Add(time.Minute)
	tick()
	if count() != 0 || len(a.autonomy.Cases) != 0 {
		t.Fatal("active source called model", count())
	}
	delete(a.state.Blocks, source)
	a.state.Actions = append(a.state.Actions, ActionReceipt{ID: "earlier", Kind: "block", Status: "applied", Source: source, Time: now.Add(-3 * time.Minute), Expires: now.Add(-time.Minute)})
	tick()
	if count() != 0 || len(a.autonomy.Cases) != 0 {
		t.Fatal("old evidence after expiry called model", count())
	}
	if counters := a.autonomyCounters(); counters["autonomy_llm_requests_total"] != 0 || counters["autonomy_cases_started_total"] != 0 || counters["autonomy_skipped_stale_evidence_total"] == 0 {
		t.Fatalf("stale evidence product counters: %v", counters)
	}
	event.ID = "new"
	event.Time = now.Add(-time.Second)
	a.state.Events = append(a.state.Events, event)
	a.state.Alerts[len(a.state.Alerts)-1].Evidence = append(al.Evidence, event.ID)
	a.state.Alerts[len(a.state.Alerts)-1].Time = event.Time
	tick()
	if len(a.autonomy.Cases) != 1 || count() != 2 {
		t.Fatalf("wanted one investigation with two HTTP turns, got cases=%d calls=%d status=%s", len(a.autonomy.Cases), count(), a.autonomy.Status)
	}
	if counters := a.autonomyCounters(); counters["autonomy_llm_requests_total"] != 2 || counters["autonomy_cases_started_total"] != 1 {
		t.Fatalf("actual HTTP/tool turn counters: %v", counters)
	}
	a.autonomyTick(time.Now().UTC())
	x := waitHostAction(t, a, a.autonomy.Cases[0].ID, true)
	if x.State != "succeeded" || x.ActionReceipt == nil || x.ActionReceipt.Status != "applied" {
		t.Fatalf("new event missing action: %+v", x)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.state.Actions) != 2 {
		t.Fatal("expected exactly one new action", len(a.state.Actions))
	}
	t.Log("503=0 active=0 expired_without_new_event=0 fresh=1 investigation, 2 model HTTP turns, 1 applied action")
}

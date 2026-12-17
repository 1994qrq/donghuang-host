package hostagent

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

func TestInboxSparseIndexKeepsLastDuplicateAndMissingEvidence(t *testing.T) {
	a := inboxCostAgent(1)
	now := time.Now()
	a.state.Events[0].Path = "/first"
	last := a.state.Events[0]
	last.Path = "/last"
	a.state.Events = append(a.state.Events, last)
	for _, refs := range [][]string{{"cost-0"}, {"gone-1", "cost-0"}} {
		a.state.Alerts[0].Evidence = refs
		groups := a.inboxLocked(now)
		if len(groups) != 1 || len(groups[0].Items) != 1 || !strings.Contains(groups[0].Items[0].Text, "/last") {
			t.Fatalf("sparse index mismatch: %+v", groups)
		}
	}
	a.state.Alerts[0].Evidence = []string{"gone-1", "gone-2", "cost-0"}
	groups := a.inboxLocked(now)
	if len(groups) != 1 || len(groups[0].Items) != 1 || !strings.Contains(groups[0].Items[0].Text, "/last") || strings.Contains(groups[0].Items[0].Text, "/first") {
		t.Fatalf("%+v", groups)
	}
	a.state.Alerts[0].Source = "240.0.0.8" // Synthetic source; no network requests.
	a.state.Alerts[0].Time = now.Add(-staleAfter - time.Hour)
	a.state.Alerts[0].Evidence = []string{"gone-1", "gone-2", "gone-3"}
	groups = a.inboxLocked(now)
	if len(groups) != 1 || groups[0].Kind != "stale" {
		t.Fatalf("missing evidence changed stale classification: %+v", groups)
	}
	a.state.Reviews = map[string]AlertReview{"one": {Status: "resolved"}}
	if groups = a.inboxLocked(now); len(groups) != 0 {
		t.Fatal("closed matter returned")
	}
}
func TestDisabledNotifierDoesNotWaitForStateOrWrite(t *testing.T) {
	a, err := New(DefaultConfig(), t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	a.notify.store.Baseline = true
	a.notify.store.Channels = []NotifyChannel{{ID: "disabled", Enabled: false}}
	a.mu.Lock()
	done := make(chan struct{})
	go func() { a.notifyTick(context.Background(), time.Now()); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		a.mu.Unlock()
		t.Fatal("disabled notifier waited behind state lock")
	}
	a.mu.Unlock()
	if a.notify.store.Baseline {
		t.Fatal("future opt-in would replay old matters")
	}
	if len(a.notify.recent) != 0 || len(a.notify.sent) != 0 {
		t.Fatal("disabled notifier tried delivery")
	}
	if _, err := os.Stat(a.notifyFile()); !os.IsNotExist(err) {
		t.Fatal("disabled notifier wrote storage", err)
	}
}
func TestQuietNotifyBaselineRefreshesExistingSeenMatter(t *testing.T) {
	now := time.Now()
	old := now.Add(-7 * time.Hour)
	store := notifyStore{Level: riskDanger, Seen: map[string]notifySeen{"known": {At: old, Last: old, Risk: riskDanger}}}
	groups := []InboxGroup{{ID: "known", Risk: riskDanger, Last: now}}
	if due := notifyDue(&store, groups, now); len(due) != 0 {
		t.Fatal("first enabled pass replayed history")
	}
	if !store.Baseline {
		t.Fatal("first pass failed to establish a baseline")
	}
	if due := notifyDue(&store, groups, now.Add(time.Minute)); len(due) != 0 {
		t.Fatal("second pass replayed pre-enable activity")
	}
	later := now.Add(notifyRepeatAfter + time.Minute)
	groups[0].Last = later
	if due := notifyDue(&store, groups, later); len(due) != 1 {
		t.Fatal("genuinely new later activity was suppressed")
	}
}

func inboxCostAgent(events int) *Agent {
	a := &Agent{config: DefaultConfig()}
	now := time.Now()
	for i := 0; i < events; i++ {
		a.state.Events = append(a.state.Events, Event{ID: fmt.Sprintf("cost-%d", i), Time: now, Kind: "network_probe", Source: "198.51.100.20", Summary: strings.Repeat("x", 400)})
	}
	a.state.Alerts = []Alert{{ID: "one", Kind: "port_scan", Source: "198.51.100.20", Severity: "medium", Time: now, Evidence: []string{"cost-0"}}}
	return a
}
func BenchmarkInboxSparseEvidence10000(b *testing.B) {
	a := inboxCostAgent(10000)
	now := time.Now()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		a.mu.Lock()
		groups := a.inboxLocked(now)
		a.mu.Unlock()
		if len(groups) != 1 {
			b.Fatal(len(groups))
		}
	}
}

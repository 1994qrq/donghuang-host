package hostagent

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"donghuang/internal/workload"
)

func TestChatCancellationKeepsCompletedChecksAndReleasesHashTask(t *testing.T) {
	c, model := singleOutputChat(t)
	if err := os.WriteFile(filepath.Join(c.a.sensorRoot, "binary"), []byte("ordinary file"), 0600); err != nil {
		t.Fatal(err)
	}
	c.a.budget.Update(workload.Sample{Known: true, At: time.Now(), HostAvailable: 16 << 20, Headroom: 16 << 20})
	model.script = []string{`{"investigate":[{"tool":"listeners"},{"tool":"file_info","path":"/binary"}]}`}
	_, conv := c.call("POST", "/api/v1/conversations", `{"kind":"alert","id":"al-1"}`)
	id := conv["id"].(string)
	seen := false
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); {
		_, v := c.call("GET", "/api/v1/conversations/"+id, "")
		items, _ := v["working"].([]any)
		if len(items) == 2 && items[1].(map[string]any)["running"] == true {
			seen = true
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !seen {
		t.Fatal("hash progress never appeared")
	}
	if status, _ := c.call("POST", "/api/v1/conversations/"+id+"/cancel", ""); status != 200 {
		t.Fatal(status)
	}
	conv = c.settled(id)
	messages := conv["messages"].([]any)
	last := messages[len(messages)-1].(map[string]any)
	if last["failure_code"] != "cancelled" || len(last["checks"].([]any)) != 2 {
		t.Fatal(last)
	}
	if len(c.a.budget.Snapshot().Jobs) != 0 {
		t.Fatal("hash still owns resources")
	}
	c.a.chatMu.Lock()
	active, jobs := c.a.chatRunning, len(c.a.chatJobs)
	c.a.chatMu.Unlock()
	if active != 0 || jobs != 0 {
		t.Fatal("chat task leaked", active, jobs)
	}
	model.mu.Lock()
	calls := len(model.inputs)
	model.mu.Unlock()
	if calls != 1 {
		t.Fatal("model called after cancellation", calls)
	}
}

func TestChatCancelledContextDoesNotCallOrSpendModelBudget(t *testing.T) {
	c, model := singleOutputChat(t)
	c.a.mu.Lock()
	chain := c.a.chainLocked(purposeAnalysis)
	c.a.mu.Unlock()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	session := chatOutputSession{}
	_, _, err := session.askContext(ctx, c.a, chain, map[string]any{}, 0)
	if err != context.Canceled || len(session.attempts) != 0 {
		t.Fatal(err, session.attempts)
	}
	model.mu.Lock()
	calls := len(model.inputs)
	model.mu.Unlock()
	if calls != 0 {
		t.Fatal(calls)
	}
	for _, p := range chain {
		for range max(1, p.PerMinute) {
			if !c.a.providerBudget.Reserve(p.BudgetName(), max(1, p.PerMinute)) {
				t.Fatal("cancelled model attempt spent quota")
			}
		}
	}
}

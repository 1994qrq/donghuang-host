package hostagent

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func setAutonomyUpgrade(t *testing.T, a *Agent, state string) {
	t.Helper()
	request := updateRequest{ID: strings.Repeat("e", 32), Kind: "apply", Created: time.Now().Add(-time.Hour)}
	b, _ := json.Marshal(request)
	if e := writeConfigBytes(a.updateRequestPath(), b); e != nil {
		t.Fatal(e)
	}
	b, _ = json.Marshal(map[string]any{"id": request.ID, "state": state})
	if e := writeConfigBytes(filepath.Join(a.updateRoot(), "status.json"), b); e != nil {
		t.Fatal(e)
	}
}
func TestAutonomyUpgradeInterlockKeepsReadsAndReceiptsAvailable(t *testing.T) {
	a, p, c := hostAllInTestAgent(t)
	enableTestModel(t, a)
	setAutonomyUpgrade(t, a, "installing")
	a.autonomyTick(time.Now())
	if len(a.autonomy.Cases) != 0 || a.chatRunning != 0 {
		t.Fatal("pending install started new AI investigation")
	}
	if e := a.startHostAutonomyConversation(autonomyCase{}, autonomyTask{}); e == nil {
		t.Fatal("host conversation bypassed update gate")
	}
	if e := a.startAutonomyConversation(autonomyCase{}, autonomyScope{}); e == nil {
		t.Fatal("scoped conversation bypassed update gate")
	}
	now := time.Now()
	plan := RepairPlan{Title: "isolated fixture repair", Changes: []RepairChange{{Path: "/srv/example.json", Before: strings.Repeat("f", 64), Edits: []RepairEdit{{Old: "false", New: "true"}}}}, RollbackBoundary: "file-only"}
	a.chats = []Conversation{{ID: "ready", Messages: []ChatMessage{{Role: "assistant", Time: now, Text: "ready", Checks: []ChatCheck{{Tool: "file_info", Target: "/srv/example.json", Result: "known file", ObservedAt: now, Fingerprint: strings.Repeat("f", 64)}}, Suggestions: []ChatSuggestion{{ID: "draft", Repair: &plan}}}}}}
	a.autonomy.Cases = []autonomyCase{{ID: strings.Repeat("a", 32), Mode: hostAllIn, State: "investigating", Created: now, ConversationID: "ready", PolicySHA: p.SHA, ControlRevision: c.Revision, Generation: p.Policy.Generation}}
	a.consumeAutonomyReply(&a.autonomy.Cases[0], c, p, now)
	if a.autonomy.Cases[0].JobID != "" || len(a.autonomy.Reservations) != 0 {
		t.Fatal("pending install enqueued new repair")
	}
	w := httptest.NewRecorder()
	a.serveAutonomy(w, httptest.NewRequest("GET", "/", nil), "autonomy")
	if w.Code != 200 {
		t.Fatal("update blocked status read", w.Code)
	}
	job := strings.Repeat("b", 32)
	if e := a.writeRepair(repairRequest{ID: job, Operation: "autonomous", Created: now, PlanJSON: `{}`}); e != nil {
		t.Fatal(e)
	}
	writeAuthorityReceipt(t, a, job, map[string]any{"state": "failed", "phase": "validation", "detail": "真实执行器报告检查失败", "verified": false})
	a.autonomy.Cases = []autonomyCase{{ID: strings.Repeat("c", 32), Mode: hostAllIn, State: "submitted", JobID: job, Created: now, ControlRevision: c.Revision, PolicySHA: p.SHA, Generation: p.Policy.Generation}}
	a.autonomyTick(now)
	if a.autonomy.Cases[0].State != "failed" || a.autonomy.Cases[0].Detail != "真实执行器报告检查失败" {
		t.Fatal("pending update blocked receipt or mislabeled failure", a.autonomy.Cases[0])
	}
	setAutonomyUpgrade(t, a, "failed")
	if e := a.beginUpdateWork(); e != nil {
		t.Fatal("terminal update did not release interlock", e)
	}
	a.endUpdateWork()
	if a.upgradeWork != 0 {
		t.Fatal("update work lease leaked")
	}
}
func TestAutonomyUpgradePreventsAlreadyPreparedActionFromStarting(t *testing.T) {
	a, p, c := hostAllInTestAgent(t)
	setAutonomyUpgrade(t, a, "installing")
	x := autonomyCase{ID: strings.Repeat("a", 32), Mode: hostAllIn, State: "submitting", JobID: strings.Repeat("b", 32), ControlRevision: c.Revision, PolicySHA: p.SHA, Generation: p.Policy.Generation, OperationKind: "action", Action: &ActionRequest{Kind: "block", Source: "198.51.100.20", TTL: 60}}
	a.autonomy.Cases = []autonomyCase{x}
	before := len(a.state.Actions)
	a.runAutonomyAction(x, []ChatCheck{{Tool: "events", ObservedAt: time.Now(), Result: "test", ExecutionFacts: &checkExecutionFacts{Sources: []string{"198.51.100.20"}}}})
	if a.autonomy.Cases[0].State != "not_submitted" || a.autonomy.Cases[0].JobID != "" || len(a.state.Actions) != before {
		t.Fatal("prepared network action bypassed installing interlock", a.autonomy.Cases[0])
	}
	if entries, e := os.ReadDir(a.repairSpool()); e == nil && len(entries) > 0 {
		t.Fatal("repair request unexpectedly written")
	}
}
func TestAutonomyFailedReceiptWithoutErrorDoesNotClaimChecksPassed(t *testing.T) {
	a, _, _ := hostAllInTestAgent(t)
	setAutonomyUpgrade(t, a, "installing")
	job := strings.Repeat("d", 32)
	if e := a.writeRepair(repairRequest{ID: job, Operation: "autonomous", Created: time.Now(), PlanJSON: `{}`}); e != nil {
		t.Fatal(e)
	}
	writeAuthorityReceipt(t, a, job, map[string]any{"state": "failed", "phase": "verification", "verified": false})
	a.autonomy.Cases = []autonomyCase{{ID: strings.Repeat("c", 32), State: "submitted", JobID: job, Created: time.Now()}}
	a.autonomyTick(time.Now())
	x := a.autonomy.Cases[0]
	if x.State != "failed" || !strings.Contains(x.Detail, "失败") || strings.Contains(x.Detail, "通过") {
		t.Fatal(x)
	}
}

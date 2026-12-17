package hostagent

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func budgetReceiptCase(t *testing.T, a *Agent, p autonomyPolicy, c autonomyControl, receipt map[string]any) autonomyCase {
	t.Helper()
	id, job := strings.Repeat("1", 32), strings.Repeat("2", 32)
	x := autonomyCase{ID: id, State: "failed", Detail: "model timed out during revision", PreviousJobs: []string{job}, CaseKey: "case-key", PolicySHA: p.SHA, ControlRevision: c.Revision, ReservedAt: time.Now().Add(-time.Hour), Revisions: 1}
	r := repairRequest{ID: job, Created: x.ReservedAt, Operation: "autonomous", PolicySHA: p.SHA, ControlRevision: c.Revision, CaseKey: x.CaseKey}
	if e := a.writeRepair(r); e != nil {
		t.Fatal(e)
	}
	writeAuthorityReceipt(t, a, job, receipt)
	a.autonomy.Cases = []autonomyCase{x}
	a.autonomy.Reservations = []autonomyReservation{{CaseID: x.ID, At: x.ReservedAt, Failed: true}}
	return x
}

func TestAutonomyBudgetPreflightThenModelFailureIsNotExecutionFailure(t *testing.T) {
	a, p, c := hostAllInTestAgent(t)
	p.Policy.MaxFailures = 1
	x := budgetReceiptCase(t, a, p, c, map[string]any{"state": "failed", "phase": "preflight", "mutation_started": false, "result_known": true, "effect": "not_started"})
	if a.autonomyExecutionBudgetLocked(p, time.Now()).Allowed {
		t.Fatal("legacy failure must remain until trusted proof is checked")
	}
	if !a.reconcileAutonomyBudgetLocked(time.Now()) {
		t.Fatal("legacy reservation not reconciled")
	}
	v := a.autonomyExecutionBudgetLocked(p, time.Now())
	if !v.Allowed || v.Failures != 0 || v.DayUsed != 1 || !a.autonomy.Reservations[0].At.Equal(x.ReservedAt) {
		t.Fatalf("budget=%+v", v)
	}
	if e := a.saveAutonomyLocked(); e != nil {
		t.Fatal(e)
	}
	a.loadAutonomy()
	if a.autonomy.Reservations[0].Failed {
		t.Fatal("restart recounted a model timeout as an execution failure")
	}
	p.Policy.MaxDay = 1
	if a.autonomyExecutionBudgetLocked(p, time.Now()).Allowed {
		t.Fatal("preflight correction reset daily intention budget")
	}
}

func TestAutonomyBudgetUnknownOrMutationFailureNeverRefunded(t *testing.T) {
	for _, tc := range []struct {
		name    string
		receipt map[string]any
	}{
		{"mutated", map[string]any{"state": "failed", "mutation_started": true, "result_known": true}},
		{"unknown", map[string]any{"state": "failed", "mutation_started": false, "result_known": false}},
		{"legacy_missing_phase", map[string]any{"state": "failed"}},
		{"queued", map[string]any{"state": "queued"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, p, c := hostAllInTestAgent(t)
			p.Policy.MaxFailures = 1
			budgetReceiptCase(t, a, p, c, tc.receipt)
			a.reconcileAutonomyBudgetLocked(time.Now())
			if v := a.autonomyExecutionBudgetLocked(p, time.Now()); v.Allowed || v.Failures != 1 {
				t.Fatalf("unsafe refund: %+v", v)
			}
		})
	}
}

func TestAutonomyBudgetMismatchedProofAndEarlierMutationStayBlocked(t *testing.T) {
	a, p, c := hostAllInTestAgent(t)
	p.Policy.MaxFailures = 1
	x := budgetReceiptCase(t, a, p, c, map[string]any{"state": "failed", "mutation_started": false, "result_known": true, "effect": "not_started"})
	a.autonomy.Cases[0].ControlRevision = "changed"
	a.reconcileAutonomyBudgetLocked(time.Now())
	if !a.autonomy.Reservations[0].Failed {
		t.Fatal("mismatched receipt refunded legacy failure")
	}
	prior := strings.Repeat("3", 32)
	if e := a.writeRepair(repairRequest{ID: prior, Operation: "autonomous", PolicySHA: p.SHA, ControlRevision: c.Revision, CaseKey: "prior-key"}); e != nil {
		t.Fatal(e)
	}
	writeAuthorityReceipt(t, a, prior, map[string]any{"state": "failed", "mutation_started": true, "result_known": true})
	x.PreviousJobs = append(x.PreviousJobs, prior)
	a.autonomy.Cases[0] = x
	a.reconcileAutonomyBudgetLocked(time.Now().Add(time.Minute))
	if !a.autonomy.Reservations[0].Failed {
		t.Fatal("later preflight hid earlier execution failure")
	}
}

func TestAutonomyBudgetRecoveryTimeAndSlimRead(t *testing.T) {
	a, p, c := hostAllInTestAgent(t)
	now := time.Now()
	p.Policy.MaxHour = 1
	p.Policy.MaxDay = 2
	p.Policy.MaxFailures = 1
	a.autonomy.Reservations = []autonomyReservation{{CaseID: "old", At: now.Add(-2 * time.Hour), Failed: true}, {CaseID: "recent", At: now.Add(-time.Minute)}}
	v := a.autonomyExecutionBudgetLocked(p, now)
	if v.Allowed || !v.RetryAt.Equal(now.Add(22*time.Hour)) {
		t.Fatalf("all budgets must reopen: %+v", v)
	}
	writeHostPolicy(t, a, p)
	w := httptest.NewRecorder()
	a.serveAutonomy(w, httptest.NewRequest("GET", "/api/v1/autonomy/status", nil), "autonomy/status")
	var body map[string]any
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &body) != nil || body["execution_budget"] == nil || body["enabled"] != c.Enabled {
		t.Fatal(w.Code, w.Body.String())
	}
	if _, exists := body["cases"]; exists || w.Body.Len() > 8192 {
		t.Fatal("home read returned full case history")
	}
}

func TestAutonomyBudgetArchivedLegacyFailuresRepairFromBoundReceipts(t *testing.T) {
	a, p, c := hostAllInTestAgent(t)
	p.Policy.MaxFailures = 1
	x := budgetReceiptCase(t, a, p, c, map[string]any{"state": "failed", "phase": "preflight", "mutation_started": false, "result_known": true, "effect": "not_started"})
	dir := filepath.Join(filepath.Dir(a.path), "autonomy-archive")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(x)
	if err := os.WriteFile(filepath.Join(dir, x.ID+".json"), b, 0600); err != nil {
		t.Fatal(err)
	}
	a.autonomy.Cases = nil
	if !a.reconcileAutonomyBudgetLocked(time.Now()) {
		t.Fatal("archived legacy failure not reconciled")
	}
	if !a.autonomyExecutionBudgetLocked(p, time.Now()).Allowed {
		t.Fatal("trusted archived preflight still wedges execution")
	}
}

func TestAutonomyBudgetBlockedSchedulerDoesNotStartAnotherModelTask(t *testing.T) {
	a, p, c := hostAllInTestAgent(t)
	p.Policy.MaxHour = 1
	a.autonomy.Reservations = []autonomyReservation{{CaseID: "already-reserved", At: time.Now()}}
	a.autonomy.Tasks = []autonomyTask{{ID: "host:scheduled", Kind: "host", Label: "fixture", State: "queued", Refs: []ChatRef{taskRef("host", "host", "fixture")}}}
	a.scheduleHostAutonomyLocked(c, p, time.Now(), true)
	if len(a.chats) != 0 || len(a.autonomy.Cases) != 0 {
		t.Fatal("blocked quota still caused model work")
	}
	if !strings.Contains(a.autonomy.Status, "额度") {
		t.Fatal("quota reason not exposed")
	}
}

func TestAutonomyBudgetBoundedReconciliationDoesNotStarveNinthCase(t *testing.T) {
	a, _, _ := hostAllInTestAgent(t)
	now := time.Now()
	for i := 0; i < 9; i++ {
		id := fmt.Sprintf("%032x", i+1)
		a.autonomy.Cases = append(a.autonomy.Cases, autonomyCase{ID: id, State: "failed"})
		a.autonomy.Reservations = append(a.autonomy.Reservations, autonomyReservation{CaseID: id, At: now, Failed: true})
	}
	a.reconcileAutonomyBudgetLocked(now)
	if !a.autonomy.Reservations[8].CheckedAt.IsZero() {
		t.Fatal("read bound exceeded")
	}
	a.reconcileAutonomyBudgetLocked(now.Add(time.Minute))
	if a.autonomy.Reservations[8].CheckedAt.IsZero() {
		t.Fatal("ninth case starved behind recurring unreadable receipts")
	}
}

func TestAutonomyBudgetActionReceiptUsesIndependentStateLock(t *testing.T) {
	a, p, c := hostAllInTestAgent(t)
	now := time.Now()
	x := autonomyCase{ID: strings.Repeat("5", 32), JobID: strings.Repeat("6", 32), State: "failed", OperationKind: "action", Action: &ActionRequest{Kind: "block"}, PolicySHA: p.SHA, ControlRevision: c.Revision}
	a.autonomy.Cases = []autonomyCase{x}
	a.autonomy.Reservations = []autonomyReservation{{CaseID: x.ID, At: now, Failed: true}}
	a.state.Actions = []ActionReceipt{{ID: x.JobID, Kind: "block", Status: "applied"}}
	done := make(chan bool, 1)
	go func() {
		a.autonomyMu.Lock()
		defer a.autonomyMu.Unlock()
		a.reconcileAutonomyBudgetLocked(now)
		done <- a.autonomyExecutionBudgetLocked(p, now).Failures == 0
	}()
	select {
	case ok := <-done:
		if !ok {
			t.Fatal("applied network receipt not recognized")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("budget action reconciliation deadlocked")
	}
}

func TestAutonomyBudgetTickAndReservationShareLockOrder(t *testing.T) {
	a, p, _ := hostAllInTestAgent(t)
	now := time.Now()
	x := autonomyCase{ID: strings.Repeat("a", 32), JobID: strings.Repeat("b", 32), State: "failed", OperationKind: "action", Action: &ActionRequest{Kind: "block"}}
	a.autonomy.Cases = []autonomyCase{x}
	a.autonomy.Reservations = []autonomyReservation{{CaseID: x.ID, At: now, Failed: true}}
	a.state.Actions = []ActionReceipt{{ID: x.JobID, Kind: "block", Status: "failed"}}
	done := make(chan struct{}, 2)
	go func() { a.autonomyTick(now); done <- struct{}{} }()
	go func() {
		a.autonomyMu.Lock()
		_ = a.reserveAutonomyCaseLocked(&autonomyCase{ID: strings.Repeat("c", 32)}, p, now)
		a.autonomyMu.Unlock()
		done <- struct{}{}
	}()
	for i := 0; i < 2; i++ {
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("tick/reservation state lock inversion")
		}
	}
}

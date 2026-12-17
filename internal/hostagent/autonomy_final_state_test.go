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

func TestHostAllInCapacityBlockSurvivesSuccessfulSaveAndIsVisible(t *testing.T) {
	a, _, _ := hostAllInTestAgent(t)
	for i := 0; i < 350; i++ {
		a.autonomy.Cases = append(a.autonomy.Cases, autonomyCase{ID: fmt.Sprintf("%032x", i+1), State: "submitted", Detail: strings.Repeat("x", 10000)})
	}
	b, _ := json.Marshal(a.autonomy)
	if len(b) <= 3<<20 || len(b) >= 4<<20 {
		t.Fatal("fixture outside 3–4 MiB pressure window", len(b))
	}
	if a.prepareAutonomyCapacityLocked(time.Now()) {
		t.Fatal("active pressure was not blocked")
	}
	if e := a.saveAutonomyLocked(); e != nil {
		t.Fatal(e)
	}
	if a.autonomyError != "" || !a.autonomy.CapacityBlocked || a.autonomy.CapacityDetail == "" {
		t.Fatal("successful write cleared capacity reason", a.autonomyError, a.autonomy.CapacityDetail)
	}
	a.loadAutonomy()
	w := httptest.NewRecorder()
	a.serveAutonomy(w, httptest.NewRequest("GET", "/api/v1/autonomy", nil), "autonomy")
	var view map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &view)
	if w.Code != 200 || view["capacity_blocked"] != true || view["effective_enabled"] != false || view["error"] == "" || !strings.Contains(view["status"].(string), "容量暂停") {
		t.Fatal("capacity invisible", w.Code, view["status"], view["error"])
	}
}

func TestHostAllInClosedUnknownArchivesToBoundedResumableObservers(t *testing.T) {
	a, p, c := hostAllInTestAgent(t)
	now := time.Now().UTC()
	a.autonomy.UnknownClosures = map[string]string{}
	for i := 0; i < 500; i++ {
		id, job := fmt.Sprintf("%032x", i+1), fmt.Sprintf("%032x", i+1001)
		key := fmt.Sprintf("case-%d", i)
		a.autonomy.Cases = append(a.autonomy.Cases, autonomyCase{ID: id, JobID: job, CaseKey: key, PolicySHA: p.SHA, ControlRevision: c.Revision, Created: now, State: "closed_unknown", OperationKind: "action", Action: &ActionRequest{Kind: "block", Source: "198.51.100.20"}})
		a.autonomy.UnknownClosures[job] = key
	}
	if !a.prepareAutonomyCapacityLocked(now) || len(a.autonomy.Cases) >= 500 || len(a.autonomy.UnknownWatches) != 16 {
		t.Fatal("500 closed unknown cases permanently occupied active slots", len(a.autonomy.Cases), len(a.autonomy.UnknownWatches))
	}
	for job := range a.autonomy.UnknownWatches {
		a.state.Actions = append(a.state.Actions, ActionReceipt{ID: job, Kind: "block", Status: "applied", Time: now, Detail: "synthetic late network receipt"})
	}
	if e := a.saveAutonomyLocked(); e != nil {
		t.Fatal(e)
	}
	a.loadAutonomy()
	a.reconcileArchivedUnknownLocked(now)
	if len(a.autonomy.UnknownWatches) != 12 {
		t.Fatal("observer did not enforce four-per-tick bound", len(a.autonomy.UnknownWatches))
	}
	cursor := a.autonomy.UnknownWatchCursor
	a.loadAutonomy()
	if a.autonomy.UnknownWatchCursor != cursor {
		t.Fatal("observer cursor lost on restart")
	}
	for i := 0; i < 3; i++ {
		a.reconcileArchivedUnknownLocked(now.Add(time.Duration(i+1) * time.Second))
	}
	if len(a.autonomy.UnknownWatches) != 0 || len(a.autonomy.UnknownClosures) != 500 {
		t.Fatal("observer lost replay protection or failed to finish", len(a.autonomy.UnknownWatches), len(a.autonomy.UnknownClosures))
	}
}

func TestHostAllInObservationBudgetIsExplicitAndNeverEvictsBindings(t *testing.T) {
	a, _, _ := hostAllInTestAgent(t)
	a.autonomy.UnknownWatches = map[string]string{}
	for i := 0; i < 4096; i++ {
		a.autonomy.UnknownWatches[fmt.Sprintf("%032x", i+1)] = fmt.Sprintf("%032x", i+5000)
	}
	if a.prepareAutonomyCapacityLocked(time.Now()) || !a.autonomy.CapacityBlocked || !strings.Contains(a.autonomy.CapacityDetail, "4096") || len(a.autonomy.UnknownWatches) != 4096 {
		t.Fatal("observer bound hidden or evicted")
	}
	if e := a.saveAutonomyLocked(); e != nil {
		t.Fatal(e)
	}
	if !a.autonomy.CapacityBlocked {
		t.Fatal("save cleared observer capacity")
	}
	delete(a.autonomy.UnknownWatches, fmt.Sprintf("%032x", 1))
	a.autonomy.Cases = []autonomyCase{{ID: strings.Repeat("e", 32), JobID: strings.Repeat("f", 32), State: "closed_unknown", CaseKey: "last-observer"}}
	a.autonomy.UnknownClosures = map[string]string{strings.Repeat("f", 32): "last-observer"}
	if a.prepareAutonomyCapacityLocked(time.Now()) || !a.autonomy.CapacityBlocked || len(a.autonomy.UnknownWatches) != 4096 {
		t.Fatal("compaction filled observer budget without visible pause")
	}
}

func TestHostAllInArchiveSynchronizesTaskBeforeMovingCompletedCase(t *testing.T) {
	a, _, _ := hostAllInTestAgent(t)
	now := time.Now().UTC()
	id := strings.Repeat("a", 32)
	a.autonomy.Cases = []autonomyCase{{ID: id, State: "sampled", Updated: now, Detail: "sampled only"}}
	a.autonomy.Tasks = []autonomyTask{{ID: "host:accounts", Kind: "host", State: "investigating", LastCaseID: id}}
	for i := 0; i < 300; i++ {
		a.autonomy.Cases = append(a.autonomy.Cases, autonomyCase{ID: fmt.Sprintf("%032x", i+1), State: "failed", Detail: strings.Repeat("x", 14000)})
	}
	if !a.prepareAutonomyCapacityLocked(now) {
		t.Fatal(a.autonomy.CapacityDetail)
	}
	task := a.autonomy.Tasks[0]
	if task.State != "sampled" || !task.LastChecked.Equal(now) || !task.NextDue.After(now) {
		t.Fatal("archive erased completed task result", task)
	}
	if _, e := os.Stat(filepath.Join(filepath.Dir(a.path), "autonomy-archive", id+".json")); e != nil {
		t.Fatal("fixture did not actually archive its completed case", e)
	}
}

func TestHostAllInOnlyExplicitUnknownReceiptsCanClose(t *testing.T) {
	a, p, c := hostAllInTestAgent(t)
	x := autonomyCase{ID: strings.Repeat("1", 32), JobID: strings.Repeat("2", 32), PolicySHA: p.SHA, ControlRevision: c.Revision, CaseKey: "bound", State: "uncertain", OperationKind: "action", Action: &ActionRequest{Kind: "stop_service", Unit: "app.service"}}
	for _, state := range []string{"queued", "running", "accepted", "verifying", "recovering", "future_phase", "succeeded", "failed", "unknown"} {
		t.Run(state, func(t *testing.T) {
			receipt := map[string]any{"state": state, "policy_sha256": p.SHA, "control_revision": c.Revision, "case_key": x.CaseKey}
			a.services = &hostServiceFixture{receipts: map[string]map[string]any{x.JobID: receipt}}
			if got := a.canCloseUnknownAutonomy(x); got != (state == "unknown") {
				t.Fatal("nonterminal state offered unknown closure", state, got)
			}
			if state == "accepted" || state == "verifying" || state == "recovering" {
				copy := x
				a.reconcileAutonomyActionLocked(&copy, time.Now())
				if copy.State != "submitted" {
					t.Fatal(copy)
				}
			}
		})
	}
}

func TestHostAllInRepairLateReceiptMatchesOriginalRequest(t *testing.T) {
	for _, match := range []bool{false, true} {
		t.Run(fmt.Sprint(match), func(t *testing.T) {
			a, p, c := hostAllInTestAgent(t)
			now := time.Now().UTC()
			x := autonomyCase{ID: strings.Repeat("1", 32), JobID: strings.Repeat("2", 32), PolicySHA: p.SHA, ControlRevision: c.Revision, CaseKey: "bound", State: "closed_unknown", Created: now}
			key := x.CaseKey
			if !match {
				key = "different"
			}
			if e := a.writeRepair(repairRequest{ID: x.JobID, Created: now, Operation: "autonomous", PolicySHA: p.SHA, ControlRevision: c.Revision, CaseKey: key, PlanJSON: `{"title":"synthetic receipt test"}`}); e != nil {
				t.Fatal(e)
			}
			writeAuthorityReceipt(t, a, x.JobID, map[string]any{"state": "succeeded", "verified": true, "detail": "synthetic completed repair receipt"})
			a.autonomy.Cases = []autonomyCase{x}
			a.reconcileClosedAutonomyLocked(&a.autonomy.Cases[0], now)
			got := a.autonomy.Cases[0]
			if got.State != "closed_unknown" || (!got.LateReceiptAt.IsZero()) != match || got.Verified {
				t.Fatal(got)
			}
		})
	}
}

func TestHostAllInArchivedServiceReceiptRestoresObserverState(t *testing.T) {
	a, p, c := hostAllInTestAgent(t)
	now := time.Now().UTC()
	x := autonomyCase{ID: strings.Repeat("1", 32), JobID: strings.Repeat("2", 32), CaseKey: "archived", PolicySHA: p.SHA, ControlRevision: c.Revision, State: "closed_unknown", Created: now, OperationKind: "action", Action: &ActionRequest{Kind: "stop_service", Unit: "app.service"}, ActionBinding: &autonomyActionBinding{Service: &StoppedService{Unit: "app.service"}}}
	a.autonomy.Cases = []autonomyCase{x}
	a.autonomy.UnknownClosures = map[string]string{x.JobID: x.CaseKey}
	if !a.archiveAutonomyLocked() {
		t.Fatal(a.autonomy.CapacityDetail)
	}
	if e := a.saveAutonomyLocked(); e != nil {
		t.Fatal(e)
	}
	a.loadAutonomy()
	a.services = &hostServiceFixture{receipts: map[string]map[string]any{x.JobID: {"state": "succeeded", "verified": true, "policy_sha256": p.SHA, "control_revision": c.Revision, "case_key": x.CaseKey, "detail": "synthetic archived stop receipt"}}}
	a.autonomyMu.Lock()
	a.reconcileArchivedUnknownLocked(now)
	a.autonomyMu.Unlock()
	done := false
	for i := 0; i < 200; i++ {
		a.autonomyMu.Lock()
		done = len(a.autonomy.UnknownWatches) == 0
		a.autonomyMu.Unlock()
		if done {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !done {
		t.Fatal("archived late receipt did not finish")
	}
	got, e := a.readArchivedUnknownLocked(x.ID, x.JobID)
	if e != nil || got.State != "closed_unknown" || got.LateReceiptState != "succeeded" || got.LateReceiptAt.IsZero() || got.Verified {
		t.Fatal(got, e)
	}
	a.mu.Lock()
	held, exists := a.state.Sensors.Stopped["app.service"]
	a.mu.Unlock()
	if !exists || held.ActionID != x.JobID {
		t.Fatal("archived receipt lost recovery target", held)
	}
}

func TestHostAllInFailedUnknownEffectRemainsTerminalFailure(t *testing.T) {
	a, p, c := hostAllInTestAgent(t)
	now := time.Now().UTC()
	id := strings.Repeat("9", 32)
	if e := a.writeRepair(repairRequest{ID: id, Created: now, Operation: "autonomous", PolicySHA: p.SHA, ControlRevision: c.Revision, CaseKey: "package-failure", PlanJSON: `{"title":"synthetic package receipt"}`}); e != nil {
		t.Fatal(e)
	}
	writeAuthorityReceipt(t, a, id, map[string]any{"state": "failed", "effect": "unknown", "result_known": false, "unit_finished": true, "mutation_started": true, "detail": "DNF imported step failed", "verified": false})
	a.autonomy.Cases = []autonomyCase{{ID: strings.Repeat("8", 32), JobID: id, State: "submitted", Created: now, PolicySHA: p.SHA, ControlRevision: c.Revision, CaseKey: "package-failure"}}
	c.Enabled = false
	if e := a.writeAutonomyControl(c); e != nil {
		t.Fatal(e)
	}
	a.autonomyTick(now)
	x := a.autonomy.Cases[0]
	if x.State != "failed" || x.Verified || !strings.Contains(x.Detail, "影响未知") {
		t.Fatal("terminal unknown-effect failure became an endless pending job", x)
	}
}

package hostagent

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestHostAllInPressureSkipsInvalidBindingAndArchivesLaterCases(t *testing.T) {
	for _, binding := range []string{"bad-id", "missing-key", "empty-key", "different-key"} {
		t.Run(binding, func(t *testing.T) {
			a, _, _ := hostAllInTestAgent(t)
			bad := autonomyCase{ID: strings.Repeat("a", 32), JobID: strings.Repeat("b", 32), CaseKey: "original", State: "closed_unknown"}
			a.autonomy.UnknownClosures = map[string]string{}
			switch binding {
			case "bad-id":
				bad.JobID = "synthetic-invalid-id"
			case "empty-key":
				a.autonomy.UnknownClosures[bad.JobID] = ""
			case "different-key":
				a.autonomy.UnknownClosures[bad.JobID] = "other"
			}
			a.autonomy.Cases = []autonomyCase{bad}
			for i := 0; i < 349; i++ {
				a.autonomy.Cases = append(a.autonomy.Cases, autonomyCase{ID: fmt.Sprintf("%032x", i+1), State: "failed", Detail: strings.Repeat("x", 10000)})
			}
			if !a.prepareAutonomyCapacityLocked(time.Now()) || a.autonomy.CapacityBlocked || len(a.autonomy.Cases) >= 350 || a.autonomy.Cases[0].JobID != bad.JobID || len(a.autonomy.UnknownWatches) != 0 {
				t.Fatal("one synthetic bad binding hid legal later archives", binding, len(a.autonomy.Cases), a.autonomy.CapacityDetail)
			}
			if _, e := os.Stat(filepath.Join(filepath.Dir(a.path), "autonomy-archive", bad.ID+".json")); !os.IsNotExist(e) {
				t.Fatal("invalid unknown binding was moved to an unreadable archive", e)
			}
		})
	}
}

func TestHostAllInMissingClosureKeyKeepsActiveLateReceiptPath(t *testing.T) {
	a, p, c := hostAllInTestAgent(t)
	now := time.Now().UTC()
	x := autonomyCase{ID: strings.Repeat("a", 32), JobID: strings.Repeat("b", 32), CaseKey: "original", PolicySHA: p.SHA, ControlRevision: c.Revision, State: "closed_unknown"}
	a.autonomy.Cases = []autonomyCase{x}
	if !a.prepareAutonomyCapacityLocked(now) || len(a.autonomy.Cases) != 1 || len(a.autonomy.UnknownWatches) != 0 {
		t.Fatal("synthetic missing key lost the active reconciliation path")
	}
	if e := a.writeRepair(repairRequest{ID: x.JobID, Created: now, Operation: "autonomous", PolicySHA: p.SHA, ControlRevision: c.Revision, CaseKey: x.CaseKey}); e != nil {
		t.Fatal(e)
	}
	writeAuthorityReceipt(t, a, x.JobID, map[string]any{"state": "succeeded", "detail": "synthetic current receipt"})
	if e := a.reconcileClosedAutonomyLocked(&a.autonomy.Cases[0], now); e != nil || a.autonomy.Cases[0].LateReceiptAt.IsZero() || a.autonomy.Cases[0].State != "closed_unknown" {
		t.Fatal("active late receipt could not be retained", e)
	}
}

type archiveWriteFaultService struct {
	*hostServiceFixture
	once  sync.Once
	fault func()
}

func (f *archiveWriteFaultService) AutonomyReceipt(id string) (map[string]any, error) {
	f.once.Do(f.fault)
	return f.hostServiceFixture.AutonomyReceipt(id)
}

func TestHostAllInArchivedObservationWriteErrorStaysVisible(t *testing.T) {
	a, p, c := hostAllInTestAgent(t)
	x := autonomyCase{ID: strings.Repeat("a", 32), JobID: strings.Repeat("b", 32), CaseKey: "original", PolicySHA: p.SHA, ControlRevision: c.Revision, State: "closed_unknown", OperationKind: "action", Action: &ActionRequest{Kind: "stop_service", Unit: "app.service"}}
	a.autonomy.Cases = []autonomyCase{x}
	a.autonomy.UnknownClosures = map[string]string{x.JobID: x.CaseKey}
	if !a.archiveAutonomyLocked(true) {
		t.Fatal(a.autonomy.CapacityDetail)
	}
	path := filepath.Join(filepath.Dir(a.path), "autonomy-archive", x.ID+".json")
	original, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	a.services = &archiveWriteFaultService{hostServiceFixture: &hostServiceFixture{receipts: map[string]map[string]any{x.JobID: {"state": "failed", "policy_sha256": p.SHA, "control_revision": "different", "case_key": x.CaseKey}}}, fault: func() {
		// Inject a real write failure after the archive was read, only in TempDir.
		if e := os.Remove(path); e != nil {
			t.Fatal(e)
		}
		if e := os.Mkdir(path, 0700); e != nil {
			t.Fatal(e)
		}
	}}
	a.reconcileArchivedUnknownLocked(time.Now())
	w := httptest.NewRecorder()
	a.serveAutonomy(w, httptest.NewRequest("GET", "/api/v1/autonomy", nil), "autonomy")
	var view map[string]any
	if e := json.Unmarshal(w.Body.Bytes(), &view); e != nil || !strings.Contains(view["unknown_observation_detail"].(string), "写入未确认") || len(a.autonomy.UnknownWatches) != 1 {
		t.Fatal("normal batch detail overwrote archive write failure", view, e)
	}
	if e := os.Remove(path); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(path, original, 0600); e != nil {
		t.Fatal(e)
	}
	a.reconcileArchivedUnknownLocked(time.Now())
	if len(a.autonomy.UnknownWatches) != 0 || a.autonomy.UnknownWatchDetail != "" {
		t.Fatal("recovered archive never cleared its failed-write notice", a.autonomy.UnknownWatchDetail)
	}
}

func TestHostAllInUnknownClosureRejectsInvalidJobIDsBeforePaths(t *testing.T) {
	a, _, _ := hostAllInTestAgent(t)
	for _, id := range []string{"", "../outside", strings.Repeat("A", 32), strings.Repeat("a", 31), strings.Repeat("z", 32)} {
		for _, kind := range []string{"repair", "stop_service", "block"} {
			x := autonomyCase{State: "uncertain", JobID: id}
			if kind != "repair" {
				x.OperationKind, x.Action = "action", &ActionRequest{Kind: kind}
			}
			if a.canCloseUnknownAutonomy(x) {
				t.Fatal("invalid job ID reached path/receipt fallback", id, kind)
			}
		}
	}
}

func TestHostAllInServiceUnknownClosureRequiresConfirmedFilesystemAbsence(t *testing.T) {
	for _, scenario := range []string{"missing-both", "corrupt-spool", "corrupt-receipt", "accepted-without-receipt", "corrupt-marker", "missing-marker", "not-a-directory", "permission-denied", "no-absence-interface"} {
		t.Run(scenario, func(t *testing.T) {
			if scenario == "permission-denied" && (runtime.GOOS != "linux" || os.Geteuid() == 0) {
				t.Skip("requires Linux non-root filesystem permissions; executed separately on isolated Lab")
			}
			a, p, c := hostAllInTestAgent(t)
			dir := t.TempDir()
			spool, receipts, marker := filepath.Join(dir, "autonomous"), filepath.Join(dir, "receipts"), filepath.Join(dir, "marker.json")
			for _, path := range []string{spool, receipts} {
				if e := os.Mkdir(path, 0700); e != nil {
					t.Fatal(e)
				}
			}
			b, _ := json.Marshal(map[string]any{"autonomous_authorization_version": 1, "autonomous_spool": spool, "durable_receipts_path": receipts})
			if e := os.WriteFile(marker, b, 0600); e != nil {
				t.Fatal(e)
			}
			controller := spoolController{dir: filepath.Join(dir, "manual"), marker: marker, status: marker}
			a.services = controller
			x := autonomyCase{State: "uncertain", JobID: strings.Repeat("b", 32), PolicySHA: p.SHA, ControlRevision: c.Revision, CaseKey: "original", OperationKind: "action", Action: &ActionRequest{Kind: "stop_service", Unit: "app.service"}}
			switch scenario {
			case "corrupt-spool":
				if e := writeConfigBytes(filepath.Join(spool, x.JobID+".json"), []byte("invalid-json")); e != nil {
					t.Fatal(e)
				}
			case "corrupt-receipt":
				if e := writeConfigBytes(filepath.Join(receipts, x.JobID, "receipt.json"), []byte("invalid-json")); e != nil {
					t.Fatal(e)
				}
			case "accepted-without-receipt":
				if e := os.Mkdir(filepath.Join(receipts, x.JobID), 0700); e != nil {
					t.Fatal(e)
				}
			case "corrupt-marker":
				if e := os.WriteFile(marker, []byte("invalid-json"), 0600); e != nil {
					t.Fatal(e)
				}
			case "missing-marker":
				if e := os.Remove(marker); e != nil {
					t.Fatal(e)
				}
			case "not-a-directory":
				if e := os.Remove(receipts); e != nil {
					t.Fatal(e)
				}
				if e := os.WriteFile(receipts, []byte("not a directory"), 0600); e != nil {
					t.Fatal(e)
				}
			case "permission-denied":
				if e := os.Chmod(receipts, 0000); e != nil {
					t.Fatal(e)
				}
				t.Cleanup(func() { _ = os.Chmod(receipts, 0700) })
				if _, e := os.Stat(filepath.Join(receipts, x.JobID, "receipt.json")); !os.IsPermission(e) {
					t.Fatal("fixture did not produce real permission denial", e)
				}
			case "no-absence-interface":
				a.services = &hostServiceFixture{}
			}
			if got := a.canCloseUnknownAutonomy(x); got != (scenario == "missing-both") {
				t.Fatal("read error or pending=false was mistaken for confirmed absence", scenario, got)
			}
		})
	}
}

func TestHostAllInMaintenanceStillReconcilesAcceptedReceipt(t *testing.T) {
	a, p, c := hostAllInTestAgent(t)
	now := time.Now().UTC()
	job := strings.Repeat("d", 32)
	if e := a.writeRepair(repairRequest{ID: job, Created: now, Operation: "autonomous", PolicySHA: p.SHA, ControlRevision: c.Revision, CaseKey: "queued"}); e != nil {
		t.Fatal(e)
	}
	writeAuthorityReceipt(t, a, job, map[string]any{"state": "succeeded", "detail": "synthetic terminal receipt during maintenance"})
	a.autonomy.Cases = []autonomyCase{{ID: strings.Repeat("a", 32), State: "investigating", Created: now, PolicySHA: p.SHA, ControlRevision: c.Revision}, {ID: strings.Repeat("b", 32), State: "submitted", Created: now, JobID: job, CaseKey: "queued", PolicySHA: p.SHA, ControlRevision: c.Revision}}
	a.state.Sensors.Maintenance = &MaintenanceWindow{Started: now, Until: now.Add(time.Hour)}
	a.autonomyTick(now)
	if a.autonomy.Cases[1].State != "succeeded" {
		t.Fatal("maintenance blocked receipt collection", a.autonomy.Cases[1])
	}
}

func TestHostAllInArchivedServiceUnknownImpactFailureIsIdempotent(t *testing.T) {
	a, p, c := hostAllInTestAgent(t)
	now := time.Now().UTC()
	x := autonomyCase{ID: strings.Repeat("a", 32), JobID: strings.Repeat("b", 32), CaseKey: "original", PolicySHA: p.SHA, ControlRevision: c.Revision, State: "closed_unknown", Created: now, OperationKind: "action", Action: &ActionRequest{Kind: "stop_service", Unit: "app.service"}, ActionBinding: &autonomyActionBinding{Service: &StoppedService{Unit: "app.service"}}}
	a.autonomy.Cases = []autonomyCase{x}
	a.autonomy.UnknownClosures = map[string]string{x.JobID: x.CaseKey}
	if !a.archiveAutonomyLocked(true) {
		t.Fatal(a.autonomy.CapacityDetail)
	}
	a.services = &hostServiceFixture{receipts: map[string]map[string]any{x.JobID: {"state": "failed", "effect": "unknown", "result_known": false, "policy_sha256": p.SHA, "control_revision": c.Revision, "case_key": x.CaseKey, "detail": "synthetic root failure"}}}
	a.autonomyMu.Lock()
	a.reconcileArchivedUnknownLocked(now)
	a.autonomyMu.Unlock()
	for deadline := time.Now().Add(3 * time.Second); ; {
		a.autonomyMu.Lock()
		done := len(a.autonomy.UnknownWatches) == 0
		a.autonomyMu.Unlock()
		if done {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("archived failure did not complete")
		}
		time.Sleep(5 * time.Millisecond)
	}
	got, e := a.readArchivedUnknownLocked(x.ID, x.JobID)
	if e != nil || got.State != "closed_unknown" || got.Verified || !strings.Contains(got.Detail, "影响未知") || got.ObservationEndedAt.IsZero() || got.MismatchedTerminalReceipt != nil {
		t.Fatal(got, e)
	}
	a.autonomyMu.Lock()
	a.reconcileArchivedUnknownLocked(now.Add(time.Minute))
	a.autonomyMu.Unlock()
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.state.Actions) != 1 || a.state.Actions[0].ID != x.JobID || a.state.Actions[0].Status != "failed" {
		t.Fatal("late failure duplicated action receipt", a.state.Actions)
	}
}

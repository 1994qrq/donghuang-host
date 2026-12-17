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

func TestHostAllInArchiveIOFailureRemainsVisibleAfterSave(t *testing.T) {
	for _, problem := range []string{"directory-is-file", "target-is-directory"} {
		t.Run(problem, func(t *testing.T) {
			a, _, _ := hostAllInTestAgent(t)
			for i := 0; i < 350; i++ {
				a.autonomy.Cases = append(a.autonomy.Cases, autonomyCase{ID: fmt.Sprintf("%032x", i+1), State: "failed", Detail: strings.Repeat("x", 10000)})
			}
			dir := filepath.Join(filepath.Dir(a.path), "autonomy-archive")
			if problem == "directory-is-file" {
				if e := os.WriteFile(dir, []byte("injected archive path fault"), 0600); e != nil {
					t.Fatal(e)
				}
			} else if e := os.MkdirAll(filepath.Join(dir, a.autonomy.Cases[0].ID+".json"), 0700); e != nil {
				t.Fatal(e)
			}
			if a.prepareAutonomyCapacityLocked(time.Now()) {
				t.Fatal("archive I/O failure did not stop fresh work")
			}
			if e := a.saveAutonomyLocked(); e != nil {
				t.Fatal(e)
			}
			a.loadAutonomy()
			w := httptest.NewRecorder()
			a.serveAutonomy(w, httptest.NewRequest("GET", "/api/v1/autonomy", nil), "autonomy")
			var view map[string]any
			if e := json.Unmarshal(w.Body.Bytes(), &view); e != nil {
				t.Fatal(e)
			}
			if w.Code != 200 || view["capacity_blocked"] != true || view["effective_enabled"] != false || view["error"] == "" || !strings.Contains(view["error"].(string), "归档") {
				t.Fatal("archive cause disappeared after successful state save", view)
			}
			if problem == "directory-is-file" {
				if e := os.Remove(dir); e != nil {
					t.Fatal(e)
				}
			} else if e := os.Remove(filepath.Join(dir, a.autonomy.Cases[0].ID+".json")); e != nil {
				t.Fatal(e)
			}
			if !a.prepareAutonomyCapacityLocked(time.Now()) || a.autonomy.CapacityBlocked || strings.Contains(a.autonomy.Status, "容量暂停") {
				t.Fatal("recovered archive retained the pause status", a.autonomy.Status, a.autonomy.CapacityDetail)
			}
			w = httptest.NewRecorder()
			a.serveAutonomy(w, httptest.NewRequest("GET", "/api/v1/autonomy", nil), "autonomy")
			if e := json.Unmarshal(w.Body.Bytes(), &view); e != nil || view["capacity_blocked"] != false || view["capacity_detail"] != "" || view["error"] != "" {
				t.Fatal("recovered archive GET still reports stale error", view, e)
			}
		})
	}
}

func TestHostAllInRepairUnknownClosureFailsClosedForExistingEvidence(t *testing.T) {
	for _, scenario := range []string{"corrupt-spool", "request-without-receipt", "null-receipt", "corrupt-receipt", "corrupt-archive", "missing-all"} {
		t.Run(scenario, func(t *testing.T) {
			a, p, c := hostAllInTestAgent(t)
			x := autonomyCase{ID: strings.Repeat("a", 32), JobID: strings.Repeat("b", 32), State: "uncertain", PolicySHA: p.SHA, ControlRevision: c.Revision, CaseKey: "closure-bound"}
			if scenario == "missing-all" {
				for _, root := range []string{a.repairSpool(), a.repairArchive(), filepath.Join(a.repairStatusDir(), "jobs")} {
					if e := os.MkdirAll(root, 0700); e != nil {
						t.Fatal(e)
					}
				}
			}
			if scenario == "corrupt-spool" || scenario == "corrupt-archive" {
				dir := a.repairSpool()
				if scenario == "corrupt-archive" {
					dir = a.repairArchive()
				}
				dir = filepath.Join(dir, x.JobID)
				if e := os.MkdirAll(dir, 0700); e != nil {
					t.Fatal(e)
				}
				if e := os.WriteFile(filepath.Join(dir, "request.json"), []byte("not valid json"), 0600); e != nil {
					t.Fatal(e)
				}
			} else if scenario != "missing-all" {
				if e := a.writeRepair(repairRequest{ID: x.JobID, Created: time.Now(), Operation: "autonomous", PolicySHA: p.SHA, ControlRevision: c.Revision, CaseKey: x.CaseKey}); e != nil {
					t.Fatal(e)
				}
				if scenario == "null-receipt" || scenario == "corrupt-receipt" {
					dir := filepath.Join(a.repairStatusDir(), "jobs", x.JobID)
					if e := os.MkdirAll(dir, 0700); e != nil {
						t.Fatal(e)
					}
					body := "null"
					if scenario == "corrupt-receipt" {
						body = "invalid-json"
					}
					if e := os.WriteFile(filepath.Join(dir, "receipt.json"), []byte(body), 0600); e != nil {
						t.Fatal(e)
					}
				}
			}
			if got := a.canCloseUnknownAutonomy(x); got != (scenario == "missing-all") {
				t.Fatal("existing/indeterminate execution evidence allowed unknown closure", scenario, got)
			}
		})
	}
}

func TestHostAllInUnknownClosureRequiresServiceController(t *testing.T) {
	a, p, c := hostAllInTestAgent(t)
	a.services = nil
	x := autonomyCase{ID: strings.Repeat("a", 32), JobID: strings.Repeat("b", 32), State: "uncertain", PolicySHA: p.SHA, ControlRevision: c.Revision, CaseKey: "closure-bound", OperationKind: "action", Action: &ActionRequest{Kind: "stop_service", Unit: "app.service"}}
	if a.canCloseUnknownAutonomy(x) {
		t.Fatal("missing controller cannot prove that the durable queue is absent")
	}
}

func TestHostAllInCapacityStillReconcilesAfterInvestigatingCase(t *testing.T) {
	a, p, c := hostAllInTestAgent(t)
	now := time.Now().UTC()
	job := strings.Repeat("d", 32)
	if e := a.writeRepair(repairRequest{ID: job, Created: now, Operation: "autonomous", PolicySHA: p.SHA, ControlRevision: c.Revision, CaseKey: "queued"}); e != nil {
		t.Fatal(e)
	}
	writeAuthorityReceipt(t, a, job, map[string]any{"state": "succeeded", "detail": "synthetic terminal receipt"})
	a.autonomy.Cases = []autonomyCase{
		{ID: strings.Repeat("a", 32), State: "investigating", Created: now, PolicySHA: p.SHA, ControlRevision: c.Revision},
		{ID: strings.Repeat("b", 32), State: "submitted", Created: now, JobID: job, CaseKey: "queued", PolicySHA: p.SHA, ControlRevision: c.Revision},
		{ID: strings.Repeat("c", 32), State: "closed_unknown", Created: now, JobID: strings.Repeat("e", 32), CaseKey: "archive"},
	}
	a.autonomy.UnknownClosures = map[string]string{strings.Repeat("e", 32): "archive"}
	if e := os.WriteFile(filepath.Join(filepath.Dir(a.path), "autonomy-archive"), []byte("injected archive fault"), 0600); e != nil {
		t.Fatal(e)
	}
	a.autonomyTick(now)
	if !a.autonomy.CapacityBlocked || a.autonomy.Cases[1].State != "succeeded" {
		t.Fatal("blocked investigation prevented receipt reconciliation", a.autonomy.Cases[1].State, a.autonomy.CapacityDetail)
	}
}

func TestHostAllInProactiveArchiveSkipsMalformedHistoricalBinding(t *testing.T) {
	a, _, _ := hostAllInTestAgent(t)
	goodID, goodJob := strings.Repeat("a", 32), strings.Repeat("b", 32)
	a.autonomy.Cases = []autonomyCase{{ID: "historical-fallback", JobID: "legacy", CaseKey: "old", State: "closed_unknown"}, {ID: goodID, JobID: goodJob, CaseKey: "good", State: "closed_unknown"}}
	a.autonomy.UnknownClosures = map[string]string{goodJob: "good"}
	if !a.prepareAutonomyCapacityLocked(time.Now()) || a.autonomy.CapacityBlocked || len(a.autonomy.Cases) != 1 || a.autonomy.Cases[0].ID != "historical-fallback" || a.autonomy.UnknownWatches[goodJob] != goodID {
		t.Fatal("optional compaction blocked behind malformed historical ID", a.autonomy)
	}
}

func TestHostAllInArchivedUnknownRequiresExistingNonemptyReplayKey(t *testing.T) {
	a, _, _ := hostAllInTestAgent(t)
	x := autonomyCase{ID: strings.Repeat("a", 32), JobID: strings.Repeat("b", 32), State: "closed_unknown"}
	b, _ := json.Marshal(x)
	if e := writeConfigBytes(filepath.Join(filepath.Dir(a.path), "autonomy-archive", x.ID+".json"), b); e != nil {
		t.Fatal(e)
	}
	for _, keys := range []map[string]string{nil, {x.JobID: ""}} {
		a.autonomy.UnknownClosures = keys
		if _, e := a.readArchivedUnknownLocked(x.ID, x.JobID); e == nil {
			t.Fatal("missing/empty replay key accepted as a bound archive")
		}
	}
}

func TestHostAllInTerminalMismatchedServiceReceiptEndsOnlyObservation(t *testing.T) {
	a, p, c := hostAllInTestAgent(t)
	now := time.Now().UTC()
	x := autonomyCase{ID: strings.Repeat("a", 32), JobID: strings.Repeat("b", 32), State: "closed_unknown", PolicySHA: p.SHA, ControlRevision: c.Revision, CaseKey: "original", Created: now, OperationKind: "action", Action: &ActionRequest{Kind: "stop_service", Unit: "app.service"}}
	a.autonomy.Cases = []autonomyCase{x}
	a.autonomy.UnknownClosures = map[string]string{x.JobID: x.CaseKey}
	if !a.archiveAutonomyLocked(true) {
		t.Fatal(a.autonomy.CapacityDetail)
	}
	a.services = &hostServiceFixture{receipts: map[string]map[string]any{x.JobID: {"state": "failed", "effect": "unknown", "result_known": false, "policy_sha256": p.SHA, "control_revision": "different", "case_key": x.CaseKey}}}
	a.reconcileArchivedUnknownLocked(now)
	got, e := a.readArchivedUnknownLocked(x.ID, x.JobID)
	if e != nil || got.State != "closed_unknown" || got.ObservationEndedAt.IsZero() || !strings.Contains(got.ObservationEndReason, "绑定不一致") || got.Verified || !got.LateReceiptAt.IsZero() || got.LateReceiptState != "" || got.ActionReceipt != nil || got.NativeReceipt != nil || got.MismatchedTerminalReceipt == nil {
		t.Fatal("mismatched terminal receipt applied or lost explicit unknown outcome", got, e)
	}
	if len(a.autonomy.UnknownWatches) != 0 || a.autonomy.UnknownClosures[x.JobID] != x.CaseKey {
		t.Fatal("ended observation lost replay protection or stayed active")
	}
}

func TestHostAllInRepairObservationWaitsForActualWorkerTermination(t *testing.T) {
	for _, scenario := range []string{"missing-receipt", "state-unknown", "worker-running", "worker-running-finished-flag", "worker-failed-without-finished-flag", "worker-corrupt", "worker-finished-mismatch", "worker-absent-mismatch", "worker-finished-impact-unknown"} {
		t.Run(scenario, func(t *testing.T) {
			a, p, c := hostAllInTestAgent(t)
			now := time.Now().UTC()
			x := autonomyCase{ID: strings.Repeat("a", 32), JobID: strings.Repeat("b", 32), State: "closed_unknown", PolicySHA: p.SHA, ControlRevision: c.Revision, CaseKey: "original", Created: now}
			key := "different"
			if scenario == "worker-finished-impact-unknown" {
				key = x.CaseKey
			}
			if e := a.writeRepair(repairRequest{ID: x.JobID, Created: now, Operation: "autonomous", PolicySHA: p.SHA, ControlRevision: c.Revision, CaseKey: key}); e != nil {
				t.Fatal(e)
			}
			if scenario != "missing-receipt" {
				state := "failed"
				if scenario == "state-unknown" {
					state = "unknown"
				}
				writeAuthorityReceipt(t, a, x.JobID, map[string]any{"state": state, "effect": "unknown", "result_known": false, "detail": "synthetic root package outcome"})
			}
			if strings.HasPrefix(scenario, "worker-") && scenario != "worker-absent-mismatch" {
				worker := []byte(`{"state":"failed","unit_finished":true}`)
				if scenario == "worker-running" {
					worker = []byte(`{"state":"running","unit_finished":false}`)
				} else if scenario == "worker-running-finished-flag" {
					worker = []byte(`{"state":"running","unit_finished":true}`)
				} else if scenario == "worker-failed-without-finished-flag" {
					worker = []byte(`{"state":"failed"}`)
				} else if scenario == "worker-corrupt" {
					worker = []byte(`not-json`)
				}
				if e := writeConfigBytes(filepath.Join(a.repairStatusDir(), "jobs", x.JobID, "package-worker.json"), worker); e != nil {
					t.Fatal(e)
				}
			}
			a.autonomy.Cases = []autonomyCase{x}
			a.autonomy.UnknownClosures = map[string]string{x.JobID: x.CaseKey}
			if !a.archiveAutonomyLocked(true) {
				t.Fatal(a.autonomy.CapacityDetail)
			}
			// Age alone never discards missing or indeterminate evidence.
			a.reconcileArchivedUnknownLocked(now.Add(366 * 24 * time.Hour))
			got, e := a.readArchivedUnknownLocked(x.ID, x.JobID)
			ended := scenario == "worker-finished-mismatch" || scenario == "worker-absent-mismatch" || scenario == "worker-finished-impact-unknown"
			if e != nil || (!got.ObservationEndedAt.IsZero()) != ended || got.State != "closed_unknown" || got.Verified || a.autonomy.UnknownClosures[x.JobID] != x.CaseKey {
				t.Fatal("observation conflated final root outcome with missing/active worker or success", scenario, got, e)
			}
			if (len(a.autonomy.UnknownWatches) == 0) != ended {
				t.Fatal("observer membership differs from explicit terminal evidence", scenario)
			}
			if ended && scenario != "worker-finished-impact-unknown" && (got.NativeReceipt != nil || got.MismatchedTerminalReceipt == nil || !got.LateReceiptAt.IsZero() || got.LateReceiptState != "") {
				t.Fatal("mismatched diagnostic polluted regular result fields", got)
			}
		})
	}
}

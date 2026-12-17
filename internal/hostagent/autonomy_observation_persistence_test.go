package hostagent

import (
	"donghuang/internal/storage"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestHostAllInRepairAbsenceRequiresAvailableSourceRoots(t *testing.T) {
	for _, rootName := range []string{"spool", "archive", "receipts"} {
		for _, fault := range []string{"missing", "not-directory", "permission", "accepted-empty", "healthy-empty"} {
			t.Run(rootName+"/"+fault, func(t *testing.T) {
				if fault == "permission" && (runtime.GOOS != "linux" || os.Geteuid() == 0) {
					t.Skip("Linux non-root permission scenario is verified on the isolated Lab")
				}
				a, p, c := hostAllInTestAgent(t)
				roots := map[string]string{"spool": a.repairSpool(), "archive": a.repairArchive(), "receipts": filepath.Join(a.repairStatusDir(), "jobs")}
				for _, path := range roots {
					if e := os.MkdirAll(path, 0700); e != nil {
						t.Fatal(e)
					}
				}
				x := autonomyCase{State: "uncertain", JobID: strings.Repeat("b", 32), PolicySHA: p.SHA, ControlRevision: c.Revision, CaseKey: "original"}
				root := roots[rootName]
				switch fault {
				case "missing", "not-directory":
					if e := os.Remove(root); e != nil {
						t.Fatal(e)
					}
					if fault == "not-directory" {
						if e := os.WriteFile(root, []byte("synthetic source failure"), 0600); e != nil {
							t.Fatal(e)
						}
					}
				case "permission":
					if e := os.Chmod(root, 0000); e != nil {
						t.Fatal(e)
					}
					t.Cleanup(func() { _ = os.Chmod(root, 0700) })
					if _, e := os.Stat(filepath.Join(root, x.JobID)); !os.IsPermission(e) {
						t.Fatal("fixture did not deny actual child access", e)
					}
				case "accepted-empty":
					if e := os.Mkdir(filepath.Join(root, x.JobID), 0700); e != nil {
						t.Fatal(e)
					}
				}
				if got := a.canCloseUnknownAutonomy(x); got != (fault == "healthy-empty") {
					t.Fatal("unavailable source or accepted job was treated as absent", rootName, fault, got)
				}
				if got := a.repairNeverSubmitted(x.JobID); got != (fault == "healthy-empty") {
					t.Fatal("tick's never-submitted path bypassed the same source proof", rootName, fault, got)
				}
			})
		}
	}
}

func waitUnknownReceiptWorker(t *testing.T, a *Agent, jobID string) {
	t.Helper()
	for deadline := time.Now().Add(3 * time.Second); ; {
		if _, busy := a.autonomyActionsRunning.Load(jobID); !busy {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("synthetic receipt application did not finish")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestHostAllInObservationErrorsSurviveTicksBatchesAndRestart(t *testing.T) {
	for _, fault := range []string{"read", "write", "async-read", "async-finish-write"} {
		t.Run(fault, func(t *testing.T) {
			a, p, c := hostAllInTestAgent(t)
			now := time.Now().UTC()
			a.autonomy.UnknownClosures = map[string]string{}
			var first autonomyCase
			for i := 1; i <= 10; i++ {
				x := autonomyCase{ID: fmt.Sprintf("%032x", 100+i), JobID: fmt.Sprintf("%032x", i), CaseKey: fmt.Sprintf("key-%d", i), PolicySHA: p.SHA, ControlRevision: c.Revision, State: "closed_unknown", Created: now, OperationKind: "action", Action: &ActionRequest{Kind: "stop_service", Unit: "app.service"}, ActionBinding: &autonomyActionBinding{Service: &StoppedService{Unit: "app.service"}}}
				if i == 1 {
					first = x
				}
				a.autonomy.Cases = append(a.autonomy.Cases, x)
				a.autonomy.UnknownClosures[x.JobID] = x.CaseKey
			}
			for len(a.autonomy.Cases) > 0 {
				if !a.archiveAutonomyLocked(true) {
					t.Fatal(a.autonomy.CapacityDetail)
				}
			}
			a.autonomy.Cases = []autonomyCase{{ID: "synthetic-invalid-case", JobID: "synthetic-invalid-job", State: "closed_unknown", CaseKey: "invalid"}}
			path := filepath.Join(filepath.Dir(a.path), "autonomy-archive", first.ID+".json")
			original, e := os.ReadFile(path)
			if e != nil {
				t.Fatal(e)
			}
			revision := "different"
			if strings.HasPrefix(fault, "async-") {
				revision = c.Revision
			}
			fixture := &hostServiceFixture{receipts: map[string]map[string]any{first.JobID: {"state": "failed", "effect": "unknown", "result_known": false, "policy_sha256": p.SHA, "control_revision": revision, "case_key": first.CaseKey, "detail": "synthetic root outcome"}}}
			if fault == "read" {
				if e := os.WriteFile(path, []byte("synthetic-corrupt-json"), 0600); e != nil {
					t.Fatal(e)
				}
				a.services = fixture
			} else if fault == "async-finish-write" {
				a.services = fixture
				if e := os.Remove(path); e != nil {
					t.Fatal(e)
				}
				if e := os.Mkdir(path, 0700); e != nil {
					t.Fatal(e)
				}
				// Exercise the real asynchronous finish handler with its already
				// read case, injecting a subsequent archive-write fault in TempDir.
				a.autonomyMu.Lock()
				a.finishClosedAutonomyActionLocked(&first, "failed", "synthetic asynchronous callback", &ActionReceipt{ID: first.JobID, Status: "failed"}, fixture.receipts[first.JobID])
				a.autonomyMu.Unlock()
			} else {
				a.services = &archiveWriteFaultService{hostServiceFixture: fixture, fault: func() {
					if e := os.Remove(path); e != nil {
						t.Fatal(e)
					}
					if e := os.Mkdir(path, 0700); e != nil {
						t.Fatal(e)
					}
				}}
			}
			// Full tick also runs proactive compaction with an invalid active case.
			a.autonomyTick(now)
			waitUnknownReceiptWorker(t, a, first.JobID)
			a.autonomyMu.Lock()
			issue, exists := a.autonomy.UnknownWatchErrors[first.JobID]
			readFault := fault == "read" || fault == "async-read"
			if !exists || (readFault && !issue.Read) || (!readFault && !issue.Write) {
				a.autonomyMu.Unlock()
				t.Fatal("per-job failure was not recorded", fault, issue)
			}
			if e := a.saveAutonomyLocked(); e != nil {
				a.autonomyMu.Unlock()
				t.Fatal(e)
			}
			raw, readErr := storage.ReadStateJSON(a.autonomyFile("state"), 4<<20)
			var onDisk autonomyStore
			if readErr != nil || json.Unmarshal(raw, &onDisk) != nil || onDisk.UnknownWatchErrors[first.JobID] != issue || onDisk.UnknownWatches[first.JobID] != first.ID {
				a.autonomyMu.Unlock()
				t.Fatal("required restart state was not serialized", readErr)
			}
			a.autonomy = autonomyStore{}
			a.loadAutonomy()
			if a.autonomy.UnknownWatchErrors[first.JobID] != issue || a.autonomy.UnknownWatches[first.JobID] != first.ID {
				a.autonomyMu.Unlock()
				t.Fatal("fresh store reconstruction lost observer error")
			}
			cursor := a.autonomy.UnknownWatchCursor
			a.autonomyMu.Unlock()
			if cursor != fmt.Sprintf("%032x", 4) {
				t.Fatal("fixture did not stop at first batch", cursor)
			}
			// This batch sees jobs 5..8, never the failing job 1.
			a.autonomyTick(now.Add(time.Second))
			w := httptest.NewRecorder()
			a.serveAutonomy(w, httptest.NewRequest("GET", "/api/v1/autonomy", nil), "autonomy")
			var view map[string]any
			if e := json.Unmarshal(w.Body.Bytes(), &view); e != nil {
				t.Fatal(e)
			}
			detail, _ := view["unknown_observation_detail"].(string)
			needle := "写入未确认"
			if readFault {
				needle = "不可读"
			}
			if view["unknown_observation_error_count"] != float64(1) || !strings.Contains(detail, needle) || !strings.Contains(detail, "绑定无效") || strings.Contains(detail, path) {
				t.Fatal("another batch or active invalid binding masked prior I/O failure", view)
			}
			if _, exposed := view["unknown_observation_errors"]; exposed {
				t.Fatal("private per-job error index exposed instead of summary")
			}
			if fault != "read" {
				if e := os.Remove(path); e != nil {
					t.Fatal(e)
				}
			}
			if e := os.WriteFile(path, original, 0600); e != nil {
				t.Fatal(e)
			}
			// Jobs 9,10,1,2: only job 1 recovery may clear job 1's issue.
			a.autonomyTick(now.Add(2 * time.Second))
			waitUnknownReceiptWorker(t, a, first.JobID)
			a.autonomyMu.Lock()
			_, remains := a.autonomy.UnknownWatchErrors[first.JobID]
			stillWrites := strings.Contains(a.autonomy.UnknownWatchDetail, "写入未确认")
			a.autonomyMu.Unlock()
			if remains || stillWrites {
				t.Fatal("successful corresponding recovery did not clear its error")
			}
		})
	}
}

func TestHostAllInObservationErrorIndexIsBoundedAndPrivate(t *testing.T) {
	a, _, _ := hostAllInTestAgent(t)
	a.autonomy.UnknownWatches = map[string]string{}
	a.autonomy.UnknownWatchErrors = map[string]autonomyObservationError{}
	for i := 0; i < 4096; i++ {
		id := fmt.Sprintf("%032x", i+1)
		a.autonomy.UnknownWatches[id] = fmt.Sprintf("%032x", i+5000)
		a.autonomy.UnknownWatchErrors[id] = autonomyObservationError{Read: true, Since: time.Now().UTC()}
	}
	a.recordUnknownWatchErrorLocked("not-an-observer", true)
	if len(a.autonomy.UnknownWatchErrors) != 4096 {
		t.Fatal("arbitrary non-observer enlarged error index")
	}
	extra := strings.Repeat("e", 32)
	a.autonomy.UnknownWatches[extra] = strings.Repeat("f", 32)
	a.recordUnknownWatchErrorLocked(extra, true)
	if len(a.autonomy.UnknownWatchErrors) != 4096 || !a.autonomy.CapacityBlocked {
		t.Fatal("error index exceeded explicit retention bound")
	}
	b, e := json.Marshal(a.autonomy.UnknownWatchErrors)
	if e != nil || len(b) > 1<<20 {
		t.Fatal("bounded flags unexpectedly exceeded their byte envelope", len(b), e)
	}
}

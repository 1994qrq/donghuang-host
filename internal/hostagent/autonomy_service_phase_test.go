package hostagent

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestHostAllInRealServiceReceiptShapesKeepNonterminalCasesOpen(t *testing.T) {
	a, p, c := hostAllInTestAgent(t)
	dir := t.TempDir()
	spool, receipts, marker := filepath.Join(dir, "spool"), filepath.Join(dir, "receipts"), filepath.Join(dir, "marker.json")
	for _, root := range []string{spool, receipts} {
		if e := os.Mkdir(root, 0700); e != nil {
			t.Fatal(e)
		}
	}
	metadata, _ := json.Marshal(map[string]any{"autonomous_authorization_version": 1, "autonomous_spool": spool, "durable_receipts_path": receipts})
	if e := os.WriteFile(marker, metadata, 0600); e != nil {
		t.Fatal(e)
	}
	a.services = spoolController{dir: filepath.Join(dir, "manual"), marker: marker, status: marker}
	now := time.Now().UTC()
	x := autonomyCase{ID: strings.Repeat("1", 32), JobID: strings.Repeat("2", 32), CaseKey: "phase-contract", PolicySHA: p.SHA, ControlRevision: c.Revision, State: "uncertain", Created: now, Updated: now, OperationKind: "action", Action: &ActionRequest{Kind: "stop_service", Unit: "app.service"}, ActionBinding: &autonomyActionBinding{Service: &StoppedService{Unit: "app.service"}}}
	a.autonomy.Cases = []autonomyCase{x}
	auth := map[string]any{"policy_sha256": p.SHA, "control_revision": c.Revision, "case_key": x.CaseKey}
	job := filepath.Join(receipts, x.JobID)
	postClosure := func() *httptest.ResponseRecorder {
		t.Helper()
		body, err := json.Marshal(map[string]any{"confirmed": true, "job_id": x.JobID, "updated_at": x.Updated})
		if err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		route := "autonomy/" + x.ID + "/close-unknown"
		if !a.serveAutonomy(w, httptest.NewRequest("POST", "/api/v1/"+route, strings.NewReader(string(body))), route) {
			t.Fatal("closure route was not handled")
		}
		return w
	}
	// Synthetic disk records use the actual Python helper's persisted shapes.
	// At target_bound only bound-action.json is written; receipt stays queued
	// without binding fields until the helper publishes the running receipt.
	for _, stage := range []string{"queued", "target_bound", "running", "future_phase"} {
		r := map[string]any{"id": x.JobID, "origin": "autonomous", "state": "queued", "action": "stop", "request_sha256": strings.Repeat("e", 64), "mutation_started": false}
		if stage == "target_bound" {
			b, _ := json.Marshal(map[string]any{"request_sha256": r["request_sha256"], "authorization": auth, "target": map[string]any{"Id": "app.service"}})
			if e := writeConfigBytes(filepath.Join(job, "bound-action.json"), b); e != nil {
				t.Fatal(e)
			}
		}
		if stage == "running" || stage == "future_phase" {
			r["state"], r["phase"] = stage, "executing"
			for key, value := range auth {
				r[key] = value
			}
		}
		b, _ := json.Marshal(r)
		if e := writeConfigBytes(filepath.Join(job, "receipt.json"), b); e != nil {
			t.Fatal(e)
		}
		if a.canCloseUnknownAutonomy(x) {
			t.Fatal("nonterminal receipt permitted closure", stage)
		}
		copy := x
		if !a.reconcileAutonomyActionLocked(&copy, now) || copy.State != "submitted" {
			t.Fatal("nonterminal missing fields were called a mismatch", stage, copy.State)
		}
		w := postClosure()
		var rejection map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &rejection); err != nil {
			t.Fatal("closure rejection was not JSON", stage, err)
		}
		control, e := a.autonomyControl()
		if w.Code != http.StatusBadRequest || rejection["error"] != "该作业正在处理、已有确定回执或不属于未知状态，不能按未知结案" || e != nil || control.Revision != c.Revision || a.autonomy.Cases[0].State != "uncertain" {
			t.Fatal("POST did not reject the nonterminal receipt for the expected reason", stage, w.Code, rejection, e)
		}
	}
	terminal := map[string]any{"id": x.JobID, "origin": "autonomous", "state": "failed", "phase": "effect_unknown", "effect": "unknown", "result_known": false, "detail": "synthetic terminal receipt"}
	for key, value := range auth {
		terminal[key] = value
	}
	b, _ := json.Marshal(terminal)
	if e := writeConfigBytes(filepath.Join(job, "receipt.json"), b); e != nil {
		t.Fatal(e)
	}
	if a.canCloseUnknownAutonomy(x) {
		t.Fatal("matching terminal receipt offered unknown closure")
	}
	a.autonomyMu.Lock()
	a.reconcileAutonomyActionLocked(&a.autonomy.Cases[0], now)
	a.autonomyMu.Unlock()
	waitUnknownReceiptWorker(t, a, x.JobID)
	a.autonomyMu.Lock()
	state := a.autonomy.Cases[0].State
	a.autonomyMu.Unlock()
	if state != "failed" {
		t.Fatal("terminal receipt did not leave pending state", state)
	}
	for key := range auth {
		delete(terminal, key)
	}
	terminal["phase"], terminal["effect"] = "preflight", "not_started"
	b, _ = json.Marshal(terminal)
	if e := writeConfigBytes(filepath.Join(job, "receipt.json"), b); e != nil {
		t.Fatal(e)
	}
	if !a.canCloseUnknownAutonomy(x) {
		t.Fatal("known terminal early refusal lost conservative unknown closure")
	}
	// Positive control uses the exact same HTTP request construction as the
	// nonterminal stages; a malformed request must not make those tests pass.
	a.autonomyMu.Lock()
	a.autonomy.Cases[0] = x
	a.autonomyMu.Unlock()
	w := postClosure()
	control, e := a.autonomyControl()
	if w.Code != http.StatusOK || e != nil || control.Revision == c.Revision || a.autonomy.Cases[0].State != "closed_unknown" || a.autonomy.UnknownClosures[x.JobID] != x.CaseKey {
		t.Fatal("terminal mismatch did not permit the same valid POST to close as unknown", w.Code, w.Body.String(), e)
	}
}

func TestHostAllInRepairMismatchCannotCloseBeforeTerminal(t *testing.T) {
	a, p, c := hostAllInTestAgent(t)
	x := autonomyCase{State: "uncertain", JobID: strings.Repeat("b", 32), PolicySHA: p.SHA, ControlRevision: c.Revision, CaseKey: "original"}
	if e := a.writeRepair(repairRequest{ID: x.JobID, Created: time.Now(), PolicySHA: p.SHA, ControlRevision: c.Revision, CaseKey: "different"}); e != nil {
		t.Fatal(e)
	}
	for _, state := range []string{"queued", "running", "target_bound", "unknown", "failed", "succeeded"} {
		writeAuthorityReceipt(t, a, x.JobID, map[string]any{"state": state})
		if got := a.canCloseUnknownAutonomy(x); got != (state == "failed" || state == "succeeded") {
			t.Fatal(state, got)
		}
	}
	writeAuthorityReceipt(t, a, x.JobID, map[string]any{"state": "failed", "effect": "unknown", "result_known": false})
	worker := filepath.Join(a.repairStatusDir(), "jobs", x.JobID, "package-worker.json")
	for _, value := range []string{`{"state":"running","unit_finished":false}`, `{"state":"running","unit_finished":true}`, `{"state":"failed"}`, `not-json`} {
		if e := writeConfigBytes(worker, []byte(value)); e != nil {
			t.Fatal(e)
		}
		if a.canCloseUnknownAutonomy(x) {
			t.Fatal("mismatched root failure hid a live/unconfirmed package worker", value)
		}
	}
	if e := writeConfigBytes(worker, []byte(`{"state":"failed","unit_finished":true}`)); e != nil {
		t.Fatal(e)
	}
	if !a.canCloseUnknownAutonomy(x) {
		t.Fatal("finished mismatched worker lacked explicit unknown closure")
	}
}

func TestHostAllInDanglingRepairJobIsPresentNotNeverSubmitted(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("real symlink semantics are verified in Linux Lab")
	}
	a, _, _ := hostAllInTestAgent(t)
	id := strings.Repeat("d", 32)
	roots := []string{a.repairSpool(), a.repairArchive(), filepath.Join(a.repairStatusDir(), "jobs")}
	for _, root := range roots {
		if e := os.MkdirAll(root, 0700); e != nil {
			t.Fatal(e)
		}
	}
	for _, root := range roots {
		link := filepath.Join(root, id)
		if e := os.Symlink(filepath.Join(t.TempDir(), "absent"), link); e != nil {
			t.Fatal(e)
		}
		if a.repairNeverSubmitted(id) || a.repairAutonomyJobMissing(id) {
			t.Fatal("dangling entry misreported as never submitted", root)
		}
		if e := os.Remove(link); e != nil {
			t.Fatal(e)
		}
	}
}

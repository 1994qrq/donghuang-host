package hostagent

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRepairPreviewDoesNotExecuteAndConfirmationBindsHash(t *testing.T) {
	a, _ := actionAgent(t)
	a.sensorRoot = t.TempDir()
	dir := a.repairStatusDir()
	os.MkdirAll(dir, 0700)
	ready, _ := json.Marshal(map[string]string{"spool": a.repairSpool()})
	os.WriteFile(filepath.Join(dir, "ready"), ready, 0600)
	plan := RepairPlan{Title: "harmless sample", Workspace: "/srv/sample", BackupPaths: []string{"/srv/sample/app.py"}, Verify: []RepairCommand{{Argv: []string{"/usr/bin/true"}, CWD: "/srv/sample", Timeout: 5}}, RollbackBoundary: "files only"}
	b, _ := json.Marshal(plan)
	w := httptest.NewRecorder()
	a.serveRepair(w, httptest.NewRequest("POST", "/api/v1/repairs/preview", strings.NewReader(string(b))), "repairs/preview")
	if w.Code != 202 {
		t.Fatal(w.Code, w.Body.String())
	}
	var view struct {
		ID   string `json:"id"`
		Hash string `json:"plan_sha256"`
	}
	json.Unmarshal(w.Body.Bytes(), &view)
	statePath := filepath.Join(a.repairStatusDir(), "jobs", view.ID)
	os.MkdirAll(statePath, 0700)
	os.WriteFile(filepath.Join(statePath, "receipt.json"), []byte(`{"state":"previewed","allowed":true,"inventory_hash":"files"}`), 0600)
	for _, body := range []string{`{"confirmed":false}`, `{"confirmed":true,"plan_sha256":"forged","acknowledge_external_effects":true}`} {
		w = httptest.NewRecorder()
		a.serveRepair(w, httptest.NewRequest("POST", "/api/v1/repairs/"+view.ID+"/execute", strings.NewReader(body)), "repairs/"+view.ID+"/execute")
		if w.Code == 202 {
			t.Fatal("unapproved execution queued")
		}
	}
	body := `{"confirmed":true,"plan_sha256":"` + view.Hash + `","acknowledge_external_effects":true}`
	w = httptest.NewRecorder()
	a.serveRepair(w, httptest.NewRequest("POST", "/api/v1/repairs/"+view.ID+"/execute", strings.NewReader(body)), "repairs/"+view.ID+"/execute")
	if w.Code != 202 {
		t.Fatal(w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	a.serveRepair(w, httptest.NewRequest("POST", "/api/v1/repairs/"+view.ID+"/execute", strings.NewReader(body)), "repairs/"+view.ID+"/execute")
	if w.Code == 202 {
		t.Fatal("same approval replayed")
	}
}

func TestRepairRecoveryCannotPretendToUndoUpgradeOrRestart(t *testing.T) {
	for _, kind := range []string{"files", "upgrade", "restart", "running", "partial_recovery", "no_files_restored"} {
		t.Run(kind, func(t *testing.T) {
			a, _ := actionAgent(t)
			a.sensorRoot = t.TempDir()
			dir := a.repairStatusDir()
			if err := os.MkdirAll(dir, 0700); err != nil {
				t.Fatal(err)
			}
			ready, _ := json.Marshal(map[string]string{"spool": a.repairSpool()})
			os.WriteFile(filepath.Join(dir, "ready"), ready, 0600)
			plan := RepairPlan{Title: "sample", Workspace: "/srv/sample", BackupPaths: []string{"/srv/sample/a.txt"}, Changes: []RepairChange{{Path: "/srv/sample/a.txt"}}, Verify: []RepairCommand{{Argv: []string{"/usr/bin/true"}, CWD: "/srv/sample"}}, RollbackBoundary: "file contents only"}
			if kind == "upgrade" {
				plan.Commands = []RepairCommand{{Argv: []string{"apt-get", "upgrade"}}}
			}
			if kind == "restart" {
				plan.RestartUnits = []string{"sample.service"}
			}
			id := "00112233445566778899aabbccddeeff"
			b, _ := json.Marshal(plan)
			if err := a.writeRepair(repairRequest{ID: id, Created: time.Now(), Operation: "execute", PlanJSON: string(b)}); err != nil {
				t.Fatal(err)
			}
			result := map[string]any{"state": "succeeded", "backup_id": id, "backup_verified": true, "files_written_sha256": map[string]string{"/srv/sample/a.txt": strings.Repeat("a", 64)}}
			if kind == "running" {
				result["state"] = "backed_up"
			}
			if kind == "partial_recovery" || kind == "no_files_restored" {
				result["state"] = "failed"
				result["recovery_partial"] = kind == "partial_recovery"
				result["recovery_files"] = []map[string]string{{"path": "/srv/sample/a.txt", "state": "not_restored", "error": "later change"}}
			}
			receipt, _ := json.Marshal(result)
			job := filepath.Join(dir, "jobs", id)
			os.MkdirAll(job, 0700)
			os.WriteFile(filepath.Join(job, "receipt.json"), receipt, 0600)
			view, err := a.repairView(id)
			if err != nil || view["file_recovery_available"] != (kind == "files" || kind == "restart") {
				t.Fatal(view, err)
			}
			w := httptest.NewRecorder()
			a.serveRepair(w, httptest.NewRequest("POST", "/api/v1/repairs/"+id+"/recovery-plan", strings.NewReader("{}")), "repairs/"+id+"/recovery-plan")
			if (w.Code == 200) != (kind == "files" || kind == "restart") {
				t.Fatal("recovery capability mismatch", w.Code, w.Body.String())
			}
		})
	}
}

func TestModelRepairRequiresStrictJSONAndPreservesEvidenceHash(t *testing.T) {
	sum := sha256.Sum256([]byte("old"))
	hash := hex.EncodeToString(sum[:])
	raw := `{"analysis":"proposal only","suggestions":[{"title":"repair","repair_plan":{"title":"sample","workspace":"/srv/app","backup_paths":["/srv/app/a.py"],"changes":[{"path":"/srv/app/a.py","before_sha256":"` + hash + `","content":"fixed"}],"verify":[{"argv":["/usr/bin/true"],"cwd":"/srv/app","timeout_seconds":5}],"rollback_boundary":"files only"}}]}`
	reply, err := parseChatReply(raw)
	if err != nil || len(reply.Suggestions) != 1 || reply.Suggestions[0].Repair == nil || reply.Suggestions[0].Repair.Changes[0].Before != hash {
		t.Fatal(reply, err)
	}
	repaired := strings.TrimSuffix(raw, "}") + ",}"
	reply, err = parseChatReply(repaired)
	if err != nil {
		return
	}
	for _, s := range reply.Suggestions {
		if s.Repair != nil {
			t.Fatal("near-JSON executable plan was repaired into authority")
		}
	}
}

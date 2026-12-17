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

func authorityTestAgent(t *testing.T) *Agent {
	a := autonomousTestAgent(t)
	b, _ := json.Marshal(map[string]any{"available": true, "policy_sha256": strings.Repeat("a", 64), "published_at": time.Now().Unix(), "management": map[string]any{"version": 1}, "policy": map[string]any{"expires_at": time.Now().Add(time.Hour).Unix()}})
	if err := os.WriteFile(filepath.Join(a.repairStatusDir(), "autonomy-policy.json"), b, 0600); err != nil {
		t.Fatal(err)
	}
	return a
}

func TestAuthorityPreviewUsesDistinctEnvelopeAndCannotBecomeRepair(t *testing.T) {
	a := authorityTestAgent(t)
	w := httptest.NewRecorder()
	a.serveAutonomy(w, httptest.NewRequest("POST", "/", strings.NewReader(`{"form":{"scopes":[]},"checks_confirmed":true}`)), "autonomy/authorization/preview")
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	var job struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &job); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(a.repairSpool(), job.ID, "request.json"))
	if err != nil {
		t.Fatal(err)
	}
	var request map[string]any
	_ = json.Unmarshal(b, &request)
	if request["operation"] != "policy_preview" || request["plan_json"] != nil || request["form"] == nil {
		t.Fatal(request)
	}
	if _, err := a.repairView(job.ID); err == nil {
		t.Fatal("authority appeared as a repair plan")
	}
	if got := a.repairFeedback(newAliaser(nil, nil)); len(got) != 0 {
		t.Fatal("authority leaked to model", got)
	}
	w = httptest.NewRecorder()
	a.serveAutonomy(w, httptest.NewRequest("POST", "/", strings.NewReader(`{"form":{},"checks_confirmed":true}`)), "autonomy/authorization/preview")
	if w.Code == 200 {
		t.Fatal("duplicate queued authorization allowed")
	}
}

func TestAuthorityRejectsUnknownFieldsAndNeedsExplicitCheckConsent(t *testing.T) {
	for _, body := range []string{`{"form":{},"checks_confirmed":false}`, `{"form":{},"checks_confirmed":true,"plan_json":"{}"}`, `{"confirmed":true,"preview_id":"bad","preview_sha256":"bad"}`} {
		a := authorityTestAgent(t)
		w := httptest.NewRecorder()
		a.serveAutonomy(w, httptest.NewRequest("POST", "/", strings.NewReader(body)), "autonomy/authorization/preview")
		if w.Code == 200 {
			t.Fatal("invalid request accepted", body)
		}
		entries, _ := os.ReadDir(a.repairSpool())
		if len(entries) != 0 {
			t.Fatal("invalid request queued")
		}
	}
}

func TestAuthorityRevokeStopsDurableControlBeforeRootQueue(t *testing.T) {
	a := authorityTestAgent(t)
	c := autonomyControl{Enabled: true, Revision: "before", Interval: 1800, Scopes: []string{"scope-1"}}
	b, _ := json.Marshal(c)
	if err := writeConfigBytes(a.autonomyFile("control"), b); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	a.serveAutonomy(w, httptest.NewRequest("POST", "/", strings.NewReader(`{"confirmed":true}`)), "autonomy/authorization/revoke")
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	after, err := a.autonomyControl()
	if err != nil || after.Enabled || after.Revision == c.Revision {
		t.Fatal(after, err)
	}
	job, pending, err := a.authorityJob()
	if err != nil || !pending || job["operation"] != "policy_revoke" {
		t.Fatal(job, pending, err)
	}
	w = httptest.NewRecorder()
	a.serveAutonomy(w, httptest.NewRequest("POST", "/", strings.NewReader(`{"enabled":true,"confirmed":true,"scopes":["scope-1"],"interval_seconds":1800,"revision":"`+after.Revision+`"}`)), "autonomy")
	if w.Code == 200 || !strings.Contains(w.Body.String(), "授权变更") {
		t.Fatal(w.Body.String())
	}
}

func TestAuthorityStaleViewAndQueuedReceiptSurviveAgentReconstruction(t *testing.T) {
	a := authorityTestAgent(t)
	b, _ := json.Marshal(map[string]any{"available": true, "published_at": time.Now().Add(-time.Minute).Unix(), "policy": map[string]any{"expires_at": time.Now().Add(time.Hour).Unix()}})
	if err := os.WriteFile(filepath.Join(a.repairStatusDir(), "autonomy-policy.json"), b, 0600); err != nil {
		t.Fatal(err)
	}
	if a.autonomyPolicyView().Available {
		t.Fatal("stale root view accepted")
	}
	id := strings.Repeat("b", 32)
	if err := a.writeRepairEnvelope(id, authorityRequest{ID: id, Created: time.Now(), Operation: "policy_revoke", Confirmed: true}); err != nil {
		t.Fatal(err)
	}
	if err := writeConfigBytes(a.autonomyFile("authorization-job"), []byte(`{"id":"`+id+`"}`)); err != nil {
		t.Fatal(err)
	}
	newAgent := &Agent{path: a.path, sensorRoot: a.sensorRoot}
	job, pending, err := newAgent.authorityJob()
	if err != nil || !pending || job["id"] != id {
		t.Fatal(job, pending, err)
	}
}

func TestAuthorityAbandonedIndexRecoversAndRevokeCanFollowPendingPreview(t *testing.T) {
	a := authorityTestAgent(t)
	for _, root := range []string{a.repairSpool(), a.repairArchive(), filepath.Join(a.repairStatusDir(), "jobs")} {
		if e := os.MkdirAll(root, 0700); e != nil {
			t.Fatal(e)
		}
	}
	id := strings.Repeat("d", 32)
	if err := writeConfigBytes(a.autonomyFile("authorization-job"), []byte(`{"id":"`+id+`"}`)); err != nil {
		t.Fatal(err)
	}
	if job, pending, err := a.authorityJob(); err != nil || pending || job != nil {
		t.Fatal(job, pending, err)
	}
	w := httptest.NewRecorder()
	a.serveAutonomy(w, httptest.NewRequest("POST", "/", strings.NewReader(`{"form":{},"checks_confirmed":true}`)), "autonomy/authorization/preview")
	if w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	w = httptest.NewRecorder()
	a.serveAutonomy(w, httptest.NewRequest("POST", "/", strings.NewReader(`{"confirmed":true}`)), "autonomy/authorization/revoke")
	if w.Code != 200 {
		t.Fatal("pending preview prevented revoke", w.Body.String())
	}
}

func TestAuthorityStopDoesNotDescribeRejectedQueuedJobAsExecutedFailure(t *testing.T) {
	a := authorityTestAgent(t)
	id := strings.Repeat("e", 32)
	if err := a.writeRepair(repairRequest{ID: id, Created: time.Now(), Operation: "autonomous", PlanJSON: `{}`}); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(a.repairStatusDir(), "jobs", id)
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "receipt.json"), []byte(`{"state":"failed","phase":"preflight","mutation_started":false,"error":"自主运行已停止"}`), 0600); err != nil {
		t.Fatal(err)
	}
	a.autonomy.Cases = []autonomyCase{{ID: "case", State: "submitted", JobID: id, ControlRevision: "old"}}
	a.autonomyTick(time.Now())
	if a.autonomy.Cases[0].State != "stopped" || !strings.Contains(a.autonomy.Cases[0].Detail, "未执行任何修复动作") {
		t.Fatal(a.autonomy.Cases)
	}
}

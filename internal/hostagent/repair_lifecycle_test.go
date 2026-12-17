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

func TestRepairLifecycleCrossConversationAndNewPlan(t *testing.T) {
	a, _ := actionAgent(t)
	a.sensorRoot = t.TempDir()
	now := time.Now().UTC()
	os.MkdirAll(a.repairStatusDir(), 0700)
	ready, _ := json.Marshal(map[string]string{"spool": a.repairSpool()})
	os.WriteFile(filepath.Join(a.repairStatusDir(), "ready"), ready, 0600)
	plan := RepairPlan{Title: "harmless repair", Workspace: "/srv/sample", BackupPaths: []string{"/srv/sample/file.txt"}, Commands: []RepairCommand{{Argv: []string{"/usr/bin/true"}, CWD: "/srv/sample"}}, Verify: []RepairCommand{{Argv: []string{"/usr/bin/true"}, CWD: "/srv/sample"}}, RollbackBoundary: "commands not reversible"}
	for _, id := range []string{"first", "other"} {
		a.chats = append(a.chats, Conversation{ID: id, Messages: []ChatMessage{{Time: now, Suggestions: []ChatSuggestion{{ID: "repair", Status: "open", Repair: &plan}}}}})
	}
	call := func(route string, body any) *httptest.ResponseRecorder {
		b, _ := json.Marshal(body)
		w := httptest.NewRecorder()
		a.serveRepair(w, httptest.NewRequest("POST", "/api/v1/"+route, strings.NewReader(string(b))), route)
		return w
	}
	preview := func(id string) map[string]any {
		p := plan
		p.ConversationID, p.SuggestionID = id, "repair"
		w := call("repairs/preview", p)
		if w.Code != 202 {
			t.Fatal(w.Body.String())
		}
		var v map[string]any
		json.Unmarshal(w.Body.Bytes(), &v)
		dir := filepath.Join(a.repairStatusDir(), "jobs", v["id"].(string))
		os.MkdirAll(dir, 0700)
		os.WriteFile(filepath.Join(dir, "receipt.json"), []byte(`{"state":"previewed","allowed":true,"inventory_hash":"fixture"}`), 0600)
		return v
	}
	one, two := preview("first"), preview("other")
	execute := func(p map[string]any) *httptest.ResponseRecorder {
		return call("repairs/"+p["id"].(string)+"/execute", map[string]any{"confirmed": true, "acknowledge_external_effects": true, "plan_sha256": p["plan_sha256"]})
	}
	start := make(chan struct{})
	results := make(chan *httptest.ResponseRecorder, 2)
	for _, p := range []map[string]any{one, two} {
		go func(p map[string]any) { <-start; results <- execute(p) }(p)
	}
	close(start)
	first, second := <-results, <-results
	w := first
	if w.Code != 202 {
		w = second
	}
	if w.Code != 202 || first.Code == 202 && second.Code == 202 {
		t.Fatal("concurrent duplicate queued or neither accepted", first.Code, second.Code)
	}
	var queued map[string]any
	json.Unmarshal(w.Body.Bytes(), &queued)
	jobID := queued["id"].(string)
	if w = execute(two); w.Code == 202 {
		t.Fatal("same operations queued by second conversation")
	}
	for _, c := range a.chats {
		e := a.withActionExecutions(revealed(c)).Messages[0].Suggestions[0].Execution
		if e == nil || e.State != "uncertain" || e.RepairJobID != jobID {
			t.Fatal("queued repair still executable", e)
		}
	}
	dir := filepath.Join(a.repairStatusDir(), "jobs", jobID)
	os.MkdirAll(dir, 0700)
	result := []byte(`{"state":"succeeded","verified":true}`)
	os.WriteFile(filepath.Join(dir, "receipt.json"), result, 0600)
	for _, c := range a.chats {
		e := a.withActionExecutions(revealed(c)).Messages[0].Suggestions[0].Execution
		if e.State != "completed" {
			t.Fatal("completed repair still executable", e)
		}
	}
	p := plan
	p.ConversationID, p.SuggestionID = "first", "repair"
	p.Title = "edited explanation"
	if w = call("repairs/preview", p); w.Code == 202 {
		t.Fatal("bound suggestion repeat allowed")
	}
	future := revealed(a.chats[1])
	future.Messages[0].Time = time.Now().Add(time.Second)
	future.Messages[0].Suggestions[0].ID = "new-plan"
	e := a.withActionExecutions(future).Messages[0].Suggestions[0].Execution
	if e.State != "ready" {
		t.Fatal("new plan incorrectly locked forever", e)
	}
	os.WriteFile(filepath.Join(dir, "receipt.json"), []byte(`{"state":"failed","phase":"commands"}`), 0600)
	e = a.withActionExecutions(revealed(a.chats[0])).Messages[0].Suggestions[0].Execution
	if e.State != "uncertain" {
		t.Fatal("partial failure offered automatic retry", e)
	}
	os.WriteFile(filepath.Join(dir, "receipt.json"), []byte(`{corrupted`), 0600)
	e = a.withActionExecutions(revealed(a.chats[0])).Messages[0].Suggestions[0].Execution
	if e.State != "uncertain" || !strings.Contains(e.Detail, "读取不完整") {
		t.Fatal("damaged receipt did not fail closed", e)
	}
	if w = call("repairs/preview", p); w.Code == 202 {
		t.Fatal("damaged receipt allowed repeat")
	}
}

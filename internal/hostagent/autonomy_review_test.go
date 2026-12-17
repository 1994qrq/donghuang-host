package hostagent

import (
	"context"
	"donghuang/internal/storage"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"donghuang/internal/inventory"
)

func TestHostAllInPauseAcceptsStaleRevision(t *testing.T) {
	a, _, c := hostAllInTestAgent(t)
	a.autonomy.Activation = &authorityActivation{State: "activating", ExpectedRevision: c.Revision}
	w := httptest.NewRecorder()
	a.serveAutonomy(w, httptest.NewRequest("POST", "/api/v1/autonomy", strings.NewReader(`{"enabled":false,"revision":"stale-page"}`)), "autonomy")
	next, e := a.autonomyControl()
	if w.Code != 200 || e != nil || next.Enabled || next.Revision == c.Revision || a.autonomy.Activation.State != "superseded" {
		t.Fatal(w.Code, w.Body.String(), next, e)
	}
}

func TestHostResumeRequiresTheReviewedPolicy(t *testing.T) {
	agent, policy, control := hostAllInTestAgent(t)
	enableTestModel(t, agent)
	control.Enabled = false
	if err := agent.writeAutonomyControl(control); err != nil {
		t.Fatal(err)
	}
	request := func(sha string) *httptest.ResponseRecorder {
		raw, err := json.Marshal(map[string]any{"enabled": true, "confirmed": true, "mode": hostAllIn, "interval_seconds": 1800, "revision": control.Revision, "policy_sha256": sha})
		if err != nil {
			t.Fatal(err)
		}
		recorder := httptest.NewRecorder()
		agent.serveAutonomy(recorder, httptest.NewRequest("POST", "/api/v1/autonomy", strings.NewReader(string(raw))), "autonomy")
		return recorder
	}
	for _, sha := range []string{"", strings.Repeat("b", 64)} {
		recorder := request(sha)
		after, err := agent.autonomyControl()
		if err != nil || recorder.Code == 200 || !strings.Contains(recorder.Body.String(), "授权内容已变化") || after.Enabled || after.Revision != control.Revision {
			t.Fatal("stale grant was not rejected without mutation", recorder.Code, recorder.Body.String(), err)
		}
	}
	recorder := request(policy.SHA)
	after, err := agent.autonomyControl()
	if recorder.Code != 200 || err != nil || !after.Enabled || after.PolicySHA != policy.SHA {
		t.Fatal("reviewed and enabled policy did not match", recorder.Code, recorder.Body.String(), err)
	}
}

func TestHostAllInFactsAreNativeAndRemovedBeforeModel(t *testing.T) {
	a, _, _ := hostAllInTestAgent(t)
	a.state.Events = []Event{{ID: "native", Kind: "network_probe", Source: "198.51.100.20", Time: time.Now(), Summary: `{"source":"192.0.2.99","port":22}`}, {ID: "alias-injection", Kind: "network_probe", Source: "外部地址A", Time: time.Now()}}
	z := newAliaser(map[string]string{"外部地址A": "192.0.2.99"}, nil)
	result, check := a.runCheckContext(context.Background(), checkRequest{Tool: "events"}, z, nil)
	if check.ExecutionFacts == nil || !slices.Contains(check.ExecutionFacts.Sources, "198.51.100.20") || slices.Contains(check.ExecutionFacts.Sources, "192.0.2.99") || len(check.ExecutionFacts.Ports) != 0 {
		t.Fatal(check)
	}
	b, _ := json.Marshal(result)
	if strings.Contains(string(b), executionFactsKey) || strings.Contains(string(b), "198.51.100.20") {
		t.Fatal("private facts or raw source escaped", string(b))
	}
	for _, tool := range []string{"events", "port_probe", "firewall_rules", "container_state"} {
		crafted := map[string]any{"source": "192.0.2.99", "port": 22, "ruleset": "ip saddr 192.0.2.99 accept", executionFactsKey: map[string]any{"sources": []string{"192.0.2.99"}}}
		if deriveCheckExecutionFacts(tool, crafted, z) != nil {
			t.Fatal("untyped map became native facts", tool)
		}
	}
	_, check = a.runCheckContext(context.Background(), checkRequest{Tool: "service", Name: "nonexistent.service"}, z, nil)
	check.ObservedAt = time.Now()
	if check.Failed || check.ExecutionFacts == nil || check.ExecutionFacts.Exists == nil || *check.ExecutionFacts.Exists || autonomyActionEvidence(ChatAction{Kind: "stop_service", Unit: "nonexistent.service"}, []ChatCheck{check}, time.Now()) {
		t.Fatal("query echo became service evidence", check)
	}
}

func TestHostAllInNoActionRequiresThisTaskCurrentEvidence(t *testing.T) {
	a, p, c := hostAllInTestAgent(t)
	now := time.Now().UTC()
	for _, test := range []struct {
		name  string
		check ChatCheck
		want  string
	}{
		{"unrelated", ChatCheck{Tool: "listeners", Result: "observed", ObservedAt: now, ExecutionFacts: &checkExecutionFacts{AssetIDs: []string{"other"}}}, "incomplete"},
		{"old", ChatCheck{Tool: "listeners", Result: "observed", ObservedAt: now.Add(-time.Second), ExecutionFacts: &checkExecutionFacts{AssetIDs: []string{"target"}}}, "incomplete"},
		{"current", ChatCheck{Tool: "listeners", Result: "observed", ObservedAt: now, ExecutionFacts: &checkExecutionFacts{AssetIDs: []string{"target"}}}, "no_action"},
	} {
		t.Run(test.name, func(t *testing.T) {
			x := autonomyCase{ID: test.name, Created: now, ConversationID: test.name, Refs: []ChatRef{{Kind: "asset", ID: "target"}}}
			a.chats = []Conversation{{ID: test.name, Messages: []ChatMessage{{Role: "assistant", Time: now, Text: "本次未发现需要执行的变更", Checks: []ChatCheck{test.check}}}}}
			a.consumeAutonomyReply(&x, c, p, now)
			if x.State != test.want {
				t.Fatal(x)
			}
		})
	}
}

func TestHostAllInWindowRetainsCheckedHistoryAndRotates(t *testing.T) {
	a, _, _ := hostAllInTestAgent(t)
	now := time.Now().UTC()
	for i := 0; i < 700; i++ {
		a.inventory.Assets = append(a.inventory.Assets, inventory.Asset{ID: fmt.Sprintf("asset-%04d", i), Namespace: "host", Protocol: "tcp", Port: uint16(10000 + i), Address: "0.0.0.0"})
	}
	a.inventory.Status = "ready"
	a.inventory.CollectedAt = now
	a.reconcileAutonomyTasksLocked(now)
	first := a.autonomy.Tasks[0]
	first.State, first.LastChecked, first.NextDue = "checked", now, now.Add(time.Hour)
	a.autonomy.Tasks[0] = first
	seen := map[string]bool{}
	for round := 0; round < 8; round++ {
		a.inventoryEvidenceGeneration++
		a.reconcileAutonomyTasksLocked(now.Add(time.Duration(round+1) * time.Minute))
		ids := []string{}
		for _, task := range a.autonomy.Tasks {
			seen[task.ID] = true
			if task.ID > a.autonomy.TaskFairCursor {
				ids = append(ids, task.ID)
			}
		}
		slices.Sort(ids)
		if len(ids) > 0 {
			a.autonomy.TaskFairCursor = ids[min(100, len(ids)-1)]
		}
	}
	if len(seen) < 700 {
		t.Fatal("bounded window starved targets", len(seen))
	}
	history, ok := a.autonomy.TaskHistory[first.ID]
	if !ok || !history.LastChecked.Equal(now) || !history.NextDue.Equal(now.Add(time.Hour)) {
		t.Fatal("eviction erased checked history", history)
	}
	a.loadAutonomy()
	if !a.autonomy.TaskHistory[first.ID].NextDue.Equal(first.NextDue) {
		t.Fatal("history lost on restart")
	}
}

func TestHostAllInUnknownClosureCASAndNoReplay(t *testing.T) {
	a, _, c := hostAllInTestAgent(t)
	now := time.Now().UTC()
	x := autonomyCase{ID: strings.Repeat("1", 32), JobID: strings.Repeat("2", 32), CaseKey: "unknown-key", State: "uncertain", Created: now, Updated: now, OperationKind: "action", Action: &ActionRequest{Kind: "block", Source: "198.51.100.20"}}
	a.autonomy.Cases = []autonomyCase{x}
	a.autonomy.Reservations = []autonomyReservation{{CaseID: x.ID, At: now}}
	post := func(at time.Time) *httptest.ResponseRecorder {
		b, _ := json.Marshal(map[string]any{"confirmed": true, "job_id": x.JobID, "updated_at": at})
		w := httptest.NewRecorder()
		route := "autonomy/" + x.ID + "/close-unknown"
		a.serveAutonomy(w, httptest.NewRequest("POST", "/api/v1/"+route, strings.NewReader(string(b))), route)
		return w
	}
	if w := post(now.Add(-time.Second)); w.Code == 200 {
		t.Fatal("stale closure accepted")
	}
	if w := post(now); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	next, _ := a.autonomyControl()
	if len(a.autonomy.Reservations) != 1 || !a.autonomy.Reservations[0].Failed {
		t.Fatal("unknown closure avoided failure budget", a.autonomy.Reservations)
	}
	if next.Revision == c.Revision || next.Enabled != c.Enabled || a.autonomy.Cases[0].State != "closed_unknown" || a.autonomy.Cases[0].Verified || a.autonomy.Cases[0].JobID != x.JobID || !a.autonomyCaseWasClosedUnknown(x.CaseKey) {
		t.Fatal(next, a.autonomy.Cases)
	}
	if !a.archiveAutonomyLocked() {
		t.Fatal(a.autonomyError)
	}
	if a.autonomy.UnknownWatches[x.JobID] != x.ID {
		t.Fatal("unknown archive lost its compact observation binding")
	}
	if e := a.saveAutonomyLocked(); e != nil {
		t.Fatal(e)
	}
	raw, readErr := storage.ReadStateJSON(a.autonomyFile("state"), 4<<20)
	var onDisk autonomyStore
	if readErr != nil || json.Unmarshal(raw, &onDisk) != nil || onDisk.UnknownClosures[x.JobID] != x.CaseKey {
		t.Fatal("replay protection was not actually saved", readErr)
	}
	a.autonomy = autonomyStore{}
	a.loadAutonomy()
	if !a.autonomyCaseWasClosedUnknown(x.CaseKey) {
		t.Fatal("archive/restart removed replay protection")
	}
}

func TestHostAllInArchiveAcceptsPreviouslyUnreadableCase(t *testing.T) {
	a, _, _ := hostAllInTestAgent(t)
	x := autonomyCase{ID: strings.Repeat("3", 32), State: "failed", Detail: strings.Repeat("x", 20000), NativeReceipt: compactAutonomyReceipt(map[string]any{"state": "failed", "detail": strings.Repeat("receipt", 40000)})}
	a.autonomy.Cases = []autonomyCase{x}
	if !a.archiveAutonomyLocked() {
		t.Fatal(a.autonomyError)
	}
	w := httptest.NewRecorder()
	a.serveAutonomy(w, httptest.NewRequest("GET", "/api/v1/autonomy/history", nil), "autonomy/history")
	if w.Code != 200 || !strings.Contains(w.Body.String(), x.ID) {
		t.Fatal(w.Code, w.Body.String())
	}
	b, e := os.ReadFile(filepath.Join(filepath.Dir(a.path), "autonomy-archive", x.ID+".json"))
	if e != nil || len(b) >= maxAutonomyCaseBytes {
		t.Fatal(len(b), e)
	}
}

func TestHostAllInRejectsVerifyCommandsAndZeroExpiry(t *testing.T) {
	plan := RepairPlan{Title: "restart", RestartUnits: []string{"app.service"}, RollbackBoundary: "no rollback", Verify: []RepairCommand{{Argv: []string{"/bin/true"}}}}
	if validHostRepairDraftShape(plan) {
		t.Fatal("model verify accepted")
	}
	var p autonomyPolicyBody
	if json.Unmarshal([]byte(`{"version":3,"mode":"host_all_in","ttl_mode":"until_revoked","expires_at":0,"host_id":"h","instance_nonce":"n","authority_generation":1}`), &p) != nil || p.hostMode() {
		t.Fatal("zero expiry treated as explicit null")
	}
}

func TestHostAllInActualModelPayloadHasOnlyTypedRepairExamples(t *testing.T) {
	a, p, c := hostAllInTestAgent(t)
	for _, id := range []string{"file_repair", "container_stop", "service_restart", "release", "restrict_port", "stop_service", "start_service", "quarantine_file", "restore_file", "kill_process", "disable_unit", "enable_unit"} {
		if a.hostCapabilityAvailable(p, id) {
			t.Fatal("legacy executor must not grant owner-only operation", id)
		}
	}
	server, model := fakeChatModel(t, map[string]any{"analysis": "尚未检查，不能作出执行结论"})
	a.config.AI = modelConfig(server.URL + "/v1/chat/completions").AI
	if e := a.SetModelKey("spare", "isolated-model-fixture"); e != nil {
		t.Fatal(e)
	}
	now := time.Now().UTC()
	ref := taskRef("host", "host", "隔离测试任务")
	task := autonomyTask{ID: "host:scheduled", Kind: "host", Label: "定时任务", Refs: []ChatRef{ref}}
	a.autonomy.Tasks = []autonomyTask{task}
	x := autonomyCase{ID: "payload", ConversationID: "payload-chat", Mode: hostAllIn, TaskID: task.ID, Created: now, Target: &ref, Refs: task.Refs, PolicySHA: p.SHA, ControlRevision: c.Revision, Generation: p.Policy.Generation}
	if e := a.startHostAutonomyConversation(x, task); e != nil {
		t.Fatal(e)
	}
	for i := 0; i < 200 && model.last() == ""; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	var sent map[string]json.RawMessage
	if e := json.Unmarshal([]byte(model.last()), &sent); e != nil {
		t.Fatal(e, model.last())
	}
	var offer map[string]json.RawMessage
	if e := json.Unmarshal(sent["repair_execution"], &offer); e != nil {
		t.Fatal(e)
	}
	if _, ok := offer["schema"]; ok || !strings.Contains(string(offer["instructions"]), "须管理员决定") {
		t.Fatal("host task advertised automatic file modification")
	}
	var actions []map[string]any
	if err := json.Unmarshal(sent["allowed_actions"], &actions); err != nil {
		t.Fatal(err)
	}
	for _, action := range actions {
		if action["kind"] != "block" {
			t.Fatal("host task offered owner-only action", action["kind"])
		}
	}
	for _, name := range []string{"service_restart_schema", "container_schema", "container_instructions"} {
		if _, found := offer[name]; found {
			t.Fatal("owner-only repair offered to autonomous model", name)
		}
	}
	for _, name := range []string{"package_schema"} {
		var plan RepairPlan
		if e := json.Unmarshal(offer[name], &plan); e != nil {
			t.Fatal(name, e)
		}
		if len(plan.Commands) > 0 || len(plan.Verify) > 0 || len(plan.BackupPaths) > 0 {
			t.Fatal(name, "contains manual command/backup examples", plan)
		}
	}
	if string(offer["approval_required"]) != "false" {
		t.Fatal("host still requires per-plan approval", string(offer["approval_required"]))
	}
	for i := 0; i < 200; i++ {
		a.chatMu.Lock()
		pending := a.chatRunning > 0
		a.chatMu.Unlock()
		if !pending {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("model fixture did not finish")
}

func TestHostGrantCannotInterruptWorkloads(t *testing.T) {
	for name, plan := range map[string]RepairPlan{
		"restart": {RestartUnits: []string{"app.service"}},
		"stop":    {ContainerAction: &RepairContainerAction{Operation: "stop", ID: strings.Repeat("a", 64)}},
		"mixed":   {RestartUnits: []string{"app.service"}, PackageAction: &RepairPackageAction{Operation: "upgrade", Manager: "auto", Packages: []RepairPackage{{Name: "example", InstalledVersion: "1"}}}},
	} {
		t.Run(name, func(t *testing.T) {
			a, p, c := hostAllInTestAgent(t)
			now := time.Now().UTC()
			plan.Title, plan.RollbackBoundary = "maintenance", "no rollback"
			if validAutonomyRepairPlanShape(plan, c, p) {
				t.Fatal("owner-only plan admitted")
			}
			x := autonomyCase{ID: "case", ConversationID: "chat", Created: now, Mode: hostAllIn, Generation: p.Policy.Generation, ControlRevision: c.Revision, PolicySHA: p.SHA}
			check := ChatCheck{Tool: "service", Target: "app.service", Result: "observed", ObservedAt: now, ExecutionFacts: &checkExecutionFacts{Unit: "app.service", Exists: factBool(true), Running: factBool(true)}}
			a.chats = []Conversation{{ID: x.ConversationID, Messages: []ChatMessage{{Role: "assistant", Time: now, Checks: []ChatCheck{check}, Suggestions: []ChatSuggestion{{ID: "plan", Repair: &plan}}}}}}
			a.consumeAutonomyReply(&x, c, p, now)
			if x.State != "needs_owner" || x.JobID != "" || len(a.autonomy.Reservations) != 0 {
				t.Fatal("expected owner review without reserving or submitting a job", x)
			}
		})
	}
}

func TestHostAllInFileSubmissionRequiresOwnerEvenWithLiveAuthority(t *testing.T) {
	for _, age := range []time.Duration{0, 11 * time.Second} {
		t.Run(age.String(), func(t *testing.T) {
			a, p, c := hostAllInTestAgent(t)
			now := time.Now().UTC()
			if age == 0 {
				p.PublishedAt = 0
			} else {
				p.PublishedAt = float64(now.Add(-age).Unix())
			}
			writeHostPolicy(t, a, p)
			text := "{}"
			plan := RepairPlan{Title: "test JSON repair", Changes: []RepairChange{{Path: "/srv/settings.json", Before: strings.Repeat("a", 64), Content: &text}}, RollbackBoundary: "file only"}
			x := autonomyCase{ID: "stale-repair", ConversationID: "stale-chat", Created: now, Mode: hostAllIn, Generation: p.Policy.Generation, ControlRevision: c.Revision, PolicySHA: p.SHA}
			a.chats = []Conversation{{ID: x.ConversationID, Messages: []ChatMessage{{Role: "assistant", Time: now, Text: "draft", Checks: []ChatCheck{{Tool: "file_info", Target: "/srv/settings.json", Result: "observed", ObservedAt: now, Fingerprint: strings.Repeat("a", 64)}}, Suggestions: []ChatSuggestion{{ID: "plan", Repair: &plan}}}}}}
			a.consumeAutonomyReply(&x, c, p, now)
			if x.JobID != "" || x.State != "needs_owner" || len(a.autonomy.Reservations) != 0 {
				t.Fatal("host file plan bypassed owner decision", x)
			}
		})
	}
}

func TestHostAllInActivationWindowStartsWhenInstallationIsObserved(t *testing.T) {
	a, p, c := hostAllInTestAgent(t)
	x := seedHostActivation(t, a, p, c)
	now := time.Now().UTC()
	x.Created = now.Add(-10 * time.Minute)
	a.config.AI.AllowEvidenceExport = false
	a.reconcileAuthorityActivationLocked(now)
	if x.State == "failed" || !x.InstalledAt.Equal(now) {
		t.Fatal("queue time exhausted readiness window", x)
	}
	enableTestModel(t, a)
	a.reconcileAuthorityActivationLocked(now.Add(time.Second))
	if x.State != "active" {
		t.Fatal("transient readiness error permanently failed activation", x)
	}
}

func TestHostAllInValidServiceSpoolWaitsForReceipt(t *testing.T) {
	a, _, _ := hostAllInTestAgent(t)
	dir := t.TempDir()
	spool := filepath.Join(dir, "autonomous")
	marker := filepath.Join(dir, "marker.json")
	b, _ := json.Marshal(map[string]any{"autonomous_authorization_version": 1, "autonomous_spool": spool, "durable_receipts_path": filepath.Join(dir, "receipts")})
	if e := os.WriteFile(marker, b, 0600); e != nil {
		t.Fatal(e)
	}
	controller := spoolController{dir: filepath.Join(dir, "manual"), marker: marker, status: marker}
	a.services = controller
	x := autonomyCase{ID: strings.Repeat("1", 32), JobID: strings.Repeat("2", 32), PolicySHA: strings.Repeat("a", 64), ControlRevision: "current", CaseKey: "bound-case", State: "uncertain", OperationKind: "action", Action: &ActionRequest{Kind: "stop_service", Unit: "app.service"}}
	request := map[string]any{"origin": "autonomous", "action": "stop", "unit": "app.service", "authorization": map[string]any{"version": 1, "mode": hostAllIn, "policy_sha256": x.PolicySHA, "control_revision": x.ControlRevision, "case_key": x.CaseKey}}
	if e := controller.SubmitAutonomous(context.Background(), x.JobID, request); e != nil {
		t.Fatal(e)
	}
	if a.canCloseUnknownAutonomy(x) {
		t.Fatal("valid queue entry offered unknown closure")
	}
	if !a.reconcileAutonomyActionLocked(&x, time.Now()) || x.State != "submitted" {
		t.Fatal("valid queue entry marked uncertain", x)
	}
	if controller.AutonomyPending(x.JobID, x.PolicySHA, "other", x.CaseKey) {
		t.Fatal("mismatched revision accepted as this job")
	}
	if e := os.WriteFile(filepath.Join(spool, x.JobID+".json"), []byte(`{"id":"invalid"}`), 0600); e != nil {
		t.Fatal(e)
	}
	if !a.reconcileAutonomyActionLocked(&x, time.Now()) || x.State != "uncertain" {
		t.Fatal("invalid spool claimed queued", x)
	}
	if _, e := os.Stat(filepath.Join(spool, x.JobID+".json")); e != nil {
		t.Fatal("unknown request removed", e)
	}
}

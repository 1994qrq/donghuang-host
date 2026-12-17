package hostagent

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	packagerules "donghuang/deploy/linux"
	"donghuang/internal/inventory"
	"donghuang/internal/vuln"
)

func hostAllInTestAgent(t *testing.T) (*Agent, autonomyPolicy, autonomyControl) {
	t.Helper()
	a := autonomousTestAgent(t)
	now := time.Now().UTC()
	p := autonomyPolicy{Available: true, SHA: strings.Repeat("a", 64), PublishedAt: float64(now.Unix()), Management: json.RawMessage(`{"version":1,"supported_modes":["scoped","host_all_in"],"capabilities":[]}`), Policy: autonomyPolicyBody{Version: 3, Mode: hostAllIn, DeclarationVersion: "host-all-in-v3", DeclarationSHA: strings.Repeat("b", 64), TTLMode: "until_revoked", HostID: "isolated-host", InstanceNonce: "isolated-instance", Generation: 3, Revision: "root-r3", MaxHour: 10, MaxDay: 30, MaxFailures: 5}}
	caps := []map[string]any{}
	for _, id := range []string{"file_repair", "package_upgrade", "container_stop", "service_restart", "block", "release", "restrict_port", "release_port", "limit_rate", "stop_service", "start_service", "quarantine_file", "restore_file", "kill_process", "disable_unit", "enable_unit"} {
		capability := map[string]any{"id": id, "available": true}
		if id == "package_upgrade" {
			capability["manager"], capability["package_rules_sha256"] = "dnf", packagerules.Digest()
		}
		caps = append(caps, capability)
	}
	p.Management, _ = json.Marshal(map[string]any{"version": 1, "supported_modes": []string{"scoped", hostAllIn}, "capabilities": caps})
	writeHostPolicy(t, a, p)
	c := autonomyControl{Mode: hostAllIn, HostID: p.Policy.HostID, InstanceNonce: p.Policy.InstanceNonce, Generation: p.Policy.Generation, Enabled: true, Revision: "control-r3", PolicySHA: p.SHA, Interval: 1800, Scopes: []string{}, Updated: now}
	if e := a.writeAutonomyControl(c); e != nil {
		t.Fatal(e)
	}
	return a, p, c
}
func writeHostPolicy(t *testing.T, a *Agent, p autonomyPolicy) {
	t.Helper()
	b, _ := json.Marshal(p)
	if e := os.WriteFile(filepath.Join(a.repairStatusDir(), "autonomy-policy.json"), b, 0600); e != nil {
		t.Fatal(e)
	}
}
func writeAuthorityReceipt(t *testing.T, a *Agent, id string, value any) {
	t.Helper()
	dir := filepath.Join(a.repairStatusDir(), "jobs", id)
	if e := os.MkdirAll(dir, 0700); e != nil {
		t.Fatal(e)
	}
	b, _ := json.Marshal(value)
	if e := os.WriteFile(filepath.Join(dir, "receipt.json"), b, 0600); e != nil {
		t.Fatal(e)
	}
}
func enableTestModel(t *testing.T, a *Agent) {
	t.Helper()
	a.config.AI.AllowEvidenceExport = true
	a.config.AI.LLM.Enabled = true
	a.config.AI.LLM.Endpoint = "http://127.0.0.1:9/v1/chat/completions"
	a.config.AI.LLM.Model = "synthetic-no-network"
	a.config.AI.LLM.KeyEnv = "DONGHUANG_HOST_ALL_IN_TEST_KEY"
	t.Setenv(a.config.AI.LLM.KeyEnv, "synthetic")
}

func TestHostAllInNullExpiryAndLegacyZeroRemainsExpired(t *testing.T) {
	a, p, _ := hostAllInTestAgent(t)
	got := a.autonomyPolicyView()
	if !got.Available {
		t.Fatal(got.Error)
	}
	b, _ := json.Marshal(got)
	if !strings.Contains(string(b), `"expires_at":null`) {
		t.Fatal(string(b))
	}
	p.Policy.Version, p.Policy.Mode, p.Policy.TTLMode = 2, "", ""
	writeHostPolicy(t, a, p)
	if a.autonomyPolicyView().Available {
		t.Fatal("legacy zero expiry became indefinite")
	}
	p.Policy.Version, p.Policy.Mode, p.Policy.TTLMode = 3, hostAllIn, "days"
	writeHostPolicy(t, a, p)
	if a.autonomyPolicyView().Available {
		t.Fatal("days mode accepted null expiry")
	}
}
func TestHostAllInPreviewDoesNotRequireBusinessCheckConsent(t *testing.T) {
	a, _, _ := hostAllInTestAgent(t)
	w := httptest.NewRecorder()
	a.serveAutonomy(w, httptest.NewRequest("POST", "/", strings.NewReader(`{"form":{"mode":"host_all_in","ttl_mode":"until_revoked"}}`)), "autonomy/authorization/preview")
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	b := authorityTestAgent(t)
	w = httptest.NewRecorder()
	b.serveAutonomy(w, httptest.NewRequest("POST", "/", strings.NewReader(`{"form":{"mode":"host_all_in","ttl_mode":"until_revoked"}}`)), "autonomy/authorization/preview")
	if w.Code == 200 {
		t.Fatal("old helper accepted host mode")
	}
}
func seedHostActivation(t *testing.T, a *Agent, p autonomyPolicy, c autonomyControl) *authorityActivation {
	t.Helper()
	c.Enabled = false
	if e := a.writeAutonomyControl(c); e != nil {
		t.Fatal(e)
	}
	id := strings.Repeat("b", 32)
	x := &authorityActivation{State: "queued", JobID: id, PreviewID: strings.Repeat("c", 32), PreviewSHA: strings.Repeat("d", 64), ExpectedRevision: c.Revision, Mode: hostAllIn, Interval: 1800, Created: time.Now(), Updated: time.Now()}
	a.autonomy.Activation = x
	req := authorityRequest{ID: id, Created: time.Now(), Operation: "policy_install", ActivateAfterInstall: true, ControlRevision: c.Revision, PreviewID: x.PreviewID, PreviewSHA: x.PreviewSHA, HostConfirmed: true, DeclarationSHA: strings.Repeat("e", 64)}
	if e := a.writeRepairEnvelope(id, req); e != nil {
		t.Fatal(e)
	}
	writeAuthorityReceipt(t, a, id, map[string]any{"state": "succeeded", "policy_sha256": p.SHA, "mode": hostAllIn, "authority_generation": p.Policy.Generation})
	if e := a.saveAutonomyLocked(); e != nil {
		t.Fatal(e)
	}
	return x
}
func TestHostAllInActivationSurvivesRestartAndCannotUndoPause(t *testing.T) {
	a, p, c := hostAllInTestAgent(t)
	enableTestModel(t, a)
	seedHostActivation(t, a, p, c)
	a.loadAutonomy()
	a.reconcileAuthorityActivationLocked(time.Now())
	control, e := a.autonomyControl()
	if e != nil || !control.Enabled || control.Mode != hostAllIn || a.autonomy.Activation.State != "active" {
		t.Fatal(control, a.autonomy.Activation, e)
	}
	activeRevision := control.Revision
	a.loadAutonomy()
	a.reconcileAuthorityActivationLocked(time.Now())
	same, _ := a.autonomyControl()
	if same.Revision != activeRevision {
		t.Fatal("activation replay changed revision")
	}
	control.Enabled = false
	control.Revision = "owner-paused"
	if e = a.writeAutonomyControl(control); e != nil {
		t.Fatal(e)
	}
	a.loadAutonomy()
	a.reconcileAuthorityActivationLocked(time.Now())
	after, _ := a.autonomyControl()
	if after.Enabled || a.autonomy.Activation.State != "superseded" {
		t.Fatal(after, a.autonomy.Activation)
	}
}
func TestHostAllInPauseBeforeInstallReceiptSupersedesIntent(t *testing.T) {
	a, p, c := hostAllInTestAgent(t)
	enableTestModel(t, a)
	seedHostActivation(t, a, p, c)
	c.Enabled = false
	c.Revision = "paused-after-install-queued"
	if e := a.writeAutonomyControl(c); e != nil {
		t.Fatal(e)
	}
	a.reconcileAuthorityActivationLocked(time.Now())
	after, _ := a.autonomyControl()
	if after.Enabled || a.autonomy.Activation.State != "superseded" {
		t.Fatal(after, a.autonomy.Activation)
	}
}
func TestHostAllInInstallCASAndPostStopRevisionBinding(t *testing.T) {
	a, _, c := hostAllInTestAgent(t)
	body := map[string]any{"preview_id": strings.Repeat("c", 32), "preview_sha256": strings.Repeat("d", 64), "confirmed": true, "host_all_in_confirmed": true, "declaration_sha256": strings.Repeat("e", 64), "activate_after_install": true, "control_revision": "wrong"}
	call := func() *httptest.ResponseRecorder {
		b, _ := json.Marshal(body)
		w := httptest.NewRecorder()
		a.serveAutonomy(w, httptest.NewRequest("POST", "/", strings.NewReader(string(b))), "autonomy/authorization/install")
		return w
	}
	if w := call(); w.Code == 200 {
		t.Fatal("stale control accepted")
	}
	body["control_revision"] = c.Revision
	w := call()
	if w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	after, _ := a.autonomyControl()
	if after.Enabled || after.Revision == c.Revision || a.autonomy.Activation.ExpectedRevision != after.Revision {
		t.Fatal(after, a.autonomy.Activation)
	}
	b, e := os.ReadFile(filepath.Join(a.repairSpool(), a.autonomy.Activation.JobID, "request.json"))
	var req authorityRequest
	_ = json.Unmarshal(b, &req)
	if e != nil || req.ControlRevision != after.Revision {
		t.Fatal(req, e)
	}
}
func TestHostAllInNewTargetsHaveRealRefsAndStableAuthorization(t *testing.T) {
	a, p, _ := hostAllInTestAgent(t)
	a.inventory.Status = "ready"
	a.inventory.CollectedAt = time.Now()
	a.inventoryEvidenceGeneration = 1
	a.inventory.Assets = []inventory.Asset{{ID: "first", Port: 8080, Protocol: "tcp", Processes: []inventory.Process{{PID: 111, Executable: "/usr/bin/node"}}}}
	a.reconcileAutonomyTasksLocked(time.Now())
	if !slices.ContainsFunc(a.autonomy.Tasks, func(task autonomyTask) bool { return task.Kind == "asset" && task.Refs[0].ID == "first" }) {
		t.Fatal(a.autonomy.Tasks)
	}
	a.inventory.Assets = append(a.inventory.Assets, inventory.Asset{ID: "future", Port: 9090, Protocol: "tcp"})
	a.inventoryEvidenceGeneration++
	a.reconcileAutonomyTasksLocked(time.Now().Add(time.Second))
	if !slices.ContainsFunc(a.autonomy.Tasks, func(task autonomyTask) bool {
		return task.Refs[0].ID == "future" && task.Refs[0].Kind == "asset" && task.State == "queued"
	}) {
		t.Fatal(a.autonomy.Tasks)
	}
	if a.autonomyPolicyView().SHA != p.SHA {
		t.Fatal("new target altered authority")
	}
	a.loadAutonomy()
	if len(a.autonomy.Tasks) < 2 {
		t.Fatal("task queue did not survive restart")
	}
}
func TestHostAllInTasksAreBoundedAndTruncationVisible(t *testing.T) {
	a, _, _ := hostAllInTestAgent(t)
	a.inventory.Status = "partial"
	a.inventoryEvidenceGeneration = 1
	for i := 0; i < maxAutonomyTasks+100; i++ {
		a.inventory.Assets = append(a.inventory.Assets, inventory.Asset{ID: itoa(i), Protocol: "tcp", Port: uint16(1000 + i)})
	}
	a.reconcileAutonomyTasksLocked(time.Now())
	if len(a.autonomy.Tasks) != maxAutonomyTasks || a.autonomy.Coverage.Truncated == 0 || !a.autonomy.Coverage.CollectionIncomplete || a.autonomy.Coverage.Uninspected != a.autonomy.Coverage.Total {
		t.Fatal(a.autonomy.Coverage, len(a.autonomy.Tasks))
	}
}
func TestHostAllInDraftParserCannotElevateManualOrScopedPlans(t *testing.T) {
	plan := RepairPlan{Title: "isolated file fix", Changes: []RepairChange{{Path: "/etc/example.conf", Before: strings.Repeat("a", 64), Edits: []RepairEdit{{Old: "bad", New: "good"}}}, {Path: "/srv/example/config.json", Before: strings.Repeat("b", 64), Edits: []RepairEdit{{Old: "false", New: "true"}}}}, RollbackBoundary: "conditional files only"}
	b, _ := json.Marshal(plan)
	raw := `{"analysis":"current files checked","suggestions":[{"title":"repair","repair_plan":` + string(b) + `}]}`
	if _, e := parseChatReply(raw); e == nil {
		t.Fatal("manual parser relaxed file verification requirements")
	}
	if _, e := parseChatReplyMode(raw, true); e != nil {
		t.Fatal(e)
	}
	plan.Commands = []RepairCommand{{Argv: []string{"/bin/sh", "-c", "true"}}}
	if validHostRepairDraftShape(plan) {
		t.Fatal("free root command accepted")
	}
	plan = RepairPlan{Title: "upgrade installed", RollbackBoundary: "no promised downgrade", PackageAction: &RepairPackageAction{Operation: "upgrade", Manager: "auto", Packages: []RepairPackage{{Name: "example", InstalledVersion: "1.2.3"}}}}
	if validRepairPlanShape(plan) || !validHostRepairDraftShape(plan) {
		t.Fatal("package grammar boundary")
	}
}
func TestHostAllInExecutionFactsRejectSummaryAndNearMatches(t *testing.T) {
	now := time.Now()
	z := newAliaser(nil, nil)
	check := ChatCheck{Tool: "events", Result: "source 198.51.100.2", ObservedAt: now, ExecutionFacts: deriveCheckExecutionFacts("events", nativeFacts(map[string]any{"events_newest_first": []map[string]any{{"source": "198.51.100.20", "summary": "198.51.100.2"}}}, &checkExecutionFacts{Sources: []string{"198.51.100.20"}}), z)}
	if autonomyActionEvidence(ChatAction{Kind: "block", Source: "198.51.100.2"}, []ChatCheck{check}, now) {
		t.Fatal("summary substring became target proof")
	}
	if autonomyActionEvidence(ChatAction{Kind: "block", Source: "198.51.100.20"}, []ChatCheck{check}, now) {
		t.Fatal("source identity without original event time authorized a block")
	}
	check = ChatCheck{Tool: "listeners", ObservedAt: now, ExecutionFacts: deriveCheckExecutionFacts("listeners", nativeFacts(map[string]any{"listeners": []map[string]any{{"port": 8080}}}, &checkExecutionFacts{Ports: []uint16{8080}}), z)}
	if autonomyActionEvidence(ChatAction{Kind: "restrict_port", Port: 80}, []ChatCheck{check}, now) {
		t.Fatal("port substring accepted")
	}
	plan := RepairPlan{PackageAction: &RepairPackageAction{Packages: []RepairPackage{{Name: "example", InstalledVersion: "1"}}}}
	checks := []ChatCheck{{Tool: "package", Result: "installed 1", ExecutionFacts: &checkExecutionFacts{Packages: []RepairPackage{{Name: "example", InstalledVersion: "10"}}}}}
	if autonomyRepairEvidence(plan, checks, true) {
		t.Fatal("package substring version accepted")
	}
	plan.PackageAction.Packages[0].InstalledVersion = "10"
	if !autonomyRepairEvidence(plan, checks, true) {
		t.Fatal("exact package refused")
	}
}
func TestHostAllInProcessAndFileMustMatchObservedIdentity(t *testing.T) {
	checks := []ChatCheck{{Tool: "process", ExecutionFacts: &checkExecutionFacts{PID: 123, StartTicks: "456", Executable: "/srv/app"}}, {Tool: "file_info", Target: "/srv/app", Fingerprint: strings.Repeat("a", 64)}}
	if autonomyRemedyMatchesEvidence(ActionRequest{Kind: "kill_process", PID: 123}, map[string]any{"start_ticks": "457", "exe": "/srv/app"}, checks) {
		t.Fatal("reused pid accepted")
	}
	if !autonomyRemedyMatchesEvidence(ActionRequest{Kind: "kill_process", PID: 123}, map[string]any{"start_ticks": "456", "exe": "/srv/app"}, checks) {
		t.Fatal("same identity refused")
	}
	if autonomyRemedyMatchesEvidence(ActionRequest{Kind: "quarantine_file", Path: "/srv/app"}, map[string]any{"sha256": strings.Repeat("b", 64)}, checks) {
		t.Fatal("changed file rebound")
	}
}
func TestHostAllInRepairAliasesRoundTripWithoutMutatingStoredPlan(t *testing.T) {
	z := newAliaser(map[string]string{"业务单元A": "example@tenant.service", "组件A": "example-package", "版本A": "1.2.3", "版本B": "1.2.4"}, nil)
	p := RepairPlan{RestartUnits: []string{"业务单元A"}, PackageAction: &RepairPackageAction{Operation: "upgrade", Manager: "auto", Packages: []RepairPackage{{Name: "组件A", InstalledVersion: "版本A", TargetVersion: "版本B"}}}}
	out := revealRepair(&p, z)
	if out.RestartUnits[0] != "example@tenant.service" || out.PackageAction.Packages[0].Name != "example-package" || out.PackageAction.Packages[0].InstalledVersion != "1.2.3" || out.PackageAction.Packages[0].TargetVersion != "1.2.4" {
		t.Fatal(out)
	}
	if p.RestartUnits[0] != "业务单元A" || p.PackageAction.Packages[0].Name != "组件A" {
		t.Fatal("stored aliased plan mutated")
	}
}
func TestHostAllInServiceSpoolIsSeparateAndReceiptsDurable(t *testing.T) {
	dir := t.TempDir()
	manual := filepath.Join(dir, "manual")
	autonomous := filepath.Join(dir, "autonomous")
	receipts := filepath.Join(dir, "durable")
	marker := filepath.Join(dir, "marker.json")
	b, _ := json.Marshal(map[string]any{"autonomous_authorization_version": 1, "autonomous_spool": autonomous, "durable_receipts_path": receipts})
	if e := os.WriteFile(marker, b, 0600); e != nil {
		t.Fatal(e)
	}
	c := spoolController{dir: manual, marker: marker, status: marker}
	id := strings.Repeat("a", 32)
	request := map[string]any{"origin": "autonomous", "action": "stop", "unit": "example.service", "authorization": map[string]any{"mode": hostAllIn}}
	if e := c.SubmitAutonomous(context.Background(), id, request); e != nil {
		t.Fatal(e)
	}
	if _, e := os.Stat(manual); !os.IsNotExist(e) {
		t.Fatal("new autonomous request reached legacy manual spool")
	}
	if e := c.SubmitAutonomous(context.Background(), id, request); e != nil {
		t.Fatal(e)
	}
	request["unit"] = "other.service"
	if e := c.SubmitAutonomous(context.Background(), id, request); e == nil {
		t.Fatal("changed request reused id")
	}
	if _, e := c.AutonomyReceipt(id); e == nil {
		t.Fatal("missing receipt treated complete")
	}
	if _, e := os.Stat(filepath.Join(autonomous, id+".json")); e != nil {
		t.Fatal("unknown request deleted")
	}
}
func TestHostAllInControlWaitDoesNotBlockStatusReads(t *testing.T) {
	a, _, c := hostAllInTestAgent(t)
	a.autonomyGate.RLock()
	done := make(chan struct{})
	go func() {
		defer close(done)
		w := httptest.NewRecorder()
		body := `{"enabled":false,"mode":"host_all_in","revision":"` + c.Revision + `"}`
		a.serveAutonomy(w, httptest.NewRequest("POST", "/", strings.NewReader(body)), "autonomy")
	}()
	read := make(chan int, 1)
	go func() {
		w := httptest.NewRecorder()
		a.serveAutonomy(w, httptest.NewRequest("GET", "/", nil), "autonomy")
		read <- w.Code
	}()
	select {
	case code := <-read:
		if code != 200 {
			t.Error(code)
		}
	case <-time.After(time.Second):
		t.Error("status read blocked behind finite execution")
	}
	a.autonomyGate.RUnlock()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("pause never completed")
	}
}
func TestHostAllInLiveGuardRejectsStalePublishAndGeneration(t *testing.T) {
	a, p, c := hostAllInTestAgent(t)
	x := autonomyCase{ControlRevision: c.Revision, PolicySHA: p.SHA, Generation: p.Policy.Generation}
	if _, _, e := a.liveHostAuthorization(x, time.Now()); e != nil {
		t.Fatal(e)
	}
	p.PublishedAt = float64(time.Now().Add(-11 * time.Second).Unix())
	writeHostPolicy(t, a, p)
	if _, _, e := a.liveHostAuthorization(x, time.Now()); e == nil {
		t.Fatal("stale authorization used")
	}
	p.PublishedAt = float64(time.Now().Unix())
	p.Policy.Generation++
	writeHostPolicy(t, a, p)
	if _, _, e := a.liveHostAuthorization(x, time.Now()); e == nil {
		t.Fatal("generation drift accepted")
	}
}
func TestHostAllInBudgetSurvivesCaseArchivalAndRestart(t *testing.T) {
	a, p, _ := hostAllInTestAgent(t)
	p.Policy.MaxHour = 1
	x := autonomyCase{ID: "first"}
	if e := a.reserveAutonomyCaseLocked(&x, p, time.Now()); e != nil {
		t.Fatal(e)
	}
	a.autonomy.Cases = nil
	if e := a.saveAutonomyLocked(); e != nil {
		t.Fatal(e)
	}
	a.loadAutonomy()
	if e := a.reserveAutonomyCaseLocked(&autonomyCase{ID: "next"}, p, time.Now()); e == nil {
		t.Fatal("archival reset shared execution budget")
	}
}

func TestHostAllInInventoryGenerationsAndPIDRotationDoNotRescanEverything(t *testing.T) {
	a, _, _ := hostAllInTestAgent(t)
	now := time.Now().UTC()
	a.inventory.Status = "ready"
	a.inventory.CollectedAt = now
	a.inventoryEvidenceGeneration = 1
	a.inventory.Assets = []inventory.Asset{{ID: "original-inode", Namespace: "host", Protocol: "tcp", Address: "0.0.0.0", Port: 8080, Processes: []inventory.Process{{PID: 100, Executable: "/usr/bin/node", Unit: "app.service"}}, Packages: []inventory.Package{{Name: "nodejs", Version: "1"}}}}
	a.reconcileAutonomyTasksLocked(now)
	for i := range a.autonomy.Tasks {
		a.autonomy.Tasks[i].State = "checked"
		a.autonomy.Tasks[i].LastChecked = now
		a.autonomy.Tasks[i].NextDue = now.Add(time.Hour)
	}
	for i := 1; i <= 20; i++ {
		a.inventoryEvidenceGeneration++
		a.inventory.Assets[0].ID = "inode-" + itoa(i)
		a.inventory.Assets[0].Processes[0].PID = 100 + i
		a.reconcileAutonomyTasksLocked(now.Add(time.Duration(i) * time.Second))
		if a.autonomy.Coverage.Queued != 0 {
			t.Fatalf("generation %d created %d unnecessary tasks", i, a.autonomy.Coverage.Queued)
		}
	}
	var assetTasks int
	for _, task := range a.autonomy.Tasks {
		if task.Kind == "asset" {
			assetTasks++
			if task.Refs[0].ID != "inode-20" {
				t.Fatal("live ref not refreshed", task)
			}
		}
	}
	if assetTasks != 1 {
		t.Fatal(assetTasks)
	}
	a.inventory.Assets = append(a.inventory.Assets, inventory.Asset{ID: "new-business", Namespace: "host", Protocol: "tcp", Address: "0.0.0.0", Port: 9090})
	a.inventoryEvidenceGeneration++
	a.reconcileAutonomyTasksLocked(now.Add(21 * time.Second))
	if a.autonomy.Coverage.Queued != 1 {
		t.Fatal("new business did not add exactly one queued target", a.autonomy.Coverage)
	}
	a.inventory.Assets[0].Packages[0].Version = "2"
	a.inventoryEvidenceGeneration++
	a.reconcileAutonomyTasksLocked(now.Add(22 * time.Second))
	if a.autonomy.Coverage.Queued != 2 {
		t.Fatal("changed version did not requeue just affected service", a.autonomy.Coverage)
	}
	t.Log("20 inventory generations and PID/inode rotations: 0 requeued; new business: 1; changed package version: 1 additional")
}

func TestHostAllInPureRestartRequiresExactServiceEvidence(t *testing.T) {
	plan := RepairPlan{Title: "restart after verified maintenance", RestartUnits: []string{"app.service"}, RollbackBoundary: "no runtime rollback"}
	if !validHostRepairDraftShape(plan) {
		t.Fatal("typed service restart refused")
	}
	running := true
	checks := []ChatCheck{{Tool: "service", ExecutionFacts: &checkExecutionFacts{Unit: "other.service", Exists: factBool(true), Running: &running}}}
	if autonomyRepairEvidence(plan, checks, true) {
		t.Fatal("unrelated service evidence accepted")
	}
	checks[0].ExecutionFacts.Unit = "app.service"
	if !autonomyRepairEvidence(plan, checks, true) {
		t.Fatal("exact running service refused")
	}
	plan.RestartUnits = []string{"donghuang-repair-control.service"}
	if validHostRepairDraftShape(plan) {
		t.Fatal("control plane restart allowed")
	}
}

func TestHostAllInUnknownCapabilityDoesNotAdvertiseRootExecutor(t *testing.T) {
	a, p, _ := hostAllInTestAgent(t)
	p.Management = json.RawMessage(`{"version":1,"capabilities":[{"id":"virtual_patch","available":false,"executor":"none","reason":"not implemented"}]}`)
	out := a.autonomyPolicyCapabilities(p)
	var m struct {
		Capabilities []struct {
			Executor  string `json:"executor"`
			Available bool   `json:"available"`
		} `json:"capabilities"`
	}
	if e := json.Unmarshal(out.Management, &m); e != nil || len(m.Capabilities) != 1 || m.Capabilities[0].Executor != "none" || m.Capabilities[0].Available {
		t.Fatal(string(out.Management), e)
	}
}

func waitHostAction(t *testing.T, a *Agent, id string, terminal bool) autonomyCase {
	t.Helper()
	var lastState string
	for deadline := time.Now().Add(4 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		a.autonomyMu.Lock()
		var x autonomyCase
		for _, c := range a.autonomy.Cases {
			if c.ID == id {
				x = c
				break
			}
		}
		_, running := a.autonomyActionsRunning.Load(x.JobID)
		lastState = x.State
		a.autonomyMu.Unlock()
		if x.ID == id && !running && x.State != "investigating" && x.State != "submitting" && (!terminal || x.State != "submitted" && x.State != "uncertain") {
			return x
		}
	}
	t.Fatalf("bounded autonomous action %s did not settle (last state %q)", id, lastState)
	return autonomyCase{}
}

// The optional task ID is the case's originating task. A destructive action
// needs a breach alert behind it, so a fixture that exercises one passes
// "alert:<id>" after seeding that alert.
func seedHostActionReply(a *Agent, p autonomyPolicy, c autonomyControl, action ChatAction, check ChatCheck, task ...string) string {
	now := time.Now().UTC()
	id := strings.Repeat("c", 32)
	conversation := strings.Repeat("d", 32)
	taskID := ""
	if len(task) > 0 {
		taskID = task[0]
	}
	a.chats = []Conversation{{ID: conversation, AutonomyMode: hostAllIn, Messages: []ChatMessage{{Role: "assistant", Time: now, Text: "Explicit simulated tool evidence", Checks: []ChatCheck{check}, Suggestions: []ChatSuggestion{{ID: "action-suggestion", Title: "contained test action", Detail: "synthetic fixture only", Action: &action}}}}}}
	created := now
	if !check.ObservedAt.IsZero() {
		created = check.ObservedAt.Add(-time.Millisecond)
	}
	a.autonomy.Cases = []autonomyCase{{ID: id, Mode: hostAllIn, Generation: p.Policy.Generation, State: "investigating", ConversationID: conversation, TaskID: taskID, Created: created, PolicySHA: p.SHA, ControlRevision: c.Revision}}
	a.autonomyMu.Lock()
	a.consumeAutonomyReply(&a.autonomy.Cases[0], c, p, now)
	a.autonomyMu.Unlock()
	return id
}
func TestHostAllInConsumesActionThroughExistingNetworkExecutor(t *testing.T) {
	a, p, c := hostAllInTestAgent(t)
	now := time.Now().UTC()
	a.state.Events = append(a.state.Events, Event{ID: "fresh-native-probe", Time: now.Add(-time.Second), Kind: "web_probe", Pattern: "sensitive_probe_path", Source: "198.51.100.20", Path: "/.env"})
	check := ChatCheck{Tool: "events", Result: "one observed source", ObservedAt: now, ResultHash: strings.Repeat("e", 64), ExecutionFacts: &checkExecutionFacts{Sources: []string{"198.51.100.20"}, EventIDs: []string{"fresh-native-probe"}}}
	id := seedHostActionReply(a, p, c, ChatAction{Kind: "block", Source: "198.51.100.20"}, check)
	x := waitHostAction(t, a, id, true)
	if x.State != "succeeded" || x.ActionReceipt == nil || x.ActionReceipt.Origin != "autonomous" {
		t.Fatal(x)
	}
	a.mu.Lock()
	blocked := a.state.ManualBlocks["198.51.100.20"].After(now)
	actions := len(a.state.Actions)
	a.mu.Unlock()
	if !blocked {
		t.Fatal("existing simulated nft executor did not receive block")
	}
	a.loadAutonomy()
	a.autonomyMu.Lock()
	_ = a.reconcileAutonomyActionLocked(&a.autonomy.Cases[0], time.Now())
	a.autonomyMu.Unlock()
	a.mu.Lock()
	after := len(a.state.Actions)
	a.mu.Unlock()
	if after != actions {
		t.Fatal("restart replayed network action")
	}
}

type hostServiceFixture struct {
	mu       sync.Mutex
	requests map[string]map[string]any
	receipts map[string]map[string]any
	reads    map[string]int
}

func (f *hostServiceFixture) Available() bool { return true }
func (f *hostServiceFixture) Can(string) bool { return true }
func (f *hostServiceFixture) Request(context.Context, string, string) error {
	panic("autonomous flow used legacy Request")
}
func (f *hostServiceFixture) Submit(context.Context, map[string]any) error {
	panic("autonomous flow used legacy Submit")
}
func (f *hostServiceFixture) AutonomyAvailable() bool { return true }
func (f *hostServiceFixture) SubmitAutonomous(_ context.Context, id string, r map[string]any) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.requests == nil {
		f.requests = map[string]map[string]any{}
	}
	if _, ok := f.requests[id]; ok {
		return os.ErrExist
	}
	f.requests[id] = r
	return nil
}
func (f *hostServiceFixture) AutonomyReceipt(id string) (map[string]any, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.reads == nil {
		f.reads = map[string]int{}
	}
	f.reads[id]++
	r, ok := f.receipts[id]
	if !ok {
		return nil, os.ErrNotExist
	}
	return r, nil
}

// The system may not stop a service on its own, whatever the evidence: a
// closed port or a parked service costs every legitimate visitor, and only
// the owner can weigh that. The rule is enforced at the gate, before any
// executor, so the fixture below seeds a request that the old policy would
// have submitted and asserts it is held for the owner instead.
func TestHostAllInNeverStopsOrClosesOnItsOwnJudge(t *testing.T) {
	a, p, c := hostAllInTestAgent(t)
	a.inventory.Assets = []inventory.Asset{{ID: "web", Port: 8080, Protocol: "tcp", Namespace: "host", Processes: []inventory.Process{{PID: 55, Unit: "isolated-shop.service"}}}}
	running := true
	check := ChatCheck{Tool: "service", Target: "isolated-shop.service", Result: "running", ObservedAt: time.Now(), ResultHash: strings.Repeat("f", 64), ExecutionFacts: &checkExecutionFacts{Unit: "isolated-shop.service", Exists: factBool(true), Running: &running}}
	a.mu.Lock()
	a.state.Alerts = append(a.state.Alerts, Alert{ID: "breach", Kind: "web_shell", Source: "local", Severity: "high", Time: time.Now().UTC()})
	a.mu.Unlock()
	for _, action := range []ChatAction{{Kind: "stop_service", AssetID: "web"}, {Kind: "restrict_port", AssetID: "web", Port: 8080, Protocol: "tcp"}} {
		fixture := &hostServiceFixture{}
		a.services = fixture
		id := seedHostActionReply(a, p, c, action, check, "alert:breach")
		x := waitHostAction(t, a, id, false)
		if x.State != "needs_owner" {
			t.Fatalf("%s must wait for the owner, got %q: %s", action.Kind, x.State, x.Detail)
		}
		fixture.mu.Lock()
		submitted := len(fixture.requests)
		fixture.mu.Unlock()
		if submitted != 0 {
			t.Fatalf("%s reached an executor", action.Kind)
		}
	}
	a.mu.Lock()
	_, stopped := a.state.Sensors.Stopped["isolated-shop.service"]
	restricted := len(a.state.PortRestrictions)
	a.mu.Unlock()
	if stopped || restricted != 0 {
		t.Fatal("the host was changed by its own judgement")
	}
}

// A request submitted before the rule existed is still reconciled safely: a
// missing receipt is never treated as success and is never replayed.
func TestHostAllInServiceUnknownReceiptDoesNotDeleteOrReplay(t *testing.T) {
	a, p, c := hostAllInTestAgent(t)
	fixture := &hostServiceFixture{}
	a.services = fixture
	x := autonomyCase{ID: strings.Repeat("c", 32), JobID: strings.Repeat("b", 32), Mode: hostAllIn, State: "submitted", TaskID: "alert:breach", PolicySHA: p.SHA, ControlRevision: c.Revision, CaseKey: "legacy-in-flight", OperationKind: "action", Action: &ActionRequest{Kind: "stop_service", Unit: "isolated-shop.service"}, ActionBinding: &autonomyActionBinding{Service: &StoppedService{Unit: "isolated-shop.service"}}}
	a.autonomy.Cases = []autonomyCase{x}
	id := x.ID
	fixture.requests = map[string]map[string]any{x.JobID: {"action": "stop", "unit": "isolated-shop.service", "authorization": map[string]any{"host_id": p.Policy.HostID, "control_revision": c.Revision}}}
	fixture.mu.Lock()
	initialReads := fixture.reads[x.JobID]
	fixture.mu.Unlock()
	for i := 0; i < 3; i++ {
		a.autonomyMu.Lock()
		waiting := a.reconcileAutonomyActionLocked(&a.autonomy.Cases[0], time.Now())
		a.autonomyMu.Unlock()
		if !waiting {
			t.Fatal("missing receipt treated complete")
		}
	}
	fixture.mu.Lock()
	if fixture.reads[x.JobID] != initialReads+3 {
		fixture.mu.Unlock()
		t.Fatal("reconciliation skipped a missing receipt read")
	}
	if len(fixture.requests) != 1 {
		t.Fatal("service request replayed", len(fixture.requests))
	}
	request := fixture.requests[x.JobID]
	auth := request["authorization"].(map[string]any)
	if auth["host_id"] != p.Policy.HostID || auth["control_revision"] != c.Revision {
		t.Fatal(auth)
	}
	fixture.receipts = map[string]map[string]any{x.JobID: {"id": x.JobID, "origin": "autonomous", "state": "succeeded", "verified": true, "detail": "simulated stopped receipt", "policy_sha256": p.SHA, "control_revision": c.Revision, "case_key": x.CaseKey}}
	fixture.mu.Unlock()
	a.autonomyMu.Lock()
	_ = a.reconcileAutonomyActionLocked(&a.autonomy.Cases[0], time.Now())
	a.autonomyMu.Unlock()
	final := waitHostAction(t, a, id, true)
	if final.State != "succeeded" || !final.Verified {
		t.Fatal(final)
	}
	fixture.mu.Lock()
	reads, submissions := fixture.reads[x.JobID], len(fixture.requests)
	fixture.mu.Unlock()
	if reads != initialReads+4 || submissions != 1 {
		t.Fatal("expected a final receipt read without resubmission", reads, submissions)
	}
	a.mu.Lock()
	stopped := a.state.Sensors.Stopped["isolated-shop.service"]
	a.mu.Unlock()
	if stopped.Origin != "autonomous" || stopped.ActionID != x.JobID {
		t.Fatal(stopped)
	}
	assertConfigReadMatchesLive(t, a)
}

func TestHostAllInAliasedServiceAndPackageToolsResolveRealTargets(t *testing.T) {
	a, _, _ := hostAllInTestAgent(t)
	unit := "example@203.0.113.7.service"
	dir := filepath.Join(a.sensorRoot, "etc", "systemd", "system")
	if e := os.MkdirAll(dir, 0755); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(dir, unit), []byte("[Service]\nExecStart=/usr/bin/example\n"), 0644); e != nil {
		t.Fatal(e)
	}
	z := newAliaser(map[string]string{"组件A": "example-package"}, nil)
	alias := z.text(unit)
	result, check := a.runCheckContext(context.Background(), checkRequest{Tool: "service", Name: alias}, z, nil)
	if check.Failed || result["unit"] != alias {
		t.Fatal(result, check)
	}
	facts := check.ExecutionFacts
	if facts.Unit != unit {
		t.Fatal(facts)
	}
	encoded, _ := json.Marshal(result)
	if strings.Contains(string(encoded), "203.0.113.7") {
		t.Fatal("service evidence leaked actual address", string(encoded))
	}
	targets := map[string]ChatAction{}
	lookedRemedy(checkRequest{Tool: "service", Name: alias}, result, check, z, targets)
	if targets[alias].Unit != unit {
		t.Fatal("aliased service not actionable", targets)
	}
	a.inventory.Packages = []inventory.Package{{Name: "example-package", Version: "1.2.3"}}
	result, check = a.runCheckContext(context.Background(), checkRequest{Tool: "package", Name: "组件A"}, z, nil)
	facts = check.ExecutionFacts
	if check.Failed || len(facts.Packages) != 1 || facts.Packages[0].Name != "example-package" {
		t.Fatal(result, check, facts)
	}
}

func TestHostAllInComponentKeepsAllFindingsAndLabelsBoundedSample(t *testing.T) {
	a, _, _ := hostAllInTestAgent(t)
	a.inventory.Status = "ready"
	a.inventory.CollectedAt = time.Now()
	a.inventoryEvidenceGeneration = 1
	a.inventory.Assets = []inventory.Asset{{ID: "web", Port: 8080, Protocol: "tcp", Namespace: "host"}}
	for i := 0; i < 27; i++ {
		a.vulnState.Findings = append(a.vulnState.Findings, vuln.Finding{ID: "finding-" + itoa(i), Component: "shared-source", SourcePackage: "shared-source", Status: "affected", Severity: "high", AssetIDs: []string{"web"}})
	}
	a.reconcileAutonomyTasksLocked(time.Now())
	seen := map[string]bool{}
	batches := 0
	for _, task := range a.autonomy.Tasks {
		if task.Kind != "vulnerability" {
			continue
		}
		batches++
		if task.Component == nil || task.Component.Total != 27 || task.Component.Selected != 8 {
			t.Fatal("incomplete scope accounting", task)
		}
		linked := false
		if len(task.Refs) > maxChatRefs {
			t.Fatal("unbounded task refs")
		}
		for _, ref := range task.Refs {
			if ref.Kind == "vulnerability" {
				seen[ref.ID] = true
			}
			if ref.Kind == "asset" && ref.ID == "web" {
				linked = true
			}
		}
		if !linked {
			t.Fatal("real asset ref absent", task)
		}
	}
	if len(seen) != 8 || batches != 1 || len(a.vulnState.Findings) != 27 {
		t.Fatal("full vulnerability inventory and bounded investigation must remain distinct", len(seen), batches)
	}
}

package hostagent

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAutonomyBindsOnlyOneExactAuthorizedRootInvocation(t *testing.T) {
	rule := RepairCommand{Argv: []string{"/opt/checks/updater"}, CWD: "/opt/checks", Timeout: 30, RunAs: "root"}
	plan := RepairPlan{Commands: []RepairCommand{{Argv: []string{"/opt/checks/updater"}}}}
	got := bindAuthorizedCommands(plan, autonomyScope{CommandRules: []RepairCommand{rule}})
	if got.Commands[0].RunAs != "root" || got.Commands[0].CWD != rule.CWD || got.Commands[0].Timeout != 30 {
		t.Fatal(got)
	}
	plan.Commands = []RepairCommand{{Argv: []string{"/opt/checks/updater", "--extra"}}}
	got = bindAuthorizedCommands(plan, autonomyScope{CommandRules: []RepairCommand{rule}})
	if got.Commands[0].RunAs != "" {
		t.Fatal("unapproved argument acquired root", got)
	}
	plan.Commands = []RepairCommand{{Argv: []string{"/opt/checks/updater"}, RunAs: "www-data"}}
	got = bindAuthorizedCommands(plan, autonomyScope{CommandRules: []RepairCommand{rule}})
	if got.Commands[0].RunAs != "www-data" {
		t.Fatal("explicit identity overwritten", got)
	}
}

func TestContainerMetadataJobCannotBeExecuted(t *testing.T) {
	a := autonomousTestAgent(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	id := strings.Repeat("c", 64)
	done := make(chan ChatCheck, 1)
	go func() { _, check := a.inspectContainer(ctx, id, newAliaser(nil, nil)); done <- check }()
	var job string
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); {
		entries, _ := os.ReadDir(a.repairSpool())
		if len(entries) > 0 {
			job = entries[0].Name()
			if _, _, err := a.readRepair(job); err == nil {
				break
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	if job == "" {
		t.Fatal("metadata request not queued")
	}
	root := filepath.Join(a.repairStatusDir(), "jobs", job)
	if err := os.MkdirAll(root, 0700); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(map[string]any{"state": "observed", "read_only": true, "container": map[string]any{"id": id, "running": true, "image": "sha256:" + strings.Repeat("d", 64)}})
	if err := os.WriteFile(filepath.Join(root, "receipt.json"), b, 0600); err != nil {
		t.Fatal(err)
	}
	check := <-done
	if check.Failed || check.EvidenceID != job {
		t.Fatal(check)
	}
	request, _, _ := a.readRepair(job)
	w := httptest.NewRecorder()
	body := `{"confirmed":true,"acknowledge_external_effects":true,"plan_sha256":"` + request.PlanSHA + `"}`
	a.serveRepair(w, httptest.NewRequest("POST", "/api/v1/repairs/"+job+"/execute", strings.NewReader(body)), "repairs/"+job+"/execute")
	if w.Code == 202 {
		t.Fatal("read-only metadata request converted to an execution")
	}
}

func autonomousTestAgent(t *testing.T) *Agent {
	t.Helper()
	a, _ := actionAgent(t)
	a.sensorRoot = t.TempDir()
	if err := os.MkdirAll(a.repairStatusDir(), 0700); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(map[string]string{"spool": a.repairSpool()})
	if err := os.WriteFile(filepath.Join(a.repairStatusDir(), "ready"), b, 0600); err != nil {
		t.Fatal(err)
	}
	return a
}

func TestRepairLegacyContainerStopNormalizesBeforeApproval(t *testing.T) {
	for _, format := range [][]string{{"--format", "{{.State.Running}}"}, {"-f", "{{.State.Running}}"}, {"--format={{.State.Running}}"}} {
		t.Run(strings.Join(format, " "), func(t *testing.T) {
			a := autonomousTestAgent(t)
			id := strings.Repeat("c", 64)
			args := append([]string{"/usr/bin/docker", "inspect"}, format...)
			args = append(args, id)
			p := RepairPlan{Title: "stop isolated test", Workspace: "/", RollbackBoundary: "restart only", Commands: []RepairCommand{{Argv: []string{"/usr/bin/docker", "stop", id}, CWD: "/", Timeout: 300}}, Verify: []RepairCommand{{Argv: args, CWD: "/", Timeout: 60}}}
			b, _ := json.Marshal(p)
			w := httptest.NewRecorder()
			a.serveRepair(w, httptest.NewRequest("POST", "/api/v1/repairs/preview", strings.NewReader(string(b))), "repairs/preview")
			if w.Code != 202 {
				t.Fatal(w.Body.String())
			}
			var result struct {
				Plan RepairPlan `json:"plan"`
				Hash string     `json:"plan_sha256"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
				t.Fatal(err)
			}
			if result.Plan.ContainerAction == nil || result.Plan.ContainerAction.ID != id || len(result.Plan.Verify) != 0 || result.Hash == autonomyDigest(p) {
				t.Fatal("original unsafe plan remained", w.Body.String())
			}
			p.Commands = append(p.Commands, RepairCommand{Argv: []string{"/usr/bin/false"}})
			if normalizeRepairPlan(p).ContainerAction != nil {
				t.Fatal("mixed command plan silently rewritten")
			}
		})
	}
}

func TestRepairReceiptMissingIsNotIndefinitelyQueued(t *testing.T) {
	a := autonomousTestAgent(t)
	id := strings.Repeat("a", 32)
	if err := a.writeRepair(repairRequest{ID: id, Created: time.Now().Add(-2 * time.Minute), PlanJSON: `{}`}); err != nil {
		t.Fatal(err)
	}
	_, r, err := a.readRepair(id)
	if err != nil || r["state"] != "delayed" {
		t.Fatal(r, err)
	}
	if err := os.Remove(filepath.Join(a.repairStatusDir(), "ready")); err != nil {
		t.Fatal(err)
	}
	_, r, err = a.readRepair(id)
	if err != nil || r["state"] != "executor_unavailable" {
		t.Fatal(r, err)
	}
}

func TestAutonomousReplyEnqueuesBoundPlanAndSurvivesRestart(t *testing.T) {
	a := autonomousTestAgent(t)
	now := time.Now().UTC()
	plan := RepairPlan{Title: "fix harmless file", Workspace: "/srv/lab", BackupPaths: []string{"/srv/lab/settings"}, Changes: []RepairChange{{Path: "/srv/lab/settings", Before: strings.Repeat("f", 64)}}, Verify: []RepairCommand{{Argv: []string{"/usr/bin/true"}, CWD: "/srv/lab", Timeout: 5}}, RollbackBoundary: "file only"}
	a.chats = []Conversation{{ID: strings.Repeat("a", 32), Messages: []ChatMessage{{Role: "assistant", Time: now, Text: "verified current file", Checks: []ChatCheck{{Tool: "file_info", Target: "/srv/lab/settings", Result: "sha256: " + strings.Repeat("f", 64), ObservedAt: now, Fingerprint: strings.Repeat("f", 64)}}, Suggestions: []ChatSuggestion{{ID: "s1", Repair: &plan}}}}}}
	a.autonomy.Cases = []autonomyCase{{ID: strings.Repeat("b", 32), State: "investigating", ScopeID: "lab", ConversationID: a.chats[0].ID, Created: now, PolicySHA: strings.Repeat("e", 64), ControlRevision: "r1"}}
	control := autonomyControl{Enabled: true, Revision: "r1", PolicySHA: strings.Repeat("e", 64), Scopes: []string{"lab"}}
	p := autonomyPolicy{Available: true, SHA: control.PolicySHA}
	a.consumeAutonomyReply(&a.autonomy.Cases[0], control, p, now)
	x := a.autonomy.Cases[0]
	if x.State != "submitted" || x.JobID == "" {
		t.Fatal(x)
	}
	request, _, err := a.readRepair(x.JobID)
	if err != nil || request.Operation != "autonomous" || request.PolicySHA != control.PolicySHA || request.ControlRevision != "r1" || !fullSHA(request.CaseKey) || !fullSHA(request.EvidenceSHA) {
		t.Fatal(request, err)
	}
	if err := a.saveAutonomyLocked(); err != nil {
		t.Fatal(err)
	}
	a.loadAutonomy()
	a.autonomyTick(now.Add(time.Second))
	entries, _ := os.ReadDir(a.repairSpool())
	if len(entries) != 1 {
		t.Fatal("restart replayed job", len(entries))
	}
}

func TestAutonomousReplyWithoutFreshEvidenceCannotExecute(t *testing.T) {
	a := autonomousTestAgent(t)
	now := time.Now().UTC()
	plan := RepairPlan{Title: "do not execute", Workspace: "/srv/lab", Verify: []RepairCommand{{Argv: []string{"/usr/bin/true"}}}, RollbackBoundary: "none"}
	a.chats = []Conversation{{ID: "test", Messages: []ChatMessage{{Role: "assistant", Time: now, Suggestions: []ChatSuggestion{{ID: "s", Repair: &plan}}}}}}
	x := autonomyCase{ID: "case", ConversationID: "test", State: "investigating"}
	a.consumeAutonomyReply(&x, autonomyControl{}, autonomyPolicy{}, now)
	if x.State != "needs_review" {
		t.Fatal(x)
	}
	if _, err := os.Stat(a.repairSpool()); !os.IsNotExist(err) {
		t.Fatal("unproven job queued")
	}
}

func TestAutonomyScopeCannotBeExpandedOrEnabledWithoutRootPolicy(t *testing.T) {
	a := autonomousTestAgent(t)
	for _, body := range []string{`{"enabled":true,"confirmed":true,"scopes":["all"],"interval_seconds":300}`, `{"enabled":true,"confirmed":false,"scopes":["lab"],"interval_seconds":300}`} {
		w := httptest.NewRecorder()
		a.serveAutonomy(w, httptest.NewRequest("POST", "/api/v1/autonomy", strings.NewReader(body)), "autonomy")
		if w.Code == 200 {
			t.Fatal("unapproved autonomous mode enabled")
		}
	}
}

func TestAutonomyProvenAbsentSubmissionDoesNotWedgeQueue(t *testing.T) {
	a := autonomousTestAgent(t)
	for _, root := range []string{a.repairSpool(), a.repairArchive(), filepath.Join(a.repairStatusDir(), "jobs")} {
		if e := os.MkdirAll(root, 0700); e != nil {
			t.Fatal(e)
		}
	}
	a.autonomy.Cases = []autonomyCase{{ID: strings.Repeat("a", 32), JobID: strings.Repeat("b", 32), State: "submitting", Created: time.Now()}}
	a.autonomyTick(time.Now())
	if a.autonomy.Cases[0].State != "not_submitted" || a.autonomy.Cases[0].JobID != "" {
		t.Fatal(a.autonomy.Cases)
	}
}

func TestAutonomyUnreadableCaseDoesNotPreventOtherReceiptReconciliation(t *testing.T) {
	a := autonomousTestAgent(t)
	bad, good := strings.Repeat("a", 32), strings.Repeat("b", 32)
	if err := os.MkdirAll(filepath.Join(a.repairSpool(), bad, "request.json"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := a.writeRepair(repairRequest{ID: good, Created: time.Now(), Operation: "autonomous", PlanJSON: `{}`}); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(a.repairStatusDir(), "jobs", good)
	if err := os.MkdirAll(root, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "receipt.json"), []byte(`{"state":"succeeded","verified":true,"effect":"contained"}`), 0600); err != nil {
		t.Fatal(err)
	}
	a.autonomy.Cases = []autonomyCase{{ID: "bad", JobID: bad, State: "submitted"}, {ID: "good", JobID: good, State: "submitted"}}
	a.autonomyError = "previous transient write failure"
	a.autonomyTick(time.Now())
	if a.autonomy.Cases[0].State != "uncertain" || a.autonomy.Cases[1].State != "succeeded" || a.autonomyError != "" {
		t.Fatal(a.autonomy.Cases, a.autonomyError)
	}
	if !strings.Contains(a.autonomy.Cases[1].Detail, "尚未修复") {
		t.Fatal("containment presented as repaired", a.autonomy.Cases[1])
	}
}

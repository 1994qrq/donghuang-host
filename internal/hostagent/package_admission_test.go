package hostagent

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	packagerules "donghuang/deploy/linux"
	"donghuang/internal/inventory"
)

func TestPackageAdviceAndSubmissionShareRootLimits(t *testing.T) {
	a, policy, control := hostAllInTestAgent(t)
	now := time.Now().UTC()
	ordinary := RepairPackage{Name: "expat", InstalledVersion: "0:2.2.5-16.al8"}
	core := RepairPackage{Name: "kernel-modules", InstalledVersion: "0:5.10-19.al8"}
	a.inventory.Packages = []inventory.Package{{Name: core.Name, Version: core.InstalledVersion, Architecture: "x86_64"}}
	view, _ := a.checkPackage(core.Name)
	advice := view["package_upgrade_policy"].(map[string]any)
	if advice["name_eligible"] != false || advice["max_packages"] != 8 || !strings.Contains(advice["reason"].(string), core.Name) {
		t.Fatal(advice)
	}
	submit := func(id int, packages []RepairPackage, ambiguous bool) autonomyCase {
		t.Helper()
		chat := fmt.Sprintf("%032x", id)
		checks := []ChatCheck{}
		for _, item := range packages {
			facts := []RepairPackage{item}
			if ambiguous {
				facts = append(facts, item)
			}
			checks = append(checks, ChatCheck{Tool: "package", Target: item.Name, Result: "installed", ObservedAt: now, ResultHash: strings.Repeat("a", 64), ExecutionFacts: &checkExecutionFacts{Packages: facts}})
		}
		plan := RepairPlan{Title: "package maintenance", RollbackBoundary: "no downgrade", PackageAction: &RepairPackageAction{Operation: "upgrade", Manager: "auto", Packages: packages}}
		a.chats = append(a.chats, Conversation{ID: chat, Messages: []ChatMessage{{Role: "assistant", Time: now, Checks: checks, Suggestions: []ChatSuggestion{{ID: "s", Repair: &plan}}}}})
		a.autonomy.Cases = append(a.autonomy.Cases, autonomyCase{ID: "case" + chat, ConversationID: chat, ScopeID: "host", State: "investigating", Mode: hostAllIn, Created: now, Generation: control.Generation, ControlRevision: control.Revision, PolicySHA: policy.SHA})
		current := &a.autonomy.Cases[len(a.autonomy.Cases)-1]
		a.consumeAutonomyReply(current, control, policy, now)
		return *current
	}
	for index, rows := range [][]RepairPackage{{ordinary, core}, {ordinary, ordinary}, make([]RepairPackage, 9)} {
		x := submit(index+1, rows, false)
		if x.State != "needs_review" || x.JobID != "" || !x.ReservedAt.IsZero() {
			t.Fatal(x)
		}
	}
	if x := submit(10, []RepairPackage{ordinary}, true); x.State != "needs_review" || x.JobID != "" {
		t.Fatal(x)
	}
	x := submit(11, []RepairPackage{ordinary}, false)
	req, _, err := a.readRepair(x.JobID)
	if x.State != "submitted" || err != nil || req.PackageRulesSHA != packagerules.Digest() || !strings.Contains(req.PlanJSON, "0:2.2.5-16.al8") {
		t.Fatal(x, req, err)
	}
	entries, err := os.ReadDir(a.repairSpool())
	if err != nil || len(entries) != 1 {
		t.Fatal(entries, err)
	}
}

func TestPackageHoldBindsCauseAndConditionsAcrossInvestigations(t *testing.T) {
	now := time.Now().UTC()
	one := RepairPackage{Name: "demo", InstalledVersion: "0:1.0-1"}
	two := RepairPackage{Name: "demo-libs", InstalledVersion: "1:1.0-1"}
	key := func(rows ...RepairPackage) string { return packagePlanKey("dnf", &RepairPackageAction{Packages: rows}) }
	prior := autonomyCase{ID: "old", JobID: "job-a", PolicySHA: "policy", ControlRevision: "rev", Generation: 3, PackageKey: key(one, two), PackageManager: "dnf"}
	receipt := map[string]any{"state": "failed", "mutation_started": false, "result_known": true, "effect": "not_started", "preflight_code": "package_version_changed", "package_rules_sha256": packagerules.Digest()}
	if !packagePreflightHold(&prior, receipt, now) {
		t.Fatal("missing hold")
	}
	next := prior
	next.ID = "another"
	one.InstalledVersion = "1.0-1"
	next.PackageKey = key(two, one)
	if previousPackageHold([]autonomyCase{prior}, &next, now) == nil || previousPackageHold([]autonomyCase{prior}, &next, now.Add(packagerules.Cooldown())) != nil {
		t.Fatal("cooldown / reordered zero-epoch plan")
	}
	one.InstalledVersion = "1:1.0-1"
	next.PackageKey = key(one, two)
	if previousPackageHold([]autonomyCase{prior}, &next, now) != nil {
		t.Fatal("new evidence suppressed")
	}
	receipt["preflight_code"] = "dnf_source_identity"
	packagePreflightHold(&prior, receipt, now)
	if previousPackageHold([]autonomyCase{prior}, &next, now) == nil {
		t.Fatal("cross-package DNF source blocker missed")
	}
	next.ControlRevision = "new"
	if previousPackageHold([]autonomyCase{prior}, &next, now) != nil {
		t.Fatal("old authorization suppressed new revision")
	}
	receipt["mutation_started"] = true
	if packagePreflightHold(&prior, receipt, now) {
		t.Fatal("possible mutation treated as safe unsent attempt")
	}
}

func TestPackageRevisedSetCanSubmitButUnchangedPlanCannotReplay(t *testing.T) {
	for _, revised := range []bool{false, true} {
		a, policy, control := hostAllInTestAgent(t)
		now := time.Now().UTC()
		main := RepairPackage{Name: "demo", InstalledVersion: "0:1-1"}
		rows := []RepairPackage{main}
		priorID := strings.Repeat("c", 32)
		chatID := strings.Repeat("a", 32)
		x := autonomyCase{ID: strings.Repeat("b", 32), ConversationID: chatID, ScopeID: "host", State: "investigating", Mode: hostAllIn, Created: now.Add(-2 * time.Minute), Updated: now, Generation: control.Generation, ControlRevision: control.Revision, PolicySHA: policy.SHA, JobID: priorID, PackageManager: "dnf", PackageKey: packagePlanKey("dnf", &RepairPackageAction{Packages: rows})}
		receipt := map[string]any{"state": "failed", "phase": "package_simulation", "mutation_started": false, "result_known": true, "effect": "not_started", "preflight_code": "package_transaction_scope", "package_rules_sha256": packagerules.Digest()}
		if !packagePreflightHold(&x, receipt, now) {
			t.Fatal("scope rejection not recorded")
		}
		x.JobID = ""
		x.PreviousJobs = []string{priorID}
		x.Revisions = 1
		x.ReplyAfter = now.Add(-time.Minute)
		if revised {
			rows = append(rows, RepairPackage{Name: "demo-libs", InstalledVersion: "1:1-3"})
		}
		plan := RepairPlan{Title: "rechecked set", RollbackBoundary: "no downgrade", PackageAction: &RepairPackageAction{Operation: "upgrade", Manager: "auto", Packages: rows}}
		var checks []ChatCheck
		for _, pkg := range rows {
			checks = append(checks, ChatCheck{Tool: "package", Target: pkg.Name, Result: "installed", ObservedAt: now, ExecutionFacts: &checkExecutionFacts{Packages: []RepairPackage{pkg}}})
		}
		a.chats = []Conversation{{ID: chatID, Messages: []ChatMessage{{Role: "assistant", Time: now, Checks: checks, Suggestions: []ChatSuggestion{{ID: "revised", Repair: &plan}}}}}}
		a.autonomy.Cases = []autonomyCase{x}
		a.consumeAutonomyReply(&a.autonomy.Cases[0], control, policy, now)
		got := a.autonomy.Cases[0]
		if revised && (got.State != "submitted" || got.JobID == "" || got.JobID == priorID) || !revised && (got.State != "needs_review" || got.JobID != "" || !strings.Contains(got.Detail, priorID)) {
			t.Fatal(revised, got)
		}
	}
}

func TestRepairHistorySeparatesNoCandidateFromDeniedOrUncertain(t *testing.T) {
	receipt := map[string]any{"state": "failed", "phase": "preflight", "mutation_started": false, "result_known": true, "effect": "not_started"}
	if repairChangeResult(receipt) != "preflight_rejected" {
		t.Fatal(receipt)
	}
	receipt["preflight_code"] = "package_no_candidate"
	for _, phase := range []string{"preflight", "package_simulation"} {
		receipt["phase"] = phase
		if repairChangeResult(receipt) != "no_candidate" {
			t.Fatal(receipt)
		}
	}
	receipt["result_known"] = false
	if repairChangeResult(receipt) != "failed_unknown" {
		t.Fatal(receipt)
	}
}

package hostagent

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"donghuang/internal/inventory"
	"donghuang/internal/vuln"
)

func TestHostAllInVulnerabilityCoverageCannotUseLinkedListener(t *testing.T) {
	a, _, _ := hostAllInTestAgent(t)
	now := time.Now().UTC()
	a.vulnState.Findings = []vuln.Finding{{ID: "finding", Component: "example", Installed: "1.0"}}
	x := autonomyCase{TaskID: "vulnerability:example:0", Created: now, Refs: []ChatRef{{Kind: "vulnerability", ID: "finding"}, {Kind: "asset", ID: "linked"}}}
	checks := []ChatCheck{{Tool: "listeners", Result: "listed", ObservedAt: now, ExecutionFacts: &checkExecutionFacts{AssetIDs: []string{"linked"}}}}
	if a.hostTaskEvidence(x, checks, now) {
		t.Fatal("listener list checked vulnerability batch")
	}
	checks = append(checks, ChatCheck{Tool: "package", Result: "package inspected", ObservedAt: now, ExecutionFacts: &checkExecutionFacts{Packages: []RepairPackage{{Name: "example", InstalledVersion: "0.9"}}}})
	if a.hostTaskEvidence(x, checks, now) {
		t.Fatal("wrong installed version checked vulnerability")
	}
	checks[1].ExecutionFacts.Packages[0].InstalledVersion = "1.0"
	if !a.hostTaskEvidence(x, checks, now) {
		t.Fatal("exact component evidence refused")
	}
	x.Refs = append(x.Refs, ChatRef{Kind: "vulnerability", ID: "missing-finding"})
	if a.hostTaskEvidence(x, checks, now) {
		t.Fatal("partial finding batch declared fully checked")
	}
}

func TestHostAllInHostAndPackageTaskAreOnlySampled(t *testing.T) {
	a, p, c := hostAllInTestAgent(t)
	now := time.Now().UTC()
	x := autonomyCase{ID: "sample", TaskID: "host:accounts", Created: now, ConversationID: "sample-chat", Refs: []ChatRef{{Kind: "host", ID: "host"}}}
	a.chats = []Conversation{{ID: x.ConversationID, Messages: []ChatMessage{{Role: "assistant", Time: now, Text: "本次查询没有异常", Checks: []ChatCheck{{Tool: "logins", Result: "read retained login records", ObservedAt: now, ExecutionFacts: &checkExecutionFacts{HostChecks: []string{"accounts"}}}}}}}}
	a.consumeAutonomyReply(&x, c, p, now)
	if x.State != "sampled" {
		t.Fatal(x)
	}
	a.autonomy.Cases = []autonomyCase{x}
	a.autonomy.Tasks = []autonomyTask{{ID: x.TaskID, Kind: "host", State: "investigating", LastCaseID: x.ID}}
	a.syncAutonomyTaskResultsLocked(now, 1800)
	a.countAutonomyTasksLocked()
	if a.autonomy.Coverage.Checked != 0 || a.autonomy.Coverage.Sampled != 1 || a.autonomy.Tasks[0].State != "sampled" {
		t.Fatal(a.autonomy.Coverage, a.autonomy.Tasks)
	}
}

func TestHostAllInLateReceiptPreservesClosureAndNewerActions(t *testing.T) {
	for _, newer := range []bool{false, true} {
		t.Run(fmt.Sprint(newer), func(t *testing.T) {
			a, p, c := hostAllInTestAgent(t)
			now := time.Now().UTC()
			x := autonomyCase{ID: strings.Repeat("1", 32), JobID: strings.Repeat("2", 32), CaseKey: "late", PolicySHA: p.SHA, ControlRevision: c.Revision, State: "closed_unknown", Created: now.Add(-time.Minute), OperationKind: "action", Action: &ActionRequest{Kind: "stop_service", Unit: "app.service"}, ActionBinding: &autonomyActionBinding{Service: &StoppedService{Unit: "app.service"}}}
			a.autonomy.Cases = []autonomyCase{x}
			if newer {
				a.state.Actions = append(a.state.Actions, ActionReceipt{ID: "newer", Kind: "start_service", Unit: "app.service", Status: "applied", Time: now})
			}
			a.services = &hostServiceFixture{receipts: map[string]map[string]any{x.JobID: {"state": "succeeded", "verified": true, "policy_sha256": p.SHA, "control_revision": c.Revision, "case_key": x.CaseKey, "detail": "synthetic root stop receipt"}}}
			a.autonomyMu.Lock()
			a.reconcileClosedAutonomyLocked(&a.autonomy.Cases[0], now)
			a.autonomyMu.Unlock()
			for i := 0; i < 200; i++ {
				a.autonomyMu.Lock()
				done := !a.autonomy.Cases[0].LateReceiptAt.IsZero()
				a.autonomyMu.Unlock()
				if done {
					break
				}
				time.Sleep(5 * time.Millisecond)
			}
			a.autonomyMu.Lock()
			got := a.autonomy.Cases[0]
			a.autonomyMu.Unlock()
			if got.State != "closed_unknown" || got.LateReceiptState != "succeeded" || got.LateReceiptAt.IsZero() || got.Verified || got.ActionReceipt == nil {
				t.Fatal(got)
			}
			a.mu.Lock()
			held, exists := a.state.Sensors.Stopped["app.service"]
			a.mu.Unlock()
			if newer && exists {
				t.Fatal("late stop overwrote newer start", held)
			}
			if !newer && (!exists || held.ActionID != x.JobID) {
				t.Fatal("matching late receipt lost recovery state", held)
			}
		})
	}
}

func TestHostAllInMismatchedTerminalReceiptCanCloseButCannotApply(t *testing.T) {
	a, p, c := hostAllInTestAgent(t)
	now := time.Now().UTC()
	x := autonomyCase{ID: strings.Repeat("1", 32), JobID: strings.Repeat("2", 32), CaseKey: "ours", PolicySHA: p.SHA, ControlRevision: c.Revision, State: "uncertain", Created: now, OperationKind: "action", Action: &ActionRequest{Kind: "stop_service", Unit: "app.service"}, ActionBinding: &autonomyActionBinding{Service: &StoppedService{Unit: "app.service"}}}
	a.services = &hostServiceFixture{receipts: map[string]map[string]any{x.JobID: {"state": "succeeded", "policy_sha256": p.SHA, "control_revision": c.Revision, "case_key": "not-ours"}}}
	if !a.canCloseUnknownAutonomy(x) {
		t.Fatal("binding mismatch terminal left no exit")
	}
	x.State = "closed_unknown"
	a.reconcileClosedAutonomyLocked(&x, now)
	if !x.LateReceiptAt.IsZero() || len(a.state.Sensors.Stopped) != 0 {
		t.Fatal("mismatched receipt applied", x)
	}
}

func TestHostAllInRealSchedulerPrioritizesChangedCriticalTask(t *testing.T) {
	a, p, c := hostAllInTestAgent(t)
	now := time.Now().UTC()
	for i := 0; i < 600; i++ {
		a.inventory.Assets = append(a.inventory.Assets, inventory.Asset{ID: fmt.Sprint(i), Protocol: "tcp", Namespace: "host", Address: "0.0.0.0", Port: uint16(10000 + i)})
	}
	a.inventory.Status = "ready"
	a.inventory.CollectedAt = now
	a.state.Alerts = []Alert{{ID: "critical", Kind: "web_probe", Severity: "critical", Summary: "changed critical observation", Time: now}}
	a.autonomy.TaskHistory = map[string]autonomyTaskHistory{"alert:critical": {State: "checked", Fingerprint: "previous", FirstSeen: now.Add(-time.Hour), LastSeen: now, LastChecked: now.Add(-time.Second), NextDue: now.Add(time.Hour)}}
	a.autonomy.TaskFairCursor = "asset:g"
	a.reconcileAutonomyTasksLocked(now)
	if !slices.ContainsFunc(a.autonomy.Tasks, func(t autonomyTask) bool { return t.ID == "alert:critical" }) {
		t.Fatal("critical changed target excluded by unchecked low-risk window")
	}
	selected := []string{}
	for turn := 0; turn < 4; turn++ {
		at := now.Add(time.Duration(turn) * 130 * time.Second)
		a.scheduleHostAutonomyLocked(c, p, at, false)
		if len(a.autonomy.Cases) != turn+1 {
			t.Fatal("real scheduler did not create case", a.autonomy.Status)
		}
		selected = append(selected, a.autonomy.Cases[turn].TaskID)
		if a.autonomy.Cases[turn].State != "investigating" {
			t.Fatal("scheduler only left a failed case", a.autonomy.Cases[turn])
		}
		a.chatMu.Lock()
		exists := a.chatIndexLocked(a.autonomy.Cases[turn].ConversationID) >= 0
		a.chatMu.Unlock()
		if !exists {
			t.Fatal("scheduler did not create investigation conversation")
		}
		finished := false
		for i := 0; i < 200; i++ {
			a.chatMu.Lock()
			busy := a.chatRunning > 0
			a.chatMu.Unlock()
			if !busy {
				finished = true
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		if !finished {
			t.Fatal("investigation fixture did not finish before timeout")
		}
		a.autonomy.Cases[turn].State = "failed"
		a.autonomy.Cases[turn].Updated = at
		a.syncAutonomyTaskResultsLocked(at, c.Interval)
	}
	if selected[0] != "alert:critical" || selected[3] != "host:accounts" || a.autonomy.TaskFairCursor != selected[3] || selected[3] == selected[1] || selected[3] == selected[2] {
		t.Fatal("priority/fair scheduling did not advance", selected, a.autonomy.TaskFairCursor)
	}
}

func TestHostAllInCapacityRecoversWithoutDeletingPendingOrRootEvidence(t *testing.T) {
	a, _, _ := hostAllInTestAgent(t)
	rootProof := filepath.Join(a.repairStatusDir(), "original-proof.json")
	if e := os.WriteFile(rootProof, []byte("retained-root-evidence"), 0600); e != nil {
		t.Fatal(e)
	}
	for i := 0; i < 400; i++ {
		a.autonomy.Cases = append(a.autonomy.Cases, autonomyCase{ID: fmt.Sprintf("%032x", i+1), State: "failed", Detail: strings.Repeat("x", 12000)})
	}
	a.autonomy.Cases = append(a.autonomy.Cases, autonomyCase{ID: "pending", State: "submitted"}, autonomyCase{ID: "unknown", State: "uncertain"})
	if e := a.saveAutonomyLocked(); e == nil {
		t.Fatal("unbounded store unexpectedly saved")
	}
	if !a.prepareAutonomyCapacityLocked(time.Now()) || a.autonomyError != "" {
		t.Fatal("capacity could not recover", a.autonomyError)
	}
	b, _ := json.Marshal(a.autonomy)
	if len(b) > 3<<20 {
		t.Fatal("capacity pressure remained", len(b))
	}
	for _, id := range []string{"pending", "unknown"} {
		if !slices.ContainsFunc(a.autonomy.Cases, func(x autonomyCase) bool { return x.ID == id }) {
			t.Fatal("unresolved case archived", id)
		}
	}
	proof, e := os.ReadFile(rootProof)
	if e != nil || string(proof) != "retained-root-evidence" {
		t.Fatal("root evidence changed", e)
	}
	entries, e := os.ReadDir(filepath.Join(filepath.Dir(a.path), "autonomy-archive"))
	if e != nil || len(entries) == 0 {
		t.Fatal("completed cases not archived", e)
	}
	a.loadAutonomy()
	if a.autonomyLoadFailed {
		t.Fatal(a.autonomyError)
	}
}

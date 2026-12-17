package hostagent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"donghuang/internal/inventory"
)

func legacyAlertFixture(now time.Time) (autonomyTask, taskAlertInput, autonomyTaskHistory, autonomyCase) {
	in := taskAlertInput{ID: "local", Kind: "temporary_script", Severity: "high", Compromise: "unconfirmed", EvidenceHash: "old-event", EvidenceTime: now.Add(-72 * time.Hour), AlertTime: now.Add(-72 * time.Hour), EvidenceComplete: true}
	task := groupedAlertTasks([]taskAlertInput{in})[0]
	history := autonomyTaskHistory{State: "checked", Fingerprint: autonomyDigest([]any{in.ID, in.Severity, in.FindingIDs, in.Compromise}), FirstSeen: in.AlertTime, LastChecked: now.Add(-24 * time.Hour), LastCaseID: "old-case"}
	x := autonomyCase{ID: history.LastCaseID, TaskID: task.ID, State: "no_action", Created: now.Add(-25 * time.Hour), Updated: history.LastChecked}
	return task, in, history, x
}

func TestLocalAlertFingerprintMigrationBoundaries(t *testing.T) {
	now := time.Now().UTC()
	for _, overwritten := range []bool{false, true} {
		task, in, history, x := legacyAlertFixture(now)
		if overwritten {
			history.Fingerprint, history.State = task.Fingerprint, "queued"
		}
		got, ok := migrateLocalAlertHistory(task, in, history, &x)
		if !ok || got.State != "checked" || got.Fingerprint != task.Fingerprint || got.FingerprintVersion != alertTaskFingerprintVersion || got.LastCaseID != history.LastCaseID || !got.LastChecked.Equal(history.LastChecked) || got.RetryPending || !got.NextDue.IsZero() {
			t.Fatalf("migration %v: %+v %v", overwritten, got, ok)
		}
		if _, ok := migrateLocalAlertHistory(task, in, got, &x); ok {
			t.Fatal("migration is not idempotent")
		}
	}
	for _, tc := range []struct {
		name   string
		change func(*autonomyTask, *taskAlertInput, *autonomyTaskHistory, *autonomyCase)
	}{
		{"new_event", func(_ *autonomyTask, i *taskAlertInput, _ *autonomyTaskHistory, _ *autonomyCase) {
			i.EvidenceTime = now
		}},
		{"new_alert", func(_ *autonomyTask, i *taskAlertInput, _ *autonomyTaskHistory, _ *autonomyCase) { i.AlertTime = now }},
		{"critical", func(_ *autonomyTask, i *taskAlertInput, _ *autonomyTaskHistory, _ *autonomyCase) {
			i.Severity = "critical"
		}},
		{"observed_intrusion", func(_ *autonomyTask, i *taskAlertInput, _ *autonomyTaskHistory, _ *autonomyCase) {
			i.Compromise = "observed"
		}},
		{"confirmed_intrusion", func(_ *autonomyTask, i *taskAlertInput, _ *autonomyTaskHistory, _ *autonomyCase) {
			i.Compromise = "confirmed"
		}},
		{"vulnerability", func(_ *autonomyTask, i *taskAlertInput, _ *autonomyTaskHistory, _ *autonomyCase) {
			i.FindingIDs = []string{"new"}
		}},
		{"missing_evidence", func(_ *autonomyTask, i *taskAlertInput, _ *autonomyTaskHistory, _ *autonomyCase) {
			i.EvidenceComplete = false
		}},
		{"protected_identity_or_risk", func(_ *autonomyTask, i *taskAlertInput, _ *autonomyTaskHistory, _ *autonomyCase) {
			i.ProtectedChange = true
		}},
		{"network", func(a *autonomyTask, _ *taskAlertInput, _ *autonomyTaskHistory, _ *autonomyCase) {
			a.Source = "192.0.2.1"
		}},
		{"active", func(_ *autonomyTask, _ *taskAlertInput, h *autonomyTaskHistory, _ *autonomyCase) {
			h.State = "investigating"
		}},
		{"new_format_case", func(a *autonomyTask, _ *taskAlertInput, h *autonomyTaskHistory, x *autonomyCase) {
			h.Fingerprint = a.Fingerprint
			x.TaskFingerprint = "known"
		}},
		{"wrong_case", func(a *autonomyTask, _ *taskAlertInput, h *autonomyTaskHistory, x *autonomyCase) {
			h.Fingerprint = a.Fingerprint
			x.TaskID = "another"
		}},
		{"web_shell", func(_ *autonomyTask, i *taskAlertInput, _ *autonomyTaskHistory, _ *autonomyCase) {
			i.Kind = "web_shell"
		}},
		{"risk_changed", func(_ *autonomyTask, i *taskAlertInput, _ *autonomyTaskHistory, _ *autonomyCase) {
			i.Severity = "medium"
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			task, in, h, x := legacyAlertFixture(now)
			tc.change(&task, &in, &h, &x)
			if _, ok := migrateLocalAlertHistory(task, in, h, &x); ok {
				t.Fatal("unsafe migration accepted")
			}
		})
	}
}

func TestUpgradeAndRestartDoNotReinvestigateLocalHistory(t *testing.T) {
	for _, overwritten := range []bool{false, true} {
		t.Run(map[bool]string{false: "v119", true: "v120_queued"}[overwritten], func(t *testing.T) {
			a, p, c := hostAllInTestAgent(t)
			srv, m := fakeChatModel(t, map[string]any{"analysis": "调查已收到新的事件证据；不代表已修复。", "suggestions": []any{}})
			a.config.AI = modelConfig(srv.URL + "/v1/chat/completions").AI
			a.config.AI.Routes.Analysis = []string{"spare"}
			if err := a.SetModelKey("spare", "isolated-fake-key"); err != nil {
				t.Fatal(err)
			}
			now := time.Now().UTC()
			a.inventory.Status, a.inventory.CollectedAt = "ready", now
			a.state.Events = []Event{{ID: "ev-old", Time: now.Add(-72 * time.Hour), Kind: "temporary_script", Path: "/tmp/example-install.sh"}}
			a.state.Alerts = []Alert{{ID: "local", Time: a.state.Events[0].Time, Kind: "temporary_script", Severity: "high", Compromise: "unconfirmed", Summary: "临时脚本执行", Evidence: []string{"ev-old"}, Action: "observe"}}
			before, _ := json.Marshal(a.state.Alerts)
			in := taskAlertInputs(&a.state)[0]
			task := groupedAlertTasks([]taskAlertInput{in})[0]
			h := autonomyTaskHistory{State: "checked", Fingerprint: autonomyDigest([]any{in.ID, in.Severity, in.FindingIDs, in.Compromise}), LastChecked: now.Add(-24 * time.Hour), LastCaseID: "old-case", FirstSeen: in.AlertTime}
			if overwritten {
				h.Fingerprint, h.State = task.Fingerprint, "queued"
			}
			a.autonomy.TaskHistory = map[string]autonomyTaskHistory{task.ID: h}
			a.autonomy.Cases = []autonomyCase{{ID: "old-case", TaskID: task.ID, State: "no_action", Created: now.Add(-25 * time.Hour), Updated: h.LastChecked}}
			setup := func(at time.Time) {
				a.reconcileAutonomyTasksLocked(at)
				for i := range a.autonomy.Tasks {
					if a.autonomy.Tasks[i].Kind != "alert" {
						a.autonomy.Tasks[i].NextDue = at.Add(7 * 24 * time.Hour)
					}
				}
			}
			count := func() int { m.mu.Lock(); defer m.mu.Unlock(); return len(m.inputs) }
			for cycle := 0; cycle < 3; cycle++ {
				at := now.Add(time.Duration(cycle) * time.Hour)
				setup(at)
				a.scheduleHostAutonomyLocked(c, p, at, false)
				if count() != 0 || len(a.autonomy.Cases) != 1 {
					t.Fatal("upgrade/restart called model", cycle, count())
				}
				if a.autonomy.TaskHistory[task.ID].FingerprintVersion != alertTaskFingerprintVersion {
					t.Fatal("history version missing")
				}
				if err := a.saveAutonomyLocked(); err != nil {
					t.Fatal(err)
				}
				a.autonomy = autonomyStore{}
				a.loadAutonomy()
				a.autonomyTaskInputs = nil
			}
			after, _ := json.Marshal(a.state.Alerts)
			if string(before) != string(after) {
				t.Fatal("migration changed alert/review/action")
			}
			a.state.Events = append(a.state.Events, Event{ID: "ev-new", Time: now, Kind: "temporary_script", Path: "/tmp/new-script.sh"})
			a.state.Alerts[0].Evidence = append(a.state.Alerts[0].Evidence, "ev-new")
			a.state.Alerts[0].Time = now
			a.readGeneration.Add(1)
			setup(now.Add(3 * time.Hour))
			a.scheduleHostAutonomyLocked(c, p, now.Add(3*time.Hour), false)
			for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); {
				a.chatMu.Lock()
				running := a.chatRunning
				a.chatMu.Unlock()
				if running == 0 {
					break
				}
				time.Sleep(5 * time.Millisecond)
			}
			if count() != 1 || len(a.autonomy.Cases) != 2 {
				t.Fatal("new evidence did not call model once", count(), len(a.autonomy.Cases))
			}
			a.chatMu.Lock()
			observed := a.chats[0].ObservedAt
			a.chatMu.Unlock()
			if !observed.Equal(now) {
				t.Fatal("new inquiry lost original evidence time", observed)
			}
		})
	}
}

func TestInventoryInvestigationsRefreshDailyAndChangesRemainImmediate(t *testing.T) {
	now := time.Now().UTC()
	for _, kind := range []string{"asset", "packages"} {
		task := autonomyTask{Kind: kind, State: "checked", LastChecked: now, NextDue: now.Add(30 * time.Minute)}
		if eligibleAutonomyTask(task, now.Add(time.Hour)) || !eligibleAutonomyTask(task, now.Add(25*time.Hour)) {
			t.Fatal(kind, "daily interval")
		}
		task.State = "queued"
		task.NextDue = time.Time{}
		if !eligibleAutonomyTask(task, now) {
			t.Fatal("new fingerprint delayed", kind)
		}
		for attempt := 0; attempt < 3; attempt++ {
			task.State = "incomplete"
			setComponentRetry(&task, true, now, 300)
			if eligibleAutonomyTask(task, now.Add(25*time.Hour)) != (attempt < 2) {
				t.Fatal("unbounded retry", kind, attempt)
			}
		}
	}
	if !eligibleAutonomyTask(autonomyTask{Kind: "host", State: "checked", LastChecked: now, NextDue: now.Add(time.Minute)}, now.Add(time.Hour)) {
		t.Fatal("host patrol disabled")
	}
	recovered := &Agent{}
	recovered.autonomy.Tasks = []autonomyTask{{ID: "asset:recovered", Kind: "asset", State: "investigating", LastCaseID: "done", Fingerprint: "same", Retries: 2}}
	recovered.autonomy.Cases = []autonomyCase{{ID: "done", State: "no_action", Updated: now, TaskFingerprint: "same"}}
	recovered.syncAutonomyTaskResultsLocked(now, 1800)
	if !eligibleAutonomyTask(recovered.autonomy.Tasks[0], now.Add(25*time.Hour)) {
		t.Fatal("successful retry disabled future daily refresh")
	}
	a, _, _ := hostAllInTestAgent(t)
	a.inventory.Status, a.inventory.CollectedAt = "ready", now
	a.inventory.Packages = []inventory.Package{{Name: "example", Version: "1"}}
	a.reconcileAutonomyTasksLocked(now)
	var id string
	for i := range a.autonomy.Tasks {
		if a.autonomy.Tasks[i].Kind == "packages" {
			id = a.autonomy.Tasks[i].ID
			a.autonomy.Tasks[i].State = "checked"
			a.autonomy.Tasks[i].LastChecked = now
		}
	}
	a.reconcileAutonomyTasksLocked(now.Add(time.Hour))
	for _, task := range a.autonomy.Tasks {
		if task.ID == id && eligibleAutonomyTask(task, now.Add(time.Hour)) {
			t.Fatal("unchanged packages rescheduled")
		}
	}
	a.inventory.Packages[0].Version = "2"
	a.inventoryEvidenceGeneration++
	a.reconcileAutonomyTasksLocked(now.Add(2 * time.Hour))
	for _, task := range a.autonomy.Tasks {
		if task.ID == id && !eligibleAutonomyTask(task, now.Add(2*time.Hour)) {
			t.Fatal("new package version missed")
		}
	}
}

func TestInvestigationOriginalTimeAPIIsReadOnly(t *testing.T) {
	c, m := singleOutputChat(t)
	now := time.Now().UTC().Truncate(time.Second)
	old := now.Add(-72 * time.Hour)
	c.a.state.Alerts = []Alert{{ID: "al-old", Time: old}}
	base := Conversation{ID: "old", AutonomyTask: "alert:al-old", Created: now, Updated: now, Subject: ChatRef{Kind: "alert", ID: "al-old"}, Refs: []ChatRef{{Kind: "alert", ID: "al-old"}}}
	c.a.chats = []Conversation{base}
	for _, path := range []string{"/api/v1/conversations", "/api/v1/conversations/old"} {
		status, out := c.call("GET", path, "")
		if status != 200 {
			t.Fatal(status, out)
		}
		if path == "/api/v1/conversations" {
			out = out["items"].([]any)[0].(map[string]any)
		}
		if out["observed_at"] != old.Format(time.RFC3339) || out["created"] != now.Format(time.RFC3339) {
			t.Fatal(out)
		}
	}
	if !reflect.DeepEqual(c.a.chats[0], base) {
		t.Fatal("GET rewrote history")
	}
	c.a.state.Alerts[0].Time = now.Add(time.Hour)
	_, out := c.call("GET", "/api/v1/conversations/old", "")
	if out["observed_at"] != nil {
		t.Fatal("later event rewrote an earlier inquiry", out)
	}
	c.a.chats[0].ObservedAt = old
	_, out = c.call("GET", "/api/v1/conversations/old", "")
	if out["observed_at"] != old.Format(time.RFC3339) {
		t.Fatal("stored original time lost")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.inputs) != 0 {
		t.Fatal("viewing history called model")
	}
}

func TestArchivedLocalMigrationIsBoundedAndSurvivesRestart(t *testing.T) {
	a, _, _ := hostAllInTestAgent(t)
	now := time.Now().UTC()
	a.inventory.Status, a.inventory.CollectedAt = "ready", now
	a.autonomy.TaskHistory = map[string]autonomyTaskHistory{}
	dir := filepath.Join(filepath.Dir(a.path), "autonomy-archive")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 12; i++ {
		id := "old-" + itoa(i)
		e := Event{ID: id, Kind: "temporary_script", Time: now.Add(-72 * time.Hour)}
		a.state.Events = append(a.state.Events, e)
		a.state.Alerts = append(a.state.Alerts, Alert{ID: id, Kind: e.Kind, Time: e.Time, Severity: "high", Compromise: "unconfirmed", Evidence: []string{id}})
	}
	for i, in := range taskAlertInputs(&a.state) {
		task := groupedAlertTasks([]taskAlertInput{in})[0]
		caseID := strings.Repeat("a", 30) + []string{"00", "01", "02", "03", "04", "05", "06", "07", "08", "09", "0a", "0b"}[i]
		h := autonomyTaskHistory{State: "queued", Fingerprint: task.Fingerprint, LastCaseID: caseID, LastChecked: now.Add(-24 * time.Hour)}
		a.autonomy.TaskHistory[task.ID] = h
		x := autonomyCase{ID: caseID, TaskID: task.ID, State: "no_action", Created: now.Add(-25 * time.Hour), Updated: h.LastChecked}
		b, _ := json.Marshal(x)
		if err := os.WriteFile(filepath.Join(dir, caseID+".json"), b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	a.reconcileAutonomyTasksLocked(now)
	checked, pending := 0, 0
	for _, task := range a.autonomy.Tasks {
		if task.Kind == "alert" {
			if task.State == "checked" {
				checked++
			}
			if task.HistoryPending {
				pending++
			}
			if eligibleAutonomyTask(task, now.Add(time.Hour)) {
				t.Fatal("migration backlog would call model", task.ID)
			}
		}
	}
	if checked != 8 || pending != 4 {
		t.Fatal("unbounded archive reads or lost backlog", checked, pending)
	}
	a.autonomy = autonomyStore{}
	a.loadAutonomy()
	a.autonomyTaskInputs = nil
	a.reconcileAutonomyTasksLocked(now.Add(time.Minute))
	for _, task := range a.autonomy.Tasks {
		if task.Kind == "alert" && (task.State != "checked" || task.HistoryPending || task.FingerprintVersion != alertTaskFingerprintVersion) {
			t.Fatal("archive migration did not resume", task)
		}
	}
	// No archive rereads are needed after the versioned history was saved.
	for _, entry := range mustReadMigrationDir(t, dir) {
		if err := os.Remove(filepath.Join(dir, entry.Name())); err != nil {
			t.Fatal(err)
		}
	}
	a.autonomy = autonomyStore{}
	a.loadAutonomy()
	a.autonomyTaskInputs = nil
	a.reconcileAutonomyTasksLocked(now.Add(2 * time.Minute))
	for _, task := range a.autonomy.Tasks {
		if task.Kind == "alert" && task.State != "checked" {
			t.Fatal("migration reread archive", task)
		}
	}
}

func mustReadMigrationDir(t *testing.T, path string) []os.DirEntry {
	t.Helper()
	entries, err := os.ReadDir(path)
	if err != nil {
		t.Fatal(err)
	}
	return entries
}

func TestModelCapacityKeepsEveryInvestigationQueued(t *testing.T) {
	for _, kind := range []string{"alert", "asset", "packages", "host"} {
		a, p, c := hostAllInTestAgent(t)
		now := time.Now().UTC()
		a.chatRunning = maxChatRepliesInRuns
		a.autonomy.Tasks = []autonomyTask{{ID: kind + ":example", Kind: kind, State: "queued", Fingerprint: "same", Refs: []ChatRef{{Kind: "host", ID: "host"}}}}
		a.scheduleHostAutonomyLocked(c, p, now, false)
		if len(a.autonomy.Cases) != 0 || len(a.chats) != 0 || a.autonomy.Tasks[0].State != "queued" || a.autonomy.Tasks[0].Retries != 0 {
			t.Fatal("no-call capacity wait created a failed case", kind)
		}
	}
}

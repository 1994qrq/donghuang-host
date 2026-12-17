package hostagent

import (
	"bytes"
	"donghuang/internal/storage"
	"os"
	"testing"
	"time"
)

func TestPausedTaskQueueReconcilesAcceptedWorkAndRefreshesOnResume(t *testing.T) {
	agent, _, control := hostAllInTestAgent(t)
	start := time.Now().UTC()
	agent.state.Alerts = []Alert{{ID: "before", Kind: "fixture", Severity: "high"}}
	agent.reconcileAutonomyTasksLocked(start)
	for index := range agent.autonomy.Tasks {
		task := &agent.autonomy.Tasks[index]
		if task.ID == "alert:before" {
			task.State, task.LastCaseID = "investigating", "accepted"
		}
	}
	agent.autonomy.Cases = []autonomyCase{{ID: "accepted", State: "succeeded", Updated: start}}
	control.Enabled = false
	if err := agent.writeAutonomyControl(control); err != nil {
		t.Fatal(err)
	}
	agent.state.Alerts = append(agent.state.Alerts, Alert{ID: "later", Kind: "fixture", Severity: "high"})
	for tick := 1; tick <= 12; tick++ {
		agent.readGeneration.Add(1)
		agent.reconcileAutonomyTasksLocked(start.Add(time.Duration(tick) * 10 * time.Second))
	}
	saved, _, err := readMergedAutonomy(agent.autonomyFile("state"))
	if err != nil || saved.Coverage.Checked != 1 || !saved.Coverage.Updated.Equal(start) {
		t.Fatal("pause lost an accepted result or enumerated new tasks", saved.Coverage, err)
	}
	control.Enabled = true
	if err := agent.writeAutonomyControl(control); err != nil {
		t.Fatal(err)
	}
	agent.reconcileAutonomyTasksLocked(start.Add(121 * time.Second))
	for _, task := range agent.autonomy.Tasks {
		if task.ID == "alert:later" && task.State == "queued" {
			return
		}
	}
	t.Fatal("resume failed to discover pending activity")
}

// Drives the real reconciler and reads its actual durable file. The clock is
// synthetic; neither a production disk throughput benchmark nor a live attack.
func TestAutonomyQueueIgnoresUnrelatedLogTraffic(t *testing.T) {
	a, _, _ := hostAllInTestAgent(t)
	start := time.Date(2026, 11, 1, 1, 0, 0, 0, time.UTC)
	for i := 0; i < 370; i++ {
		a.state.Alerts = append(a.state.Alerts, Alert{ID: itoa(i), Kind: "fixture", Severity: "medium", Summary: "synthetic existing finding"})
	}
	a.reconcileAutonomyTasksLocked(start)
	read := func() []byte {
		t.Helper()
		b, err := storage.ReadStateJSON(a.autonomyFile("state"), 4<<20)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	last := read()
	writes, total := 0, 0
	for i := 1; i <= 45; i++ {
		a.readGeneration.Add(1) // e.g. an ordinary journal cursor advancing
		a.reconcileAutonomyTasksLocked(start.Add(time.Duration(i) * 4 * time.Second))
		next := read()
		if !bytes.Equal(next, last) {
			writes++
			total += len(next)
			last = next
		}
	}
	t.Logf("370 synthetic alerts; 45 unrelated generations over 3 logical minutes: %d changed durable snapshots, %d logical bytes", writes, total)
	if writes != 0 {
		t.Fatalf("unchanged task content caused %d coverage writes", writes)
	}
	if !a.autonomy.Coverage.Updated.Equal(start) || !a.autonomyTaskInputs.checkedAt.Equal(start.Add(3*time.Minute)) {
		t.Fatal("content timestamp or periodic freshness check lost")
	}
}

func TestAutonomyQueueWritesMeaningfulChangesAndRetries(t *testing.T) {
	a, _, _ := hostAllInTestAgent(t)
	now := time.Now().UTC()
	path := a.autonomyFile("state")
	step := func() { now = now.Add(time.Second); a.reconcileAutonomyTasksLocked(now) }
	read := func() autonomyStore {
		t.Helper()
		s, _, e := readMergedAutonomy(path)
		if e != nil {
			t.Fatal(e)
		}
		return s
	}
	find := func(s autonomyStore, id string) autonomyTask {
		t.Helper()
		for _, task := range s.Tasks {
			if task.ID == id {
				return task
			}
		}
		return autonomyTask{}
	}
	step()
	a.state.Alerts = []Alert{{ID: "a", Kind: "fixture", Severity: "high", Summary: "first"}}
	a.readGeneration.Add(1)
	step()
	if tsk := find(read(), "alert:a"); tsk.Priority != 80 {
		t.Fatal("new alert not saved", tsk)
	}
	a.state.Alerts[0].FindingIDs = []string{"f2", "f1"}
	a.state.Alerts[0].Severity = "critical"
	a.readGeneration.Add(1)
	step()
	latest := find(read(), "alert:a")
	if latest.Priority != 100 {
		t.Fatal("severity escalation not saved")
	}
	a.state.Alerts[0].FindingIDs = []string{"f1", "f2"}
	a.readGeneration.Add(1)
	step()
	if !read().Coverage.Updated.Equal(now.Add(-time.Second)) {
		t.Fatal("order-only change rewrote evidence")
	}
	a.state.Alerts[0].Compromise = "observed"
	a.readGeneration.Add(1)
	step()
	if find(read(), "alert:a").Fingerprint == latest.Fingerprint {
		t.Fatal("independent evidence missing")
	}
	// A case receipt must survive a restart even if no input generation moved.
	for i := range a.autonomy.Tasks {
		if a.autonomy.Tasks[i].ID == "alert:a" {
			a.autonomy.Tasks[i].State = "investigating"
			a.autonomy.Tasks[i].LastCaseID = "case-a"
		}
	}
	a.autonomy.Cases = append(a.autonomy.Cases, autonomyCase{ID: "case-a", State: "succeeded", Updated: now, Detail: "receipt observed"})
	step()
	if find(read(), "alert:a").State != "checked" {
		t.Fatal("terminal case receipt was not persisted")
	}
	if a.state.Reviews == nil {
		a.state.Reviews = map[string]AlertReview{}
	}
	a.state.Reviews["a"] = AlertReview{Status: "resolved"}
	a.readGeneration.Add(1)
	backup := path + ".verified"
	if e := os.Rename(path, backup); e != nil {
		t.Fatal(e)
	}
	if e := os.Mkdir(path, 0700); e != nil {
		t.Fatal(e)
	}
	step()
	if a.autonomyError == "" {
		t.Fatal("publication failure hidden")
	}
	if e := os.Remove(path); e != nil {
		t.Fatal(e)
	}
	if e := os.Rename(backup, path); e != nil {
		t.Fatal(e)
	}
	step()
	if a.autonomyError != "" || find(read(), "alert:a").ID != "" {
		t.Fatal("failed reconciliation was accepted without retry")
	}
	beforeCoverage := read().Coverage.Updated
	a.vulnEvidenceGeneration++
	step()
	if !read().Coverage.Updated.Equal(beforeCoverage) || a.autonomyTaskInputs.vulnerabilities != a.vulnEvidenceGeneration {
		t.Fatal("unchanged vulnerability content rewrote coverage or generation was not consumed")
	}
	before := now
	a.reconcileAutonomyTasksLocked(now.Add(-time.Minute))
	if !a.autonomyTaskInputs.checkedAt.Before(before) {
		t.Fatal("backward clock caused stale checkpoint")
	}
}

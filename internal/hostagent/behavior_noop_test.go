package hostagent

import (
	"donghuang/internal/storage"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func quietBehaviorRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	for _, dir := range []string{"proc", "etc/cron.d"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0700); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func TestBehaviorNoopSkipsOnlyIdenticalDurableState(t *testing.T) {
	a, _ := newConfiguredAgent(t)
	root := quietBehaviorRoot(t)
	now := time.Now()
	if err := a.ScanBehavior(root, now); err != nil {
		t.Fatal(err)
	}
	writes, bytes := a.persistence.writes.Load(), a.persistence.bytes.Load()
	if err := a.ScanBehavior(root, now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if a.persistence.writes.Load() != writes || a.persistence.bytes.Load() != bytes || a.persistence.skipped.Load() != 1 {
		t.Fatal("identical state was rewritten")
	}
	pending := a.state
	pending.Events = append(append([]Event{}, pending.Events...), Event{ID: "ordinary-record", Kind: "network_probe", Time: now})
	a.pendingState = &pending
	a.pendingCursor = "new-durable-cursor"
	if err := a.ScanBehavior(root, now.Add(2*time.Second)); err != nil {
		t.Fatal(err)
	}
	if a.persistence.writes.Load() != writes || a.pendingState != &pending || a.pendingCursor != "new-durable-cursor" || a.persistence.behaviorDeferred.Load() != 1 {
		t.Fatal("ordinary pending batch was rewritten or lost")
	}
	if a.Cursor() == "new-durable-cursor" || len(a.state.Events) == len(pending.Events) {
		t.Fatal("pending batch was published before persistence")
	}
	due := now.Add(a.bulkCheckpointInterval())
	if err := a.FlushCursor(due, false); err != nil {
		t.Fatal(err)
	}
	if a.persistence.writes.Load() != writes+1 || a.Cursor() != "new-durable-cursor" || a.pendingState != nil {
		t.Fatal("deferred batch did not persist at its checkpoint")
	}
	var saved State
	b, err := storage.ReadStateJSON(a.path, maxHostStateBytes)
	if err != nil {
		t.Fatal(err)
	}
	if json.Unmarshal(b, &saved) != nil || saved.Cursor != "new-durable-cursor" || len(saved.Events) != len(pending.Events) {
		t.Fatal("cursor advanced before actual write")
	}
	pending = a.state
	a.pendingState, a.pendingCursor = &pending, "second-cursor"
	if err := os.WriteFile(filepath.Join(root, "etc/cron.d/change"), []byte("harmless fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := a.ScanBehavior(root, due.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if a.persistence.writes.Load() != writes+2 || a.pendingState != nil || a.Cursor() != "second-cursor" {
		t.Fatal("changed evidence was skipped")
	}
}

func TestBehaviorDeferralStillWritesRequiredEvidence(t *testing.T) {
	for _, kind := range []string{"due", "clock_back", "urgent", "baseline", "pending_behavior", "liveness"} {
		t.Run(kind, func(t *testing.T) {
			a, _ := newConfiguredAgent(t)
			root, now := quietBehaviorRoot(t), time.Now()
			if err := a.ScanBehavior(root, now); err != nil {
				t.Fatal(err)
			}
			pending := a.stateCopyLocked("pending")
			a.pendingState, a.pendingCursor = &pending, "pending"
			scanAt := now.Add(time.Second)
			switch kind {
			case "due":
				scanAt = now.Add(a.bulkCheckpointInterval())
			case "clock_back":
				scanAt = now.Add(-a.bulkCheckpointInterval())
			case "urgent":
				a.urgentEvidence = true
			case "baseline":
				a.state.BehaviorBaseline = false
			case "pending_behavior":
				pending.Sensors.Initialized = true
				pending.Sensors.PendingBehavior = []Event{{ID: "deferred-change", Kind: "persistence_new", Time: now.Add(-time.Minute), Path: "/missing-fixture", Summary: "synthetic persistence change"}}
			case "liveness":
				a.persistence.lastSuccessfulSave.Store(&hostSaveProof{Path: a.path, At: time.Now().Add(-31 * time.Minute)})
			}
			writes := a.persistence.writes.Load()
			if err := a.ScanBehavior(root, scanAt); err != nil {
				t.Fatal(err)
			}
			if a.persistence.writes.Load() != writes+1 || a.pendingState != nil || a.Cursor() != "pending" {
				t.Fatal("required durable write deferred", kind)
			}
		})
	}
}

func TestBehaviorSkipRechecksPendingAndGeneration(t *testing.T) {
	a, _ := newConfiguredAgent(t)
	generation := a.readStateGeneration
	if !a.canSkipBehaviorWriteLocked(generation) {
		t.Fatal("quiet baseline blocked")
	}
	a.pendingCursor = "arrived-after-capture"
	if a.canSkipBehaviorWriteLocked(generation) {
		t.Fatal("new pending cursor discarded")
	}
	a.pendingCursor = ""
	state := a.state
	a.pendingState = &state
	if a.canSkipBehaviorWriteLocked(generation) {
		t.Fatal("new pending state discarded")
	}
	a.pendingState = nil
	if a.canSkipBehaviorWriteLocked(generation + 1) {
		t.Fatal("changed durable generation ignored")
	}
	a.urgentEvidence = true
	if a.canSkipBehaviorWriteLocked(generation) {
		t.Fatal("urgent evidence skipped")
	}
	a.urgentEvidence = false
	a.pendingCursor = "ordinary"
	a.lastCursorPersist = time.Now()
	if !a.canDeferBehaviorBatchLocked(generation, a.lastCursorPersist.Add(time.Second)) {
		t.Fatal("ordinary checkpoint batch could not wait")
	}
	if a.canDeferBehaviorBatchLocked(generation+1, a.lastCursorPersist.Add(time.Second)) {
		t.Fatal("generation changed while checking deferral")
	}
	a.status.StorageOK = false
	if a.canDeferBehaviorBatchLocked(generation, a.lastCursorPersist.Add(time.Second)) {
		t.Fatal("storage failure hidden by deferral")
	}
}

func TestBehaviorNoopStillProbesDiskAndCannotRecoverStorageFailure(t *testing.T) {
	a, _ := newConfiguredAgent(t)
	root := quietBehaviorRoot(t)
	if err := a.ScanBehavior(root, time.Now()); err != nil {
		t.Fatal(err)
	}
	a.persistence.lastSuccessfulSave.Store(&hostSaveProof{Path: a.path, At: time.Now().Add(-31 * time.Minute)})
	a.path = filepath.Join(t.TempDir(), "absent", "host-state.json")
	if err := a.ScanBehavior(root, time.Now()); err == nil {
		t.Fatal("overdue storage probe was skipped")
	}
	if a.status.StorageOK {
		t.Fatal("disk failure hidden by no-op")
	}
	if err := a.ScanBehavior(root, time.Now()); err != ErrStorageUnavailable {
		t.Fatal("unchanged state reset failed storage", err)
	}
}

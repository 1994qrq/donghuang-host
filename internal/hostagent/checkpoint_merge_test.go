package hostagent

import (
	"context"
	"fmt"
	"testing"
	"time"
)

func TestOrdinarySensorBatchAtCapacityMergesAndSecurityFlushes(t *testing.T) {
	a, _ := newConfiguredAgent(t)
	now := time.Now()
	s := a.stateCopyLocked(a.Cursor())
	s.Events = make([]Event, maxHostEvents)
	for i := range s.Events {
		s.Events[i] = Event{ID: fmt.Sprint("old-", i), Kind: "audit_exec", Time: now}
	}
	if err := a.commitEvidenceFor(saveStartup, s, now); err != nil {
		t.Fatal(err)
	}
	writes := a.persistence.writes.Load()
	if err := a.recordHostObservationsAt(context.Background(), []Event{{ID: "new-at-capacity", Kind: "audit_exec", Time: now.Add(time.Second)}}, "", now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if a.pendingState == nil || a.persistence.writes.Load() != writes || len(a.pendingState.Events) != eventTrimTarget {
		t.Fatal("ordinary full-capacity observation was dropped or wrote immediately")
	}
	if a.pendingState.Events[len(a.pendingState.Events)-1].ID != "new-at-capacity" {
		t.Fatal("new observation missing after retention")
	}
	if err := a.RecordHostObservation(context.Background(), Event{ID: "security", Kind: "persistence_changed", Time: now, Summary: "controlled security change"}, "high"); err != nil {
		t.Fatal(err)
	}
	if a.pendingState != nil || a.persistence.writes.Load() != writes+1 || !hasEventID(a.state.Events, "new-at-capacity") || !hasEventID(a.state.Events, "security") {
		t.Fatal("security did not durably flush the ordinary batch")
	}
}

func hasEventID(events []Event, id string) bool {
	for _, e := range events {
		if e.ID == id {
			return true
		}
	}
	return false
}

func TestBehaviorUsesAnyRecentSuccessfulSaveAndThirtyMinuteLiveness(t *testing.T) {
	a, _ := newConfiguredAgent(t)
	root := quietBehaviorRoot(t)
	now := time.Now()
	if err := a.ScanBehavior(root, now); err != nil {
		t.Fatal(err)
	}
	a.lastBehaviorWrite = now.Add(-time.Hour)
	if err := a.commitEvidenceFor(saveJournalCheckpoint, a.stateCopyLocked(a.Cursor()), now); err != nil {
		t.Fatal(err)
	}
	writes := a.persistence.writes.Load()
	if err := a.ScanBehavior(root, now); err != nil {
		t.Fatal(err)
	}
	if a.persistence.writes.Load() != writes {
		t.Fatal("recent journal save did not satisfy behavior liveness")
	}
	a.persistence.lastSuccessfulSave.Store(&hostSaveProof{Path: a.path, At: now.Add(-31 * time.Minute)})
	if err := a.ScanBehavior(root, now); err != nil {
		t.Fatal(err)
	}
	if a.persistence.writes.Load() != writes+1 {
		t.Fatal("30-minute liveness checkpoint disappeared")
	}
}

func TestLargeSnapshotOrdinaryCheckpointIsThreeMinutes(t *testing.T) {
	a := &Agent{}
	a.persistence.lastBytes.Store(7_759_014)
	if a.bulkCheckpointInterval() != 3*time.Minute {
		t.Fatal("large state still flushes every minute")
	}
	if !evidenceCheckpointDue(time.Unix(100, 0), time.Unix(161, 0), 3*time.Minute) || !evidenceCheckpointDue(time.Unix(100, 0), time.Unix(111, 0), 10*time.Second) {
		t.Fatal("backward clock postponed checkpoint")
	}
	if evidenceCheckpointDue(time.Unix(100, 0), time.Unix(101, 0), 3*time.Minute) {
		t.Fatal("a save one second ago made another one due")
	}
}

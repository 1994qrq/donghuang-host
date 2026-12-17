package vuln

import (
	"context"
	"donghuang/internal/intelligence"
	"donghuang/internal/inventory"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestCancelledCacheHitDoesNotReturnStaleOrReadFile(t *testing.T) {
	f := New(t.TempDir()).Fetcher
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if path, src, err := f.Get(ctx, "node", nodeOfficialURL, 1<<20, time.Hour); !errors.Is(err, context.Canceled) || path != "" || src.State != "error" {
		t.Fatal(path, src, err)
	}
	if _, err := fileHashContext(ctx, filepath.Join(f.Dir, "not-present")); !errors.Is(err, context.Canceled) {
		t.Fatal("attempted disk open after cancellation", err)
	}
}

func TestCancelledSnapshotNeverReplacesOldEvidence(t *testing.T) {
	e := New(t.TempDir())
	defer e.Close()
	old := Empty()
	old.State = "ready"
	old.Completed = time.Now().Add(-time.Hour)
	if err := e.Save(old); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(e.Dir, "snapshot.json")
	before, _ := os.ReadFile(path)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	next := old
	next.State = "running"
	if err := e.SaveContext(ctx, next); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(path)
	if string(before) != string(after) {
		t.Fatal("cancelled save replaced old evidence")
	}
	loaded, err := e.Load()
	if err != nil || loaded.State != "ready" || !loaded.Completed.Equal(old.Completed) {
		t.Fatal(loaded.State, err)
	}
}

func TestDirectorySyncFailureReportsAlreadyPublishedSnapshot(t *testing.T) {
	dir := t.TempDir()
	from, path := filepath.Join(dir, "temp"), filepath.Join(dir, "snapshot.json")
	if err := os.WriteFile(path, []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(from, []byte("new"), 0600); err != nil {
		t.Fatal(err)
	}
	fault := errors.New("directory sync failed")
	err := publishSnapshot(from, path, func(string) error { return fault })
	var published *SnapshotPublishedError
	if !errors.As(err, &published) || !errors.Is(err, fault) {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(path)
	if string(b) != "new" {
		t.Fatal("error misreported publication boundary")
	}
	if err := publishSnapshot(filepath.Join(dir, "missing"), path, func(string) error { return nil }); err == nil || errors.As(err, &published) {
		t.Fatal("pre-rename failure mislabelled as published", err)
	}
}

func TestEngineCancellationPreservesOriginalEvidenceAge(t *testing.T) {
	e := New(t.TempDir())
	defer e.Close()
	old := Empty()
	old.State = "ready"
	old.Completed = time.Now().Add(-time.Hour)
	old.Findings = []Finding{{ID: "prior", Status: "affected"}}
	ctx, cancel := context.WithCancel(context.Background())
	inv := inventory.Snapshot{CollectedAt: time.Now(), Status: "ready", OS: map[string]string{}}
	got := e.Scan(ctx, inv, old, Options{Enabled: true}, intelligence.Provider{}, false, nil, func(string) { cancel() })
	if got.State != "interrupted" || !got.Completed.Equal(old.Completed) || len(got.Findings) != 1 || got.Findings[0].Status != "affected" {
		t.Fatal("interrupted scan published clean/fresh result", got)
	}
	out := Empty()
	if err := finishContext(ctx, &out, old, inv); !errors.Is(err, context.Canceled) || !out.Completed.IsZero() {
		t.Fatal(err, out.Completed)
	}
}

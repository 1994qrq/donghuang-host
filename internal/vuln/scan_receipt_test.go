package vuln

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestScanReceiptPreservesPublishedEvidenceAndDoesNotMaskCompletion(t *testing.T) {
	ctx := context.Background()
	directory := t.TempDir()
	engine := New(directory)
	base := Empty()
	base.State, base.Fingerprint = "partial", "same-inventory"
	base.Completed = time.Now().UTC().Add(-time.Hour)
	base.Findings = []Finding{{ID: "existing", Status: "affected"}}
	if err := engine.Save(base); err != nil {
		t.Fatal(err)
	}
	snapshotFile := filepath.Join(directory, "snapshot.json")
	before, err := os.ReadFile(snapshotFile)
	if err != nil {
		t.Fatal(err)
	}
	started := time.Now().UTC()
	if err := engine.BeginScan(ctx, base, started); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(snapshotFile)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("scan start changed published evidence: %v", err)
	}
	loaded, err := New(directory).Load()
	if err != nil || loaded.State != "interrupted" || !loaded.Started.Equal(started) || !loaded.Completed.Equal(base.Completed) || len(loaded.Findings) != 1 || loaded.Findings[0].Status != "affected" {
		t.Fatalf("interrupted scan lost previous evidence: %+v %v", loaded, err)
	}
	completed := base
	completed.Started = started
	completed.Completed = started.Add(time.Minute)
	completed.State = "completed"
	receiptPath := filepath.Join(directory, scanReceiptFile)
	receipt, err := os.ReadFile(receiptPath)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(receiptPath, []byte("broken receipt"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = engine.Save(completed); err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(receiptPath); !os.IsNotExist(err) {
		t.Fatalf("successful publication did not clear broken receipt: %v", err)
	}
	if err = os.WriteFile(receiptPath, receipt, 0600); err != nil {
		t.Fatal(err)
	}
	loaded, err = New(directory).Load()
	if err != nil || loaded.State != completed.State || !loaded.Completed.Equal(completed.Completed) {
		t.Fatalf("old receipt masked completed evidence: %+v %v", loaded, err)
	}
}

func TestScanReceiptWithUnverifiedBaseKeepsEvidenceAndShowsInterruption(t *testing.T) {
	engine := New(t.TempDir())
	started := time.Now().UTC()
	disk := Empty()
	disk.Completed, disk.State = started.Add(-time.Hour), "partial"
	disk.Findings = []Finding{{ID: "preserved", Status: "affected"}}
	if err := engine.Save(disk); err != nil {
		t.Fatal(err)
	}
	base := disk
	base.Completed = started.Add(-time.Minute)
	if err := engine.BeginScan(context.Background(), base, started); err != nil {
		t.Fatal(err)
	}
	loaded, err := New(engine.Dir).Load()
	if err != nil || loaded.State != "interrupted" || !loaded.Completed.Equal(disk.Completed) || len(loaded.Findings) != 1 {
		t.Fatalf("unverified receipt lost interruption or evidence: %+v %v", loaded, err)
	}
}

func TestScanReceiptRestoresAnInterruptedFirstScan(t *testing.T) {
	directory := t.TempDir()
	engine := New(directory)
	started := time.Now().UTC()
	if err := engine.BeginScan(context.Background(), Empty(), started); err != nil {
		t.Fatal(err)
	}
	loaded, err := New(directory).Load()
	if err != nil || loaded.State != "interrupted" || !loaded.Started.Equal(started) || !loaded.Completed.IsZero() {
		t.Fatalf("first scan interruption was lost: %+v %v", loaded, err)
	}
}

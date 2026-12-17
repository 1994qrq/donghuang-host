package hostagent

import (
	"bytes"
	"donghuang/internal/inventory"
	"donghuang/internal/storage"
	"donghuang/internal/vuln"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestHostStateGzipPayloadAndMetrics(t *testing.T) {
	a := &Agent{path: filepath.Join(t.TempDir(), "host-state.json")}
	s := statePersistFixture()
	if err := a.persistFor(saveJournalNonbulkEvent, s); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(a.path)
	if err != nil || !bytes.HasPrefix(raw, []byte{0x1f, 0x8b}) {
		t.Fatal("not gzip", err)
	}
	got, err := storage.ReadStateJSON(a.path, maxHostStateBytes)
	want, _ := json.Marshal(s)
	if err != nil || !bytes.Equal(want, got) {
		t.Fatal("changed logical state", err)
	}
	if a.persistence.bytes.Load() != uint64(len(want)) || a.persistence.persistedBytes.Load() != uint64(len(raw)) || a.persistence.perReason[saveJournalNonbulkEvent].persisted.Load() != uint64(len(raw)) {
		t.Fatal("wrong byte scopes")
	}
}

func TestGzipStateWriteFailuresPreserveAtomicPublication(t *testing.T) {
	for _, point := range []string{"write", "sync", "close", "rename", "dir_sync"} {
		t.Run(point, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "host-state.json")
			old := []byte(`{"version":1,"cursor":"prior"}`)
			if err := os.WriteFile(path, old, 0600); err != nil {
				t.Fatal(err)
			}
			var metrics persistenceMetrics
			fault := errors.New("injected " + point)
			fs := statePersistFaults{t: t, fail: map[string]error{point: fault}, metrics: &metrics}
			ops := fs.ops()
			ops.gzip = true
			state := statePersistFixture()
			if err := persistHostStateFor(saveSensor, path, state, &metrics, ops); !errors.Is(err, fault) {
				t.Fatalf("failure lost: %v", err)
			}
			got, err := storage.ReadStateJSON(path, maxHostStateBytes)
			if err != nil {
				t.Fatal(err)
			}
			if point == "dir_sync" {
				want, _ := json.Marshal(state)
				if !bytes.Equal(got, want) || metrics.writes.Load() != 1 {
					t.Fatal("post-rename error publication changed")
				}
			} else if !bytes.Equal(got, old) || metrics.writes.Load() != 0 {
				t.Fatal("failed save replaced old state")
			}
			statePersistNoTemps(t, dir)
		})
	}
}

func TestRepeatedInventoryDoesNotRewriteAutonomy(t *testing.T) {
	a, _, _ := hostAllInTestAgent(t)
	now := time.Now().UTC()
	a.inventory.Status, a.inventory.CollectedAt = "ready", now
	a.inventory.Packages = []inventory.Package{{Name: "synthetic-component", Version: "1.0", Architecture: "amd64"}}
	a.vulnState = vuln.Snapshot{Version: 1, State: "ready"}
	a.reconcileAutonomyTasksLocked(now)
	first := a.persistence.autonomyWrites.Load()
	invGen, scanGen := a.inventoryEvidenceGeneration, a.vulnEvidenceGeneration
	updated := a.autonomy.Coverage.Updated
	for i := 1; i <= 9; i++ {
		at := now.Add(time.Duration(i) * 20 * time.Second)
		inv := a.inventory
		inv.CollectedAt = at
		part, err := prepareGroupInventory(inv)
		if err != nil {
			t.Fatal(err)
		}
		scan := a.vulnState
		scan.Completed = at
		scanPart, err := prepareGroupVulnerabilities(scan)
		if err != nil {
			t.Fatal(err)
		}
		a.mu.Lock()
		a.publishInventoryReadLocked(inv, part)
		a.publishVulnerabilityReadLocked(scan, scanPart)
		a.mu.Unlock()
		a.reconcileAutonomyTasksLocked(at)
	}
	if a.persistence.autonomyWrites.Load() != first || !a.autonomy.Coverage.Updated.Equal(updated) {
		t.Fatalf("identical content rewrote autonomy: initial=%d final=%d", first, a.persistence.autonomyWrites.Load())
	}
	if !a.inventory.CollectedAt.Equal(now.Add(3*time.Minute)) || a.inventoryEvidenceGeneration != invGen+9 || a.vulnEvidenceGeneration != scanGen+9 {
		t.Fatal("read model freshness or generations were suppressed")
	}
	a.inventory.Packages[0].Version = "1.1"
	a.inventoryEvidenceGeneration++
	a.reconcileAutonomyTasksLocked(now.Add(190 * time.Second))
	if a.persistence.autonomyWrites.Load() != first+1 {
		t.Fatal("actual package version change not saved")
	}
	a.inventory.Status = "partial"
	a.inventoryEvidenceGeneration++
	a.reconcileAutonomyTasksLocked(now.Add(4 * time.Minute))
	if a.persistence.autonomyWrites.Load() != first+2 || !a.autonomy.Coverage.CollectionIncomplete {
		t.Fatal("lost collection failure transition")
	}
}

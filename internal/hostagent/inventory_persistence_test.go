package hostagent

import (
	"bytes"
	"donghuang/internal/inventory"
	"donghuang/internal/storage"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestInventoryCheckpointRetainsFreshMemoryAndImmediateMaterialChanges(t *testing.T) {
	a, _, _ := hostAllInTestAgent(t)
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	s := inventory.Snapshot{Status: "ready", CollectedAt: now, Packages: []inventory.Package{{Name: "fixture", Version: "1.0"}}, Assets: []inventory.Asset{{ID: "asset", Port: 80, Profile: inventory.Profile{Status: "ready", Summary: "original"}}}, ProcessInstances: []string{"boot/pid/start"}, ProcessSweep: &inventory.ProcessSweep{StartedAt: now, EndedAt: now, State: "complete", EvidenceID: "clock-0"}}
	path := filepath.Join(filepath.Dir(a.path), "inventory.json")
	for minute := 0; minute <= 30; minute++ {
		at := now.Add(time.Duration(minute) * time.Minute)
		s.CollectedAt, s.DurationMS, s.Fingerprint = at, int64(minute), itoa(minute)
		s.ProcessSweep.StartedAt, s.ProcessSweep.EndedAt, s.ProcessSweep.EvidenceID = at, at, itoa(minute)
		if err := a.saveInventoryAt(s, at); err != nil {
			t.Fatal(err)
		}
		part, err := prepareGroupInventory(s)
		if err != nil {
			t.Fatal(err)
		}
		a.mu.Lock()
		a.publishInventoryReadLocked(s, part)
		a.budget.InventoryCompleted(at)
		a.mu.Unlock()
		if !a.inventory.CollectedAt.Equal(at) {
			t.Fatal("live freshness suppressed")
		}
		if minute < 30 && a.persistence.inventory.Writes.Load() != 1 {
			t.Fatal("clock-only collection rewrote file")
		}
	}
	if a.persistence.inventory.Writes.Load() != 2 || a.persistence.inventory.Skipped.Load() != 29 {
		t.Fatalf("writes=%d skipped=%d", a.persistence.inventory.Writes.Load(), a.persistence.inventory.Skipped.Load())
	}
	for i, change := range []func(){func() { s.Assets[0].Port = 443 }, func() { s.Packages[0].Version = "1.1" }, func() { s.Assets[0].Profile.Summary = "new profile" }, func() { s.ProcessInstances[0] = "boot/pid/new-start" }, func() { s.ProcessSweep.State = "partial" }, func() { s.CollectionStatus = map[string]string{"scope_identity": "incomplete"} }} {
		change()
		if err := a.saveInventoryAt(s, now.Add(time.Duration(31+i)*time.Minute)); err != nil {
			t.Fatal(err)
		}
		if a.persistence.inventory.Writes.Load() != uint64(3+i) {
			t.Fatal("material change was throttled", i)
		}
	}
	encoded, err := os.ReadFile(path)
	if err != nil || len(encoded) < 2 || encoded[0] != 0x1f || encoded[1] != 0x8b {
		t.Fatal("inventory gzip codec missing", err)
	}
	raw, err := storage.ReadStateJSON(path, 16<<20)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := json.Marshal(s)
	if !bytes.Equal(raw, want) || raw[0] != '{' {
		t.Fatal("decoded JSON or full evidence bytes changed")
	}
	if err := a.saveInventoryAt(s, now); err != nil {
		t.Fatal(err)
	} // backward clock forces a checkpoint
	if a.persistence.inventory.Writes.Load() != 9 {
		t.Fatal("backward clock postponed checkpoint")
	}
}

func TestInventoryDigestPreservesIntegerIdentityAndUnknownFields(t *testing.T) {
	one := []byte(`{"collected_at":"first","duration_ms":1,"fingerprint":"clock","future":{"large":9007199254740992,"state":"ready"}}`)
	two := []byte(`{"collected_at":"second","duration_ms":2,"fingerprint":"new-clock","future":{"large":9007199254740993,"state":"ready"}}`)
	a, err := inventoryPersistenceDigest(one)
	if err != nil {
		t.Fatal(err)
	}
	b, err := inventoryPersistenceDigest(two)
	if err != nil {
		t.Fatal(err)
	}
	if a == b {
		t.Fatal("large integer identity collapsed")
	}
	oneCopy := bytes.Clone(one)
	_, _ = inventoryPersistenceDigest(one)
	if !bytes.Equal(one, oneCopy) {
		t.Fatal("input mutated")
	}
}

func TestInventoryCheckpointDoesNotHideFailedOrReplacedDestination(t *testing.T) {
	a, _, _ := hostAllInTestAgent(t)
	now := time.Now()
	s := inventory.Snapshot{Status: "ready", CollectedAt: now}
	if err := a.saveInventoryAt(s, now); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(filepath.Dir(a.path), "inventory.json")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	if err := a.saveInventoryAt(s, now.Add(time.Minute)); err == nil {
		t.Fatal("broken destination was skipped")
	}
	if a.persistence.inventory.Failures.Load() != 1 {
		t.Fatal("failure uncounted")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := a.saveInventoryAt(s, now.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if a.persistence.inventory.Writes.Load() != 2 {
		t.Fatal("failed save poisoned the dedup cache")
	}
}

func TestConfigPayloadLedgerDoesNotDoubleCountAutonomy(t *testing.T) {
	a, _, _ := hostAllInTestAgent(t)
	if err := a.saveAutonomyLocked(); err != nil {
		t.Fatal(err)
	}
	if a.persistence.autonomyFiles.Bytes.Load() != a.persistence.autonomyPersistedBytes.Load() {
		t.Fatal("autonomy physical payload accounting disagrees")
	}
	if err := a.writeConfigBytes(a.chatFile(), []byte(`[]`)); err != nil {
		t.Fatal(err)
	}
	if a.persistence.conversations.Writes.Load() != 1 || a.persistence.conversations.Bytes.Load() != 2 {
		t.Fatal("conversation payload missing")
	}
	if err := a.writeConfigBytes(filepath.Join(filepath.Dir(a.path), "autonomy-archive", "fixture.json"), []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	if a.persistence.archive.Bytes.Load() != 2 {
		t.Fatal("archive payload missing")
	}
	status := a.resourceStatus()["persistence"].(map[string]any)
	if _, ok := status["ledger"]; !ok {
		t.Fatal("physical difference hidden")
	}
}

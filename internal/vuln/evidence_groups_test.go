package vuln

import (
	"bytes"
	"context"
	"donghuang/internal/inventory"
	"donghuang/internal/storage"
	"encoding/json"
	"errors"
	"testing"
	"time"
)

func publishFixtureEvidence(t *testing.T, store *EvidenceStore, base int64, findings []Finding) int64 {
	t.Helper()
	var source bytes.Buffer
	snapshot := Empty()
	snapshot.State, snapshot.Findings = "partial", findings
	if err := WriteSnapshot(&source, snapshot); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	generation, err := store.ImportSnapshot(ctx, &source, base)
	if err != nil {
		t.Fatal(err)
	}
	if err = store.Publish(ctx, generation); err != nil {
		t.Fatal(err)
	}
	return generation
}

func TestDiskGroupEvidenceMatchesLegacyRuntimeAndStaticGroups(t *testing.T) {
	ctx := context.Background()
	store := testEvidenceStore(t)
	raw, snapshot, proofs := runtimeReadOwnershipFixture()
	snapshot.Packages = []inventory.Package{{Name: "nginx-core", Version: "1.2", Source: "nginx (1.2)"}}
	raw = append(raw,
		Finding{ID: "package", Ecosystem: "ubuntu", Path: "ubuntu", Component: "nginx-core", Vulnerability: "CVE-FIXTURE-1", Status: "not_affected", Severity: "high", Installed: "1.2", EvidenceIDs: []string{"same-evidence"}},
		Finding{ID: "upstream", Ecosystem: "ubuntu", Path: "recent_ai", SourcePackage: "nginx", Component: "nginx", Vulnerability: "CVE-FIXTURE-1", Status: "suspected", Severity: "high", EvidenceIDs: []string{"same-evidence"}},
		Finding{ID: "duplicate", Component: "first", Status: "unknown"},
		Finding{ID: "duplicate", Component: "second", Status: "affected"},
	)
	generation := publishFixtureEvidence(t, store, 0, raw)
	inventoryView := GroupInventoryInput(snapshot)
	groupGeneration, err := store.BuildGroupEvidence(ctx, generation, "inventory-one", inventoryView)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = store.GroupHead(ctx, generation, "inventory-one"); !errors.Is(err, storage.ErrGeneration) {
		t.Fatalf("sealed group evidence leaked: %v", err)
	}
	if err = store.PublishGroupEvidence(ctx, groupGeneration, "inventory-other"); !errors.Is(err, storage.ErrGeneration) {
		t.Fatalf("wrong inventory accepted: %v", err)
	}
	if err = store.PublishGroupEvidence(ctx, groupGeneration, "inventory-one"); err != nil {
		t.Fatal(err)
	}
	head, err := store.GroupHead(ctx, generation, "inventory-one")
	if err != nil {
		t.Fatal(err)
	}
	legacy := GroupFindings(raw, snapshot, proofs)
	if int64(len(legacy)) != head.Static+head.Runtime || head.Runtime == 0 || head.Static == 0 {
		t.Fatalf("incorrect group counts: %+v", head)
	}
	for _, expected := range legacy {
		var actual Finding
		if expected.Path == "upstream_runtime" {
			if _, err = store.StaticGroup(ctx, head, expected.ID); !errors.Is(err, storage.ErrRecordAbsent) {
				t.Fatalf("runtime template exposed as final result: %v", err)
			}
			actual, err = store.runtimeGroup(ctx, head.Generation, expected.ID, head.InventoryKey, prepareGroups(inventoryView), RuntimeGroupInput(snapshot, proofs))
		} else {
			actual, err = store.StaticGroup(ctx, head, expected.ID)
		}
		if err != nil {
			t.Fatal(err)
		}
		actualJSON, actualErr := json.Marshal(actual)
		expectedJSON, expectedErr := json.Marshal(expected)
		if actualErr != nil || expectedErr != nil || !bytes.Equal(actualJSON, expectedJSON) {
			t.Fatalf("group %s differs: %s / %s, %v", expected.ID, actualJSON, expectedJSON, errors.Join(actualErr, expectedErr))
		}
	}
	stale, err := store.BuildGroupEvidence(ctx, generation, "inventory-two", inventoryView)
	if err != nil {
		t.Fatal(err)
	}
	next := publishFixtureEvidence(t, store, generation, nil)
	if err = store.PublishGroupEvidence(ctx, stale, "inventory-two"); !errors.Is(err, storage.ErrGeneration) {
		t.Fatalf("obsolete raw generation published: %v", err)
	}
	if _, err = store.GroupHead(ctx, next, "inventory-one"); !errors.Is(err, storage.ErrGeneration) {
		t.Fatalf("stale group appeared current: %v", err)
	}
}

func TestDiskGroupEvidenceOverBudgetPreservesPublishedGroup(t *testing.T) {
	ctx := context.Background()
	store := testEvidenceStore(t)
	base := publishFixtureEvidence(t, store, 0, nil)
	small, err := store.BuildGroupEvidence(ctx, base, "inventory", GroupInventory{})
	if err != nil {
		t.Fatal(err)
	}
	if err = store.PublishGroupEvidence(ctx, small, "inventory"); err != nil {
		t.Fatal(err)
	}
	large := make([]Finding, 513)
	for index := range large {
		large[index] = Finding{ID: "one-key", Status: "unknown"}
	}
	next := publishFixtureEvidence(t, store, base, large)
	failed, err := store.BuildGroupEvidence(ctx, next, "inventory", GroupInventory{})
	if !errors.Is(err, storage.ErrGroupBudget) {
		t.Fatalf("expected bounded group rejection: %v", err)
	}
	buildErr := err
	if err = store.PublishGroupEvidence(ctx, failed, "inventory"); err == nil {
		t.Fatal("partial group generation published")
	}
	assertPublished := func() {
		t.Helper()
		stored, found, err := store.records.Active(ctx, groupDomain)
		if err != nil || !found || stored.ID != small {
			t.Fatalf("prior group generation lost: %+v %v %v", stored, found, err)
		}
	}
	assertPublished()
	if generation, readErr := store.records.Generation(ctx, failed); readErr == nil {
		// The failure cleanup deliberately has a 750ms deadline. Under race/IO
		// pressure it may leave an unpublished generation for normal recovery.
		// 513 rows fit within its 32x32 row budget, so unexplained residue still
		// fails: only an explicitly reported deadline may take this path.
		if !errors.Is(buildErr, context.DeadlineExceeded) || generation.State != "staging" && generation.State != "retired" {
			t.Fatalf("failed build left unexplained staging rows: state=%s build=%v", generation.State, buildErr)
		}
		recovery, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		done, reclaimErr := store.ReclaimInactiveEvidence(recovery, 64)
		if reclaimErr != nil || !done {
			t.Fatalf("bounded production reclamation did not finish: done=%v err=%v", done, reclaimErr)
		}
	} else if !errors.Is(readErr, storage.ErrGeneration) {
		t.Fatalf("cannot verify failed generation: %v", readErr)
	}
	if _, err := store.records.Generation(ctx, failed); !errors.Is(err, storage.ErrGeneration) {
		t.Fatalf("failed build left its reclaimable staging rows: %v", err)
	}
	if err = store.PublishGroupEvidence(ctx, failed, "inventory"); err == nil {
		t.Fatal("reclaimed failed generation published")
	}
	assertPublished()
}

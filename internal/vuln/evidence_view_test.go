package vuln

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"donghuang/internal/storage"
)

func TestGroupViewMatchesFinalizedOrderingAndFiltering(t *testing.T) {
	ctx := context.Background()
	store := testEvidenceStore(t)
	raw, snapshot, proofs := runtimeReadOwnershipFixture()
	raw = append(raw,
		Finding{ID: "10", Vulnerability: "CVE-SORT", Summary: "ÜBER_50%", Status: "affected", Severity: "high", Path: "osv", KEV: true, ReasonCode: "observed"},
		Finding{ID: "9", Vulnerability: "CVE-SORT", Summary: "other", Status: "affected", Severity: "high", Path: "osv", KEV: true, ReasonCode: "observed"},
		Finding{ID: "unicode", Vulnerability: "风险", Status: "unknown", Severity: "critical", ReasonCode: "distro_pending"},
		Finding{ID: "empty", Status: "affected", Severity: "high", Path: "osv"},
		Finding{ID: "reviewable", Vulnerability: "GHSA-REVIEW", Component: "reviewable", Status: "unknown", Path: "osv", ReasonCode: "app_disk_excluded", AppInstallationID: "app-a", NeedsRevalidation: true, DiskAssessment: "not_affected"},
	)
	rawGeneration := publishFixtureEvidence(t, store, 0, raw)
	inventory := GroupInventoryInput(snapshot)
	groupGeneration, err := store.BuildGroupEvidence(ctx, rawGeneration, "inventory", inventory)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.PublishGroupEvidence(ctx, groupGeneration, "inventory"); err != nil {
		t.Fatal(err)
	}
	runtime := RuntimeGroupInput(snapshot, proofs)
	binding := GroupViewBinding{Raw: rawGeneration, Group: groupGeneration, Inventory: "inventory", Runtime: testRuntimeViewHash(t, runtime), ValidUntil: time.Now().Add(time.Minute)}
	view, err := store.BuildGroupView(ctx, binding, inventory, runtime)
	if err != nil {
		t.Fatal(err)
	}
	oracle := GroupFindings(raw, snapshot, proofs)
	for _, expected := range oracle {
		found, exists, err := store.GroupViewFinding(ctx, view, binding, expected.ID)
		if err != nil || !exists {
			t.Fatalf("lookup %q: exists=%v err=%v", expected.ID, exists, err)
		}
		actualJSON, _ := json.Marshal(found)
		expectedJSON, _ := json.Marshal(expected)
		if string(actualJSON) != string(expectedJSON) {
			t.Fatalf("lookup %q differs from legacy", expected.ID)
		}
	}
	if _, exists, err := store.GroupViewFinding(ctx, view, binding, "missing"); exists || err != nil {
		t.Fatalf("missing lookup: exists=%v err=%v", exists, err)
	}
	metrics := NewFindingMetrics()
	for _, finding := range oracle {
		metrics.Add(finding)
	}
	summary := metrics.Summary()
	var reviewedID, nonActionableID string
	for _, finding := range oracle {
		if finding.AppInstallationID == "app-a" {
			reviewedID = finding.ID
		}
		if !NeedsAction(finding) {
			nonActionableID = finding.ID
		}
	}
	if reviewedID == "" || nonActionableID == "" {
		t.Fatal("work filter needs both an eligible archive and a non-actionable group")
	}
	verified := storage.ProjectionWork{View: view, ArchivedIDs: []string{reviewedID, nonActionableID, reviewedID, "missing"}}
	archived, err := store.ReadGroupWorkView(ctx, view, binding, storage.ProjectionFilter{Work: "archived"}, verified, 0, 2)
	if err != nil || archived.Total != 1 || len(archived.Items) != 1 || archived.Items[0].ID != reviewedID {
		t.Fatalf("archive predicate: %+v %v", archived, err)
	}
	pending, err := store.ReadGroupWorkView(ctx, view, binding, storage.ProjectionFilter{Work: "pending"}, verified, 0, 100)
	if err != nil || pending.Total+archived.Total != summary.Actionable {
		t.Fatalf("pending predicate: %+v %v", pending, err)
	}
	for _, item := range pending.Items {
		if item.ID == reviewedID || !NeedsAction(item) {
			t.Fatalf("unexpected pending item: %s", item.ID)
		}
	}
	versionExcluded, err := store.ReadGroupWorkView(ctx, view, binding, storage.ProjectionFilter{Work: "version_excluded_runtime_pending"}, storage.ProjectionWork{}, 0, 2)
	if err != nil || versionExcluded.Total != 1 || versionExcluded.Items[0].ID != reviewedID {
		t.Fatalf("version-excluded predicate: %+v %v", versionExcluded, err)
	}
	emptyArchive, err := store.ReadGroupView(ctx, view, binding, storage.ProjectionFilter{Work: "archived"}, 0, 2)
	if err != nil || emptyArchive.Total != 0 || len(emptyArchive.Items) != 0 || emptyArchive.Summary.Total != len(oracle) {
		t.Fatalf("empty archive: %+v %v", emptyArchive, err)
	}
	tooMany := storage.ProjectionWork{ArchivedIDs: make([]string, 1001)}
	if _, err := store.ReadGroupWorkView(ctx, view, binding, storage.ProjectionFilter{Work: "pending"}, tooMany, 0, 2); !errors.Is(err, storage.ErrProjectionQuery) {
		t.Fatalf("oversize archive input accepted: %v", err)
	}
	for _, filter := range []storage.ProjectionFilter{
		{}, {Status: "affected"}, {Status: "actionable"}, {Reason: "observed", Path: "osv", Severity: "high", KEV: true},
		{Search: "ÜBER_50%"}, {Search: "_50"}, {Search: "%missing"}, {Path: "upstream_runtime", Status: "not_affected"},
	} {
		expected := []Finding{}
		for _, finding := range oracle {
			if filter.Status == "actionable" && !NeedsAction(finding) || filter.Status != "" && filter.Status != "actionable" && finding.Status != filter.Status || filter.Severity != "" && finding.Severity != filter.Severity || filter.Path != "" && finding.Path != filter.Path || filter.KEV && !finding.KEV || filter.Reason != "" && filter.Reason != finding.ReasonCode && !containsString(finding.ReasonCodes, filter.Reason) || !strings.Contains(FindingSearchText(finding), strings.ToLower(filter.Search)) {
				continue
			}
			expected = append(expected, finding)
		}
		actual := []Finding{}
		for offset := 0; ; offset += 2 {
			page, err := store.ReadGroupView(ctx, view, binding, filter, offset, 2)
			if err != nil || page.Total != len(expected) || !reflect.DeepEqual(page.Summary, summary) {
				t.Fatalf("filter %+v offset %d: %+v %v", filter, offset, page, err)
			}
			actual = append(actual, page.Items...)
			if offset+2 >= len(expected) {
				break
			}
		}
		actualJSON, _ := json.Marshal(actual)
		expectedJSON, _ := json.Marshal(expected)
		if string(actualJSON) != string(expectedJSON) {
			t.Fatalf("filter %+v: effective page differs from legacy ordering", filter)
		}
	}
	replacementBinding := binding
	snapshot.CollectedAt = snapshot.CollectedAt.Add(time.Hour)
	newRuntime := RuntimeGroupInput(snapshot, proofs)
	replacementBinding.Runtime = testRuntimeViewHash(t, newRuntime)
	if _, err := store.BuildGroupView(ctx, binding, inventory, newRuntime); !errors.Is(err, ErrGroupViewBinding) {
		t.Fatalf("wrong runtime input was accepted: %v", err)
	}
	wrongInventory := inventory
	wrongInventory.Assets = append(append([]GroupAsset(nil), inventory.Assets...), GroupAsset{ID: "different"})
	if _, err := store.BuildGroupView(ctx, binding, wrongInventory, runtime); !errors.Is(err, ErrGroupViewBinding) {
		t.Fatalf("wrong inventory input was accepted: %v", err)
	}
	expired := binding
	expired.ValidUntil = time.Now().Add(-time.Second)
	if _, err := store.BuildGroupView(ctx, expired, inventory, runtime); !errors.Is(err, ErrGroupViewExpired) {
		t.Fatalf("expiry was not enforced: %v", err)
	}
	if page, err := store.ReadGroupView(ctx, view, binding, storage.ProjectionFilter{}, 0, 0); err != nil || page.Total != len(oracle) {
		t.Fatalf("failed replacement invalidated current view: %+v %v", page, err)
	}
	replacement, err := store.BuildGroupView(ctx, replacementBinding, inventory, newRuntime)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.ReadGroupWorkView(ctx, replacement, replacementBinding, storage.ProjectionFilter{Work: "archived"}, verified, 0, 2); !errors.Is(err, storage.ErrGeneration) {
		t.Fatalf("archive verification from a previous generation was reused: %v", err)
	}
	if _, err := store.ReadGroupView(ctx, view, binding, storage.ProjectionFilter{}, 2, 2); !errors.Is(err, storage.ErrGeneration) {
		t.Fatalf("old page did not require restart: %v", err)
	}
	if _, exists, err := store.GroupViewFinding(ctx, view, binding, oracle[0].ID); exists || !errors.Is(err, storage.ErrGeneration) {
		t.Fatalf("stale lookup: exists=%v err=%v", exists, err)
	}
	if _, err := store.ReadGroupView(ctx, replacement, binding, storage.ProjectionFilter{}, 0, 0); !errors.Is(err, ErrGroupViewBinding) {
		t.Fatalf("wrong proof binding accepted: %v", err)
	}
	changed, err := store.ReadGroupView(ctx, replacement, replacementBinding, storage.ProjectionFilter{}, 0, 0)
	if err != nil || changed.Summary.Status["unknown"] <= summary.Status["unknown"] {
		t.Fatalf("changed proofs did not appear in the same summary: %+v %v", changed, err)
	}
	publishFixtureEvidence(t, store, rawGeneration, nil)
	if _, err := store.ReadGroupView(ctx, replacement, replacementBinding, storage.ProjectionFilter{}, 0, 0); !errors.Is(err, storage.ErrGeneration) {
		t.Fatalf("old raw evidence was presented as current: %v", err)
	}
}

func testRuntimeViewHash(t *testing.T, input GroupRuntimeInput) string {
	t.Helper()
	hash, err := RuntimeViewHash(input)
	if err != nil {
		t.Fatal(err)
	}
	return hash
}

func TestRuntimeFindingPageRetainsRawOrderAndBinding(t *testing.T) {
	ctx := context.Background()
	store := testEvidenceStore(t)
	raw := []Finding{
		{ID: "first", RuntimeComponentIDs: []string{"php-a", "php-b"}},
		{ID: "second", RuntimeComponentIDs: []string{"php-b"}},
		{ID: "third", RuntimeComponentIDs: []string{"php-a"}},
	}
	generation := publishFixtureEvidence(t, store, 0, raw)
	first, after, more, err := store.RuntimeFindingPage(ctx, generation, "php-a", -1, 1)
	if err != nil || !more || after != 0 || len(first) != 1 || first[0].ID != "first" {
		t.Fatalf("unexpected runtime first page: %+v %d %v %v", first, after, more, err)
	}
	next, after, more, err := store.RuntimeFindingPage(ctx, generation, "php-a", after, 1)
	if err != nil || more || after != 2 || len(next) != 1 || next[0].ID != "third" {
		t.Fatalf("unexpected runtime next page: %+v %d %v %v", next, after, more, err)
	}
	publishFixtureEvidence(t, store, generation, raw[:1])
	if _, _, _, err := store.RuntimeFindingPage(ctx, generation, "php-a", after, 1); !errors.Is(err, storage.ErrGeneration) {
		t.Fatalf("replaced raw generation was silently used: %v", err)
	}
}

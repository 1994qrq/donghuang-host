package vuln

import (
	"bytes"
	"context"
	"crypto/sha256"
	"donghuang/internal/storage"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func testEvidenceStore(t *testing.T) *EvidenceStore {
	t.Helper()
	e, err := OpenEvidenceStore(context.Background(), filepath.Join(t.TempDir(), "vulnerabilities.sqlite"), true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.Close() })
	return e
}

func TestEvidenceRejectsValidSnapshotReplacementBeforePublication(t *testing.T) {
	ctx := context.Background()
	store := testEvidenceStore(t)
	current := publishFixtureEvidence(t, store, 0, []Finding{{ID: "current", Status: "affected"}})
	engine := New(t.TempDir())
	t.Cleanup(engine.Close)
	original := Empty()
	original.State = "partial"
	original.Findings = []Finding{{ID: "intended", Status: "unknown"}}
	digest, err := engine.SaveContextWithDigest(ctx, original)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(engine.Dir, "snapshot.json")
	data, err := os.ReadFile(path)
	if err != nil || digest != fmt.Sprintf("%x", sha256.Sum256(data)) {
		t.Fatalf("publication digest does not match the stored bytes: %v", err)
	}
	replacement := original
	replacement.Findings = []Finding{{ID: "replacement", Status: "not_affected"}}
	replacementDigest, err := engine.SaveContextWithDigest(ctx, replacement)
	if err != nil || replacementDigest == digest {
		t.Fatalf("could not install distinct valid replacement fixture: %v", err)
	}
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	stage, err := store.ImportSnapshot(ctx, file, current)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.VerifyAndPublishMatching(ctx, stage, file, digest); err == nil {
		t.Fatal("replacement was published under the previous scan's digest")
	}
	if head, found, err := store.Head(ctx); err != nil || !found || head.Generation != current {
		t.Fatalf("rejected replacement advanced the active generation: %+v, found=%v, err=%v", head, found, err)
	}
	if err := store.VerifyAndPublishMatching(ctx, stage, file, replacementDigest); err != nil {
		t.Fatalf("matching import should verify even when the input starts at EOF: %v", err)
	}
	if head, found, err := store.Head(ctx); err != nil || !found || head.Generation != stage || head.SourceHash != replacementDigest {
		t.Fatalf("matching import did not become active: %+v, found=%v, err=%v", head, found, err)
	}
}

func TestReclaimInactiveEvidenceMakesDurableProgress(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "shadow.sqlite")
	store, err := OpenEvidenceStore(ctx, path, true)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	oldRows := make([]Finding, 70)
	for i := range oldRows {
		oldRows[i] = Finding{ID: "old", Status: "unknown"}
	}
	old := publishFixtureEvidence(t, store, 0, oldRows)
	current := publishFixtureEvidence(t, store, old, []Finding{{ID: "current", Status: "affected"}})
	stage, err := store.records.Stage(ctx, vulnerabilityDomain, current, nil)
	if err != nil {
		t.Fatal(err)
	}
	complete, err := store.ReclaimInactiveEvidence(ctx, 1)
	if err != nil || complete {
		t.Fatalf("one batch must leave work pending: complete=%v err=%v", complete, err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenEvidenceStore(ctx, path, false)
	if err != nil {
		t.Fatal(err)
	}
	store = reopened
	if complete, err := store.ReclaimInactiveEvidence(ctx, 3); err != nil || !complete {
		t.Fatalf("cleanup did not resume from the committed batch: complete=%v err=%v", complete, err)
	}
	for _, id := range []int64{old, stage} {
		if _, err := store.records.Generation(ctx, id); !errors.Is(err, storage.ErrGeneration) {
			t.Fatalf("inactive generation %d was not reclaimed: %v", id, err)
		}
	}
	head, found, err := store.Head(ctx)
	if err != nil || !found || head.Generation != current || head.Counts["findings"] != 1 {
		t.Fatalf("cleanup changed active generation: found=%v head=%+v err=%v", found, head, err)
	}
	finding, err := store.Finding(ctx, current, "current")
	if err != nil || finding.Status != "affected" {
		t.Fatalf("cleanup changed active evidence: %+v %v", finding, err)
	}
}

func TestEvidenceMigrationPreservesVerdictsRawFieldsOrderAndEmptyArrays(t *testing.T) {
	for _, variant := range []string{"[]", "null"} {
		t.Run(variant, func(t *testing.T) {
			e := testEvidenceStore(t)
			ctx := context.Background()
			s := Empty()
			s.State, s.Completed = "completed", time.Date(2026, 11, 18, 1, 2, 3, 456, time.UTC)
			s.Findings = []Finding{
				{ID: "duplicate", Status: "suspected", ReasonCode: "upstream_match", RuntimeStale: false, Conditions: []Condition{{Description: "configuration unknown", Status: "unknown"}}, References: []Reference{{URL: "https://example.org/advisory", Excerpt: "real source"}}},
				{ID: "duplicate", Status: "unknown", ReasonCode: "runtime_stale", RuntimeStale: true, LegacyRuntime: &LegacyRuntimeConclusion{Status: "affected", Reason: "old process"}},
				{ID: "backport", Status: "not_affected", ReasonCode: "distro_confirmed"},
			}
			encoded, err := json.Marshal(s)
			if err != nil {
				t.Fatal(err)
			}
			var fields map[string]json.RawMessage
			json.Unmarshal(encoded, &fields)
			fields["sources"] = json.RawMessage(variant)
			fields["future_metadata"] = json.RawMessage(`{"precise":12345678901234567890123,"unknown":[true,null]}`)
			encoded, err = json.Marshal(fields)
			if err != nil {
				t.Fatal(err)
			}
			before := bytes.Clone(encoded)
			generation, err := e.ImportSnapshot(ctx, bytes.NewReader(encoded), 0)
			if err != nil {
				t.Fatal(err)
			}
			if _, found, err := e.Head(ctx); err != nil || found {
				t.Fatalf("partial scan published: %v %v", found, err)
			}
			var exported bytes.Buffer
			if err = e.ExportSnapshot(ctx, generation, &exported); err != nil {
				t.Fatal(err)
			}
			var after map[string]json.RawMessage
			if err = json.Unmarshal(exported.Bytes(), &after); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(fields, after) || !bytes.Equal(before, encoded) {
				t.Fatal("migration/export changed raw semantic fields or original input")
			}
			if err = e.Publish(ctx, generation); err != nil {
				t.Fatal(err)
			}
			head, found, err := e.Head(ctx)
			if err != nil || !found || len(head.Snapshot.Findings)+len(head.Snapshot.Coverage)+len(head.Snapshot.Sources) != 0 || head.Counts["findings"] != 3 || len(head.SourceHash) != 64 {
				t.Fatalf("head loaded cold graph/lost counts: %+v %v %v", head, found, err)
			}
			first, err := e.Finding(ctx, generation, "duplicate")
			if err != nil || !reflect.DeepEqual(first, s.Findings[0]) {
				t.Fatalf("duplicate first ordinal semantics changed: %+v %v", first, err)
			}
			all := []Finding{}
			afterOrdinal := int64(-1)
			for {
				page, next, more, err := e.FindingPage(ctx, generation, afterOrdinal, 1)
				if err != nil {
					t.Fatal(err)
				}
				all = append(all, page...)
				afterOrdinal = next
				if !more {
					break
				}
			}
			if !reflect.DeepEqual(all, s.Findings) {
				t.Fatal("verdict/runtime/backport semantics changed")
			}
		})
	}
}

func TestEvidenceIncompleteImportCannotReplacePublishedGeneration(t *testing.T) {
	e := testEvidenceStore(t)
	ctx := context.Background()
	id, err := e.ImportSnapshot(ctx, strings.NewReader(`{"version":1,"state":"completed","findings":[{"id":"old","status":"affected"}],"sources":[]}`), 0)
	if err != nil {
		t.Fatal(err)
	}
	if err = e.Publish(ctx, id); err != nil {
		t.Fatal(err)
	}
	for _, input := range []string{
		`{"version":1,"findings":[{"id":"half"}],"sources":`,
		`{"version":1,"findings":[{"id":"half"}],"findings":[]}`,
		`{"version":999,"findings":[],"sources":[]}`,
	} {
		failed, err := e.ImportSnapshot(ctx, strings.NewReader(input), id)
		if err == nil {
			t.Fatal("invalid migration succeeded")
		}
		if err = e.Publish(ctx, failed); err == nil {
			t.Fatal("failed migration published")
		}
		head, found, err := e.Head(ctx)
		if err != nil || !found || head.Generation != id {
			t.Fatalf("previous generation lost: %+v %v %v", head, found, err)
		}
	}
	if _, err := e.Finding(ctx, id, "absent"); !errors.Is(err, storage.ErrRecordAbsent) {
		t.Fatal(err)
	}
}

func TestEvidenceFileMigrationReverseExportLoadsWithExistingJSONEngine(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	old := Empty()
	old.State = "completed"
	old.Findings = []Finding{{ID: "affected", Status: "affected", Summary: "real <tag> & quotes", References: []Reference{{Excerpt: "untrusted <text>"}}}}
	data, err := json.Marshal(old)
	if err != nil {
		t.Fatal(err)
	}
	source, db := filepath.Join(dir, "original.json"), filepath.Join(dir, "new.sqlite")
	if err = os.WriteFile(source, data, 0600); err != nil {
		t.Fatal(err)
	}
	receipt, err := migrateSnapshotFile(ctx, source, db, storage.DatabaseLimits{DatabaseBytes: 8 << 20, WALBytes: 4 << 20})
	if err != nil || !receipt.ReverseChecked || !receipt.SourceKept || receipt.Counts["findings"] != 1 {
		t.Fatalf("migration: %+v %v", receipt, err)
	}
	if after, err := os.ReadFile(source); err != nil || !bytes.Equal(data, after) {
		t.Fatal("original edited")
	}
	if _, err = MigrateSnapshotFile(ctx, source, db); err == nil {
		t.Fatal("migration overwrote destination")
	}
	legacyDir := filepath.Join(dir, "legacy")
	if err = os.Mkdir(legacyDir, 0700); err != nil {
		t.Fatal(err)
	}
	export := filepath.Join(legacyDir, "snapshot.json")
	if err = ExportSnapshotFile(ctx, db, export); err != nil {
		t.Fatal(err)
	}
	if err = ExportSnapshotFile(ctx, db, export); err == nil {
		t.Fatal("reverse export overwrote destination")
	}
	loaded, err := New(legacyDir).Load()
	if err != nil || !reflect.DeepEqual(old, loaded) {
		t.Fatalf("existing JSON engine could not read reverse export: %v", err)
	}
}

func TestEvidenceMigrationChangedSourceCannotPublish(t *testing.T) {
	e := testEvidenceStore(t)
	ctx := context.Background()
	original := `{"version":1,"findings":[{"id":"confirmed","status":"affected"}],"sources":[]}`
	id, err := e.ImportSnapshot(ctx, strings.NewReader(original), 0)
	if err != nil {
		t.Fatal(err)
	}
	if err = e.VerifyAndPublish(ctx, id, strings.NewReader(strings.ReplaceAll(original, "affected", "unknown"))); err == nil {
		t.Fatal("changed original approved")
	}
	if _, found, err := e.Head(ctx); err != nil || found {
		t.Fatalf("changed source published %v %v", found, err)
	}
	if err = e.VerifyAndPublish(ctx, id, strings.NewReader(original)); err != nil {
		t.Fatal(err)
	}
}

package vuln

import (
	"bytes"
	"donghuang/internal/inventory"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestStreamingSnapshotPreservesJSONSchema(t *testing.T) {
	now := time.Now().UTC()
	score := 0.42
	cases := []Snapshot{
		Empty(), {},
		{Version: 1, Findings: []Finding{}, Sources: []Source{}, Coverage: []Coverage{}},
		{Version: 1, State: "partial", Started: now, Completed: now, InventoryTime: now, Kernel: &inventory.Kernel{SubjectKey: "host", Release: "fixture", BootAudit: &inventory.KernelBootAudit{Version: 1, State: "unknown", Exclusions: []string{"rescue"}}}, CollectionStatus: map[string]string{"processes": "complete"}, AssetEvidence: map[string]string{"app": "evidence"}, Warnings: []string{"保留 <原始> 记录 & 证据"}, Findings: []Finding{{ID: "one", Status: "removed", EPSS: &score, EvidenceIDs: []string{"e1", "e2"}, References: []Reference{{URL: "https://example.invalid/?a=1&b=2", Excerpt: "quoted \"text\"\n"}}, LastRemoval: &RemovalEvidence{CollectedAt: now, SubjectKey: "host", ProofID: "proof", Exclusions: []string{"unverified"}, PreviousEvidenceIDs: []string{"original"}}}, {ID: "two", Status: "affected", Conditions: []Condition{{Description: "preserve condition", Status: "unknown"}}, RuntimeObservations: []RuntimeObservation{{Process: "p", Version: "1", TargetKey: "target"}}}}, Sources: []Source{{ID: "source", State: "ready", Retrieved: now, Checked: now, SHA256: "digest"}}, Coverage: []Coverage{{ID: "coverage", State: "checked", EvidenceIDs: []string{"e"}, Facts: map[string]string{"original": "fact"}}}, Packages: 42, AICalls: 2, AIPending: 3},
	}
	for i, s := range cases {
		want, err := json.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		var b bytes.Buffer
		if err = WriteSnapshot(&b, s); err != nil {
			t.Fatal(err)
		}
		var expected, actual any
		if err = json.Unmarshal(want, &expected); err != nil {
			t.Fatal(err)
		}
		if err = json.Unmarshal(b.Bytes(), &actual); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(expected, actual) {
			t.Fatalf("case %d changed schema", i)
		}
		if len(want) != b.Len() {
			t.Fatalf("case %d compact size changed: %d to %d", i, len(want), b.Len())
		}
	}
}

func TestStreamingSnapshotFailureKeepsPreviousBytes(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "snapshot.json")
	original := []byte(`{"version":1,"state":"ready","findings":[],"sources":[],"warnings":[]}`)
	if err := os.WriteFile(path, original, 0600); err != nil {
		t.Fatal(err)
	}
	bad := math.NaN()
	for _, c := range []struct {
		s     Snapshot
		limit int64
	}{{Snapshot{Version: 1, Findings: []Finding{{Summary: strings.Repeat("large", 200)}}}, 64}, {Snapshot{Version: 1, Findings: []Finding{{EPSS: &bad}}}, maxSnapshotBytes}} {
		if err := saveSnapshot(path, c.s, c.limit); err == nil {
			t.Fatal("expected bounded/invalid-value failure")
		}
		b, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(b, original) {
			t.Fatal("failure overwrote prior snapshot", err)
		}
		files, err := os.ReadDir(dir)
		if err != nil || len(files) != 1 {
			t.Fatal("temporary failed snapshot leaked", err)
		}
	}
}

func TestStreamingRunningSnapshotStillRestoresAsInterrupted(t *testing.T) {
	e := New(t.TempDir())
	defer e.Close()
	s := Snapshot{Version: 1, State: "running", Findings: []Finding{{ID: "old-risk", Status: "affected"}}, Completed: time.Now().UTC().Add(-time.Hour), Started: time.Now().UTC()}
	if err := e.Save(s); err != nil {
		t.Fatal(err)
	}
	got, err := e.Load()
	if err != nil || got.State != "interrupted" || len(got.Findings) != 1 || got.Findings[0].Status != "affected" || !got.Completed.Equal(s.Completed) {
		t.Fatalf("lost recovery history: %+v %v", got, err)
	}
}

func TestLazyHistoricalBindingDoesNotMutateOriginal(t *testing.T) {
	a := inventory.Asset{ID: "asset", Protocol: "tcp", Port: 8080, Processes: []inventory.Process{{PID: 1, Executable: "/app", StartTicks: "100", RuntimeState: "current"}}}
	s := inventory.Snapshot{Assets: []inventory.Asset{a}}
	previous := Snapshot{AssetEvidence: map[string]string{"asset": inventory.EvidenceHash(a)}, Findings: []Finding{{ID: "old", AssetIDs: []string{"asset"}}}}
	result := BindPreviousTargets(previous, s)
	if len(previous.Findings[0].RuntimeTargetKeys) != 0 || previous.Findings[0].RuntimeScopeUnknown {
		t.Fatal("binding mutated published history")
	}
	if len(result.Findings[0].RuntimeTargetKeys) == 0 {
		t.Fatal("legacy binding was skipped")
	}
	before := &result.Findings[0]
	unchanged := BindPreviousTargets(result, s)
	if &unchanged.Findings[0] != before {
		t.Fatal("already bound immutable history was needlessly copied")
	}
}

func TestSnapshotStreamingFieldContract(t *testing.T) {
	typ := reflect.TypeOf(Snapshot{})
	for name, tag := range map[string]string{"Findings": "findings", "Sources": "sources", "Coverage": "coverage,omitempty"} {
		field, ok := typ.FieldByName(name)
		if !ok || field.Tag.Get("json") != tag {
			t.Fatalf("streamed field %s changed schema", name)
		}
	}
	marshaler := reflect.TypeOf((*json.Marshaler)(nil)).Elem()
	if typ.Implements(marshaler) || reflect.PointerTo(typ).Implements(marshaler) {
		t.Fatal("custom Snapshot marshaling requires updating the streaming codec")
	}
}

func TestHistoryReadFailureBlocksWritesUntilValidRecovery(t *testing.T) {
	for _, kind := range []string{"truncated", "oversized"} {
		t.Run(kind, func(t *testing.T) {
			e := New(t.TempDir())
			defer e.Close()
			path := filepath.Join(e.Dir, "snapshot.json")
			f, err := os.Create(path)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = f.WriteString(`{"version":1,"findings":[`); err != nil {
				t.Fatal(err)
			}
			if kind == "oversized" {
				if err = f.Truncate(maxSnapshotBytes + 1); err != nil {
					t.Fatal(err)
				}
			}
			if err = f.Close(); err != nil {
				t.Fatal(err)
			}
			before, err := fileHash(path)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = e.Load(); err == nil {
				t.Fatal("bad history was accepted")
			}
			if err = e.Save(Empty()); err == nil {
				t.Fatal("unreadable history was overwritten")
			}
			after, err := fileHash(path)
			if err != nil || after != before {
				t.Fatal("original history bytes changed", err)
			}
			if err = os.WriteFile(path, []byte(`{"version":1,"state":"ready","findings":[{"id":"recovered-risk","status":"affected"}]}`), 0600); err != nil {
				t.Fatal(err)
			}
			s, err := e.Load()
			if err != nil || len(s.Findings) != 1 {
				t.Fatal("valid recovery rejected", err)
			}
			if err = e.Save(s); err != nil {
				t.Fatal("valid history recovery did not release write guard", err)
			}
		})
	}
}

func TestStreamingFrozenNativeSnapshotRoundTrip(t *testing.T) {
	path := os.Getenv("DONGHUANG_TEST_SNAPSHOT_NATIVE_FILE")
	if path == "" {
		t.Skip("explicit native snapshot replay only")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var s Snapshot
	if err = json.Unmarshal(b, &s); err != nil {
		t.Fatal(err)
	}
	compact, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	e := New(t.TempDir())
	defer e.Close()
	if err = e.Save(s); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(e.Dir, "snapshot.json"))
	if err != nil || info.Size() != int64(len(compact)) {
		t.Fatal("compact size changed", err)
	}
	var result Snapshot
	f, err := os.Open(filepath.Join(e.Dir, "snapshot.json"))
	if err != nil {
		t.Fatal(err)
	}
	err = json.NewDecoder(f).Decode(&result)
	f.Close()
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(s, result) {
		t.Fatal("native snapshot round trip altered findings or evidence")
	}
	t.Logf("native replay preserved %d findings; compact bytes=%d; storage limit=%d", len(s.Findings), len(compact), maxSnapshotBytes)
}

package hostagent

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"donghuang/internal/inventory"
	"donghuang/internal/vuln"
)

type digestCustom struct{ Value string }

func (digestCustom) MarshalJSON() ([]byte, error) { return []byte(`"hidden"`), nil }

type digestRecursive struct{ Next *digestRecursive }

func mustReadDigest(t *testing.T, value any, canonical bool) string {
	t.Helper()
	digest, err := readModelDigest(value, canonical)
	if err != nil || len(digest) != 64 {
		t.Fatal(digest, err)
	}
	return digest
}

func TestReadModelDigestsSeparateExactAndPersistentEquivalence(t *testing.T) {
	type record struct {
		At    time.Time         `json:"at"`
		Items []string          `json:"items,omitempty"`
		Facts map[string]string `json:"facts,omitempty"`
	}
	at := time.Date(2026, 11, 16, 8, 9, 10, 123, time.UTC)
	a := record{At: at}
	b := record{At: at.In(time.FixedZone("same instant", 8*60*60)), Items: []string{}, Facts: map[string]string{}}
	if mustReadDigest(t, a, false) == mustReadDigest(t, b, false) {
		t.Fatal("exact cache key ignored JSON timezone/nil differences")
	}
	if mustReadDigest(t, a, true) != mustReadDigest(t, b, true) {
		t.Fatal("persistent basis did not normalize time and empty collections")
	}
	b.At = b.At.Add(time.Nanosecond)
	if mustReadDigest(t, a, true) == mustReadDigest(t, b, true) {
		t.Fatal("persistent basis discarded a real time difference")
	}
	if mustReadDigest(t, []string{"first", "second"}, true) == mustReadDigest(t, []string{"second", "first"}, true) {
		t.Fatal("canonical digest reordered a sequence")
	}
	first := map[string]string{"b": "2", "a": "1"}
	second := map[string]string{}
	second["a"], second["b"] = "1", "2"
	for _, canonical := range []bool{false, true} {
		if mustReadDigest(t, first, canonical) != mustReadDigest(t, second, canonical) {
			t.Fatal("map iteration affected digest")
		}
	}
	if mustReadDigest(t, struct {
		X int `json:"x,string"`
	}{7}, false) == mustReadDigest(t, struct {
		X int `json:"x"`
	}{7}, false) {
		t.Fatal("schema encoding lost a transport-affecting JSON tag")
	}
}

func TestReadModelDigestValidatesEveryDeclaredField(t *testing.T) {
	duplicateJSON := reflect.StructOf([]reflect.StructField{
		{Name: "A", Type: reflect.TypeOf(""), Tag: `json:"same"`},
		{Name: "B", Type: reflect.TypeOf(""), Tag: `json:"same"`},
	})
	bad := []any{
		struct{ Value any }{},
		struct {
			Value string `json:"-"`
		}{},
		struct{ private string }{},
		reflect.New(duplicateJSON).Elem().Interface(),
		struct{ Values []digestCustom }{}, // validate even empty collections
		struct{ Object *digestCustom }{},  // validate even nil pointers
		digestRecursive{}, map[int]string{}, make(chan int), func() {},
		json.RawMessage(`{"value":1}`),
		struct{ Value float64 }{math.NaN()},
		struct{ Value string }{string([]byte{0xff})},
	}
	for i, value := range bad {
		for _, canonical := range []bool{false, true} {
			if digest, err := readModelDigest(value, canonical); err == nil || digest != "" {
				t.Fatalf("case %d silently accepted an unregistered value", i)
			}
		}
	}
	// These are the real production projection roots. Future unsupported fields
	// or hidden/custom encoders make this check fail even on a zero-value input.
	for _, value := range []any{[]vuln.Finding{}, []vuln.Coverage{}, vuln.GroupInventory{}, vuln.GroupRuntimeInput{}} {
		if err := validateReadModelDigestType(reflect.TypeOf(value)); err != nil {
			t.Fatal(err)
		}
	}
}

func TestReadModelCanonicalDigestSurvivesRealJSONPersistence(t *testing.T) {
	type persisted struct {
		Findings []vuln.Finding
		Proofs   []vuln.Coverage
		Core     vuln.GroupInventory
		Runtime  vuln.GroupRuntimeInput
	}
	now := time.Now() // includes monotonic clock; disk JSON deliberately cannot
	input := persisted{
		Findings: []vuln.Finding{{ID: "fixture", Status: "affected", FirstSeen: now, LastSeen: now,
			DirectAssetIDs: []string{}, References: []vuln.Reference{{URL: "https://example.invalid/advisory", Retrieved: now}}}},
		Proofs:  []vuln.Coverage{{State: "unknown", CollectedAt: now, Facts: map[string]string{"z": "last", "a": "first"}}},
		Core:    vuln.GroupInventory{Packages: []inventory.Package{{Name: "fixture-package", Version: "1.0"}}, Assets: []vuln.GroupAsset{}},
		Runtime: vuln.GroupRuntimeInput{CollectedAt: now, RuntimeHostKey: "fixture-host", Components: []vuln.GroupRuntimeComponent{}},
	}
	before := mustReadDigest(t, input, true)
	encoded, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "input.json")
	if err := os.WriteFile(path, encoded, 0600); err != nil {
		t.Fatal(err)
	}
	loadedBytes, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var loaded persisted
	if err := json.Unmarshal(loadedBytes, &loaded); err != nil {
		t.Fatal(err)
	}
	if before != mustReadDigest(t, loaded, true) {
		t.Fatal("persisted identical facts no longer match their basis")
	}
	after, _ := json.Marshal(input)
	if !bytes.Equal(encoded, after) {
		t.Fatal("hashing mutated the original input")
	}
	loaded.Runtime.RuntimeHostKey = "different-host"
	if before == mustReadDigest(t, loaded, true) {
		t.Fatal("host identity disappeared from persistent basis")
	}
}

type digestChunkProbe struct{ total, largest int }

func (p *digestChunkProbe) Write(value []byte) (int, error) {
	p.total += len(value)
	p.largest = max(p.largest, len(value))
	if len(value) > 256<<10 {
		return 0, errors.New("digest encoded an unbounded object in one write")
	}
	return len(value), nil
}

type digestBrokenWriter struct{}

func (digestBrokenWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

type digestShortWriter struct{}

func (digestShortWriter) Write([]byte) (int, error) { return 0, nil }

func TestReadModelDigestStreamsLargeFindingArrays(t *testing.T) {
	rows := make([]vuln.Finding, 600)
	text := strings.Repeat("payload", 10<<10)
	for i := range rows {
		rows[i] = vuln.Finding{ID: "synthetic", Summary: text}
	}
	for _, canonical := range []bool{false, true} {
		writer := &digestChunkProbe{}
		if err := writeReadModelDigestValue(writer, rows, canonical); err != nil {
			t.Fatal(err)
		}
		if writer.total < 40<<20 || writer.largest > 256<<10 {
			t.Fatal("large array was not streamed", writer)
		}
	}
	if err := writeReadModelDigestValue(digestBrokenWriter{}, rows, false); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatal("writer failure was swallowed", err)
	}
	if err := writeReadModelDigestValue(digestShortWriter{}, rows, false); !errors.Is(err, io.ErrShortWrite) {
		t.Fatal("partial digest write was accepted", err)
	}
}

func TestReadModelDigestConcurrentCallsShareOnlySchema(t *testing.T) {
	input := []vuln.Finding{{ID: "fixture", Status: "affected", AssetIDs: []string{"one", "two"}}}
	want := mustReadDigest(t, input, true)
	var workers sync.WaitGroup
	for i := 0; i < 12; i++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			got, err := readModelCanonicalDigest(input)
			if err != nil || got != want {
				t.Errorf("concurrent digest changed: %v", err)
			}
		}()
	}
	workers.Wait()
}

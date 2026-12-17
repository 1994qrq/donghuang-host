package hostagent

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"donghuang/internal/inventory"
	"donghuang/internal/vuln"
)

type digestScalarMatrix struct {
	Bool    bool
	String  string `json:"text,<>&"`
	Int     int
	Int8    int8
	Int16   int16
	Int32   int32
	Int64   int64
	Uint    uint
	Uint8   uint8
	Uint16  uint16
	Uint32  uint32
	Uint64  uint64
	Float32 float32
	Float64 float64
	At      time.Time
	Pointer *string
	List    []string `json:"list,omitempty"`
	Array   [2]string
	Map     map[string][]string
}

func digestOracleCases() []any {
	control := "\x00\b\f\n\r\t\x1f\\\"/<>&\u2028\u2029中文🙂"
	stamp := time.Date(2026, 11, 16, 12, 3, 4, 5, time.FixedZone("fixture", 8*3600))
	rich := digestScalarMatrix{true, control, -1, math.MinInt8, math.MinInt16, math.MinInt32, math.MinInt64,
		1, math.MaxUint8, math.MaxUint16, math.MaxUint32, math.MaxUint64, math.SmallestNonzeroFloat32,
		math.Copysign(0, -1), stamp, &control, []string{control, ""}, [2]string{"b", "a"},
		map[string][]string{"z": nil, "a": {}, control: {"value"}}}
	badTag := reflect.StructOf([]reflect.StructField{{Name: "Field", Type: reflect.TypeOf(0), Tag: `json:"\xff"`}})
	duplicate := reflect.StructOf([]reflect.StructField{
		{Name: "A", Type: reflect.TypeOf(""), Tag: `json:"same"`},
		{Name: "B", Type: reflect.TypeOf(""), Tag: `json:"same"`},
	})
	return []any{nil, true, false, "", control, digestScalarMatrix{}, rich, &rich, (*digestScalarMatrix)(nil),
		[]digestScalarMatrix(nil), []digestScalarMatrix{}, []digestScalarMatrix{rich, {}},
		map[string]string(nil), map[string]string{}, map[string]string{"z": "2", "a": "1"},
		[2]int{2, 1}, time.Time{}, time.Now(), stamp, stamp.UTC(), math.MaxFloat64,
		math.NaN(), math.Inf(1), math.Inf(-1), string([]byte{0xff}), map[string]int{string([]byte{0xff}): 1},
		time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC),
		reflect.New(badTag).Elem().Interface(), reflect.Zero(reflect.SliceOf(badTag)).Interface(),
		reflect.MakeSlice(reflect.SliceOf(badTag), 0, 0).Interface(), reflect.Zero(reflect.PointerTo(badTag)).Interface(),
		reflect.New(duplicate).Elem().Interface(), digestCustom{}, []digestCustom{}, (*digestCustom)(nil),
		digestRecursive{}, map[int]string{}, make(chan int), func() {}, struct{ Value any }{},
		struct{ private string }{}, struct {
			Value string `json:"-"`
		}{},
		[]vuln.Finding{{ID: "fixture", Status: "affected", References: []vuln.Reference{{URL: "https://example.invalid/a", Retrieved: stamp}}}},
		[]vuln.Coverage{{State: "unknown", CollectedAt: stamp, Facts: map[string]string{"z": "2", "a": "1"}}},
		vuln.GroupInventory{Packages: []inventory.Package{{Name: "fixture", Version: "1"}}}, vuln.GroupRuntimeInput{},
	}
}

func equalDigestErrors(a, b error) bool {
	return a == nil && b == nil || a != nil && b != nil && a.Error() == b.Error()
}

func TestDigestOptimizationMatchesFrozenV38BytesAndHashes(t *testing.T) {
	for i, value := range digestOracleCases() {
		for _, canonical := range []bool{false, true} {
			t.Run(fmt.Sprintf("case_%d/canonical_%t", i, canonical), func(t *testing.T) {
				var want, got bytes.Buffer
				oldErr := writeV38ReadModelDigestValue(&want, value, canonical)
				newErr := writeReadModelDigestValue(&got, value, canonical)
				if !equalDigestErrors(oldErr, newErr) || !bytes.Equal(want.Bytes(), got.Bytes()) {
					t.Fatalf("byte stream or error changed: old=%v new=%v", oldErr, newErr)
				}
				oldHash, oldErr := v38ReadModelDigest(value, canonical)
				newHash, newErr := readModelDigest(value, canonical)
				if !equalDigestErrors(oldErr, newErr) || oldHash != newHash {
					t.Fatalf("digest protocol changed: old=%q/%v new=%q/%v", oldHash, oldErr, newHash, newErr)
				}
				if newErr != nil && newHash != "" {
					t.Fatal("partial digest escaped after an encoding failure")
				}
				if newErr == nil {
					var buffered bytes.Buffer
					if err := writeReadModelDigestHashInput(&buffered, value, canonical); err != nil {
						t.Fatal(err)
					}
					header := "donghuang-read-exact/v1\n"
					if canonical {
						header = "donghuang-read-basis/v1\n"
					}
					if string(buffered.Bytes()) != header+want.String() {
						t.Fatal("buffering changed header or payload bytes")
					}
				}
			})
		}
	}
}

func TestDigestOptimizationFlushFailuresAndGenericOrdering(t *testing.T) {
	for _, value := range []any{"small", strings.Repeat("long", 4096)} {
		if err := writeReadModelDigestHashInput(digestBrokenWriter{}, value, false); !errors.Is(err, io.ErrClosedPipe) {
			t.Fatal("buffer write or final flush swallowed its error", err)
		}
		if err := writeReadModelDigestHashInput(digestShortWriter{}, value, false); !errors.Is(err, io.ErrShortWrite) {
			t.Fatal("buffer write or final flush swallowed short write", err)
		}
	}
	var output, want bytes.Buffer
	for _, value := range []any{"first", struct{ Second int }{2}} {
		if err := writeReadModelDigestValue(&output, value, false); err != nil {
			t.Fatal(err)
		}
		if err := writeV38ReadModelDigestValue(&want, value, false); err != nil {
			t.Fatal(err)
		}
		output.WriteString("separator")
		want.WriteString("separator")
	}
	if !bytes.Equal(output.Bytes(), want.Bytes()) {
		t.Fatal("generic writer reordered pending bytes")
	}
}

func TestDigestFieldMetadataBoundedFallbackAndInvalidNames(t *testing.T) {
	fields := []reflect.StructField{{Name: "A", Type: reflect.TypeOf(0), Tag: `json:"a"`}}
	one := reflect.StructOf(fields)
	fields[0].Name, fields[0].Tag = "B", `json:"b"`
	two := reflect.StructOf(fields)
	for _, limits := range []struct{ types, fields, bytes int }{{1, 10, 100}, {10, 1, 100}, {10, 10, 3}} {
		cache := digestFieldCache{maxTypes: limits.types, maxFields: limits.fields, maxBytes: limits.bytes}
		entry, ok := cache.fields(one)
		if !ok || string(entry.names[0]) != `"a"` {
			t.Fatal("first type failed admission")
		}
		if _, ok := cache.fields(two); ok {
			t.Fatal("cache exceeded admission budget")
		}
		if cached, ok := cache.fields(one); !ok || cached != entry {
			t.Fatal("budget exhaustion evicted an admitted immutable entry")
		}
		if cache.types > limits.types || cache.count > limits.fields || cache.bytes > limits.bytes {
			t.Fatal("cache accounting exceeded budget")
		}
	}
	cache := digestFieldCache{maxTypes: 4, maxFields: 4, maxBytes: 32}
	invalid := reflect.StructOf([]reflect.StructField{{Name: "Bad", Type: reflect.TypeOf(0), Tag: `json:"\xff"`}})
	if utf8.ValidString(invalid.Field(0).Tag.Get("json")) {
		t.Fatal("invalid-name fixture is invalid")
	}
	if _, ok := cache.fields(invalid); ok || cache.types != 0 {
		t.Fatal("invalid UTF8 name was cached")
	}
	oversized := reflect.StructOf([]reflect.StructField{{Name: "Large", Type: reflect.TypeOf(0), Tag: reflect.StructTag(`json:"` + strings.Repeat("x", 64) + `"`)}})
	if _, ok := cache.fields(oversized); ok || cache.types != 0 {
		t.Fatal("oversized encoded metadata was retained")
	}
	// Warm the production fixture types before exhausting only the metadata
	// cache. No mutex/cache is swapped while concurrent readers may exist.
	for _, root := range digestProductionRoots() {
		walkDigestStructTypes(reflect.TypeOf(root), map[reflect.Type]bool{}, func(typ reflect.Type) { _, _ = readModelDigestFields.fields(typ) })
	}
	for i := 0; i <= digestFieldTypeLimit; i++ {
		typ := reflect.StructOf([]reflect.StructField{{Name: "Extra", Type: reflect.TypeOf(0), Tag: reflect.StructTag(fmt.Sprintf(`json:"budget_fixture_%d"`, i))}})
		_, _ = readModelDigestFields.fields(typ)
	}
	fallback := reflect.StructOf([]reflect.StructField{{Name: "Fallback", Type: reflect.TypeOf(0), Tag: `json:"uncached_budget_fallback"`}})
	if _, ok := readModelDigestFields.fields(fallback); ok {
		t.Fatal("production cache did not fall back at its bound")
	}
	for _, typ := range []reflect.Type{fallback, oversized, invalid} {
		value := reflect.New(typ).Elem()
		var old, got bytes.Buffer
		wantErr := writeV38ReadModelDigestValue(&old, value.Interface(), false)
		gotErr := writeReadModelDigestValue(&got, value.Interface(), false)
		if !equalDigestErrors(wantErr, gotErr) || !bytes.Equal(old.Bytes(), got.Bytes()) {
			t.Fatal("fallback changed bytes or errors")
		}
	}
}

func TestDigestFieldMetadataConcurrentImmutableAndValueIndependent(t *testing.T) {
	cache := digestFieldCache{maxTypes: 4, maxFields: 100, maxBytes: 4096}
	typ := reflect.TypeOf(digestScalarMatrix{})
	entry, ok := cache.fields(typ)
	if !ok {
		t.Fatal("metadata not admitted")
	}
	before := make([]string, len(entry.names))
	for i := range entry.names {
		before[i] = string(entry.names[i])
	}
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(index int) {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				x, ok := cache.fields(typ)
				if !ok || x != entry {
					t.Error("concurrent metadata identity changed")
					return
				}
				value := digestScalarMatrix{String: fmt.Sprintf("private-host-value-%d-%d", index, j)}
				old, oldErr := v38ReadModelExactDigest(value)
				got, gotErr := readModelExactDigest(value)
				if oldErr != nil || gotErr != nil || old != got {
					t.Error("concurrent digest drift")
				}
			}
		}(i)
	}
	wg.Wait()
	for i, name := range entry.names {
		if string(name) != before[i] || bytes.Contains(name, []byte("private-host-value")) {
			t.Fatal("metadata mutated or retained business values")
		}
	}
	if cache.types != 1 || cache.count != typ.NumField() {
		t.Fatal("concurrent miss admitted duplicate metadata")
	}
}

func digestBenchmarkFindings() []vuln.Finding {
	rows := make([]vuln.Finding, 256)
	for i := range rows {
		rows[i] = vuln.Finding{ID: fmt.Sprintf("synthetic-%d", i), Status: "unknown", Summary: strings.Repeat("shared advisory text ", 16),
			AssetIDs: []string{"fixture-service"}, References: []vuln.Reference{{URL: "https://example.invalid/advisory"}}}
	}
	return rows
}

func TestDigestOptimizationReducesSyntheticAllocation(t *testing.T) {
	rows := digestBenchmarkFindings()
	want, err := v38ReadModelCanonicalDigest(rows)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := readModelCanonicalDigest(rows); err != nil || got != want {
		t.Fatal("warm digest differs", err)
	}
	old := testing.AllocsPerRun(3, func() { _, _ = v38ReadModelCanonicalDigest(rows) })
	current := testing.AllocsPerRun(3, func() { _, _ = readModelCanonicalDigest(rows) })
	if current >= old {
		t.Fatalf("bounded optimization did not reduce synthetic allocations: %.0f >= %.0f", current, old)
	}
	t.Logf("synthetic allocations/run: frozen-v38=%.0f optimized=%.0f; not production live heap", old, current)
}

func BenchmarkReadModelDigestV39(b *testing.B) {
	rows := digestBenchmarkFindings()
	for _, old := range []bool{true, false} {
		b.Run(fmt.Sprintf("frozen_v38_%t", old), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				var err error
				if old {
					_, err = v38ReadModelCanonicalDigest(rows)
				} else {
					_, err = readModelCanonicalDigest(rows)
				}
				if err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// This test-only helper is used by the isolated native large-fixture probe. It
// exports only the two hashes and never serializes snapshot values into logs.
func v39OracleHashes(value any, canonical bool) (string, error, string, error) {
	old, oldErr := v38ReadModelDigest(value, canonical)
	got, newErr := readModelDigest(value, canonical)
	return old, oldErr, got, newErr
}

func digestProductionRoots() []any {
	return []any{
		[]vuln.Finding{}, []vuln.Coverage{}, vuln.GroupInventory{}, vuln.GroupRuntimeInput{},
		struct {
			Host       string
			Components []vuln.GroupRuntimeComponent
		}{},
		struct {
			Rules, Core, Runtime, Proof string
			Completed, Collected        time.Time
			Fresh                       bool
			Assets                      []correlationAssetBind
		}{},
		struct {
			Alert  Alert
			Review AlertReview
		}{},
	}
}

func walkDigestStructTypes(typ reflect.Type, seen map[reflect.Type]bool, visit func(reflect.Type)) {
	if seen[typ] || typ == reflect.TypeOf(time.Time{}) {
		return
	}
	seen[typ] = true
	switch typ.Kind() {
	case reflect.Array, reflect.Slice, reflect.Pointer, reflect.Map:
		walkDigestStructTypes(typ.Elem(), seen, visit)
	case reflect.Struct:
		visit(typ)
		for i := 0; i < typ.NumField(); i++ {
			walkDigestStructTypes(typ.Field(i).Type, seen, visit)
		}
	}
}

func TestDigestFieldMetadataAdmitsProductionRootsWithinBudget(t *testing.T) {
	cache := digestFieldCache{maxTypes: digestFieldTypeLimit, maxFields: digestFieldCountLimit, maxBytes: digestFieldByteLimit}
	seen := map[reflect.Type]bool{}
	for _, root := range digestProductionRoots() {
		typ := reflect.TypeOf(root)
		if err := validateReadModelDigestType(typ); err != nil {
			t.Fatal(err)
		}
		walkDigestStructTypes(typ, seen, func(fieldType reflect.Type) {
			if _, ok := cache.fields(fieldType); !ok {
				t.Errorf("production struct %v exceeds metadata budget", fieldType)
			}
		})
	}
	t.Logf("production roots metadata: types=%d fields=%d encoded_name_bytes=%d (excludes slice/map overhead)", cache.types, cache.count, cache.bytes)
}

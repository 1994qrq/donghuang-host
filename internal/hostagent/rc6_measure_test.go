package hostagent

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"
)

// Explicit read-only lab meter. Framed file bytes remain in memory; only size,
// hashes, compression timing and top-level field names are reported. Not a
// simulated product scan and never enabled by the production binary.
func TestRC6ReadOnlyFileMeasurements(t *testing.T) {
	if os.Getenv("DH_RC6_MEASURE_STDIN") != "1" {
		t.Skip("explicit lab stdin meter")
	}
	r := bufio.NewReader(os.Stdin)
	var results []map[string]any
	var priorInventory map[string]any
	var priorAutonomy map[string]any
	for {
		line, err := r.ReadBytes('\n')
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		var header struct {
			Name  string `json:"name"`
			Bytes int    `json:"bytes"`
			At    string `json:"at"`
		}
		if err := json.Unmarshal(line, &header); err != nil {
			t.Fatal(err)
		}
		if header.Bytes < 1 || header.Bytes > 32<<20 {
			t.Fatal("bounded input required")
		}
		raw := make([]byte, header.Bytes)
		if _, err := io.ReadFull(r, raw); err != nil {
			t.Fatal(err)
		}
		if !json.Valid(raw) {
			t.Fatal("invalid JSON")
		}
		sum := sha256.Sum256(raw)
		result := map[string]any{"name": header.Name, "at": header.At, "logical_bytes": len(raw), "sha256": hex.EncodeToString(sum[:]), "platform": "local Go test meter; timing is not production CPU time"}
		if strings.HasPrefix(header.Name, "inventory") {
			digest, err := inventoryPersistenceDigest(raw)
			if err != nil {
				t.Fatal(err)
			}
			result["inventory_persistence_digest"] = hex.EncodeToString(digest[:])
			var next map[string]any
			d := json.NewDecoder(bytes.NewReader(raw))
			d.UseNumber()
			if err := d.Decode(&next); err != nil {
				t.Fatal(err)
			}
			if priorInventory != nil {
				changed := []string{}
				for key, value := range next {
					if !reflect.DeepEqual(value, priorInventory[key]) {
						changed = append(changed, key)
					}
				}
				sort.Strings(changed)
				result["changed_top_fields"] = changed
			}
			priorInventory = next
		}
		{
			levels := map[int]any{}
			for _, level := range []int{1, 3, 4, 6} {
				var out bytes.Buffer
				z, err := gzip.NewWriterLevel(&out, level)
				if err != nil {
					t.Fatal(err)
				}
				if _, err = z.Write(raw); err != nil {
					t.Fatal(err)
				}
				if err = z.Close(); err != nil {
					t.Fatal(err)
				}
				times := make([]float64, 7)
				for i := range times {
					start := time.Now()
					z, _ := gzip.NewWriterLevel(io.Discard, level)
					_, err := z.Write(raw)
					if err != nil {
						t.Fatal(err)
					}
					if err = z.Close(); err != nil {
						t.Fatal(err)
					}
					times[i] = float64(time.Since(start).Nanoseconds()) / 1e6
				}
				sort.Float64s(times)
				levels[level] = map[string]any{"persisted_bytes": out.Len(), "ratio": float64(len(raw)) / float64(out.Len()), "median_ms": times[3], "p95_ms": times[6]}
			}
			result["levels"] = levels
		}

		if strings.HasPrefix(header.Name, "autonomy") {
			var fields map[string]json.RawMessage
			if err := json.Unmarshal(raw, &fields); err != nil {
				t.Fatal(err)
			}
			sizes := map[string]int{}
			counts := map[string]int{}
			var next map[string]any
			d := json.NewDecoder(bytes.NewReader(raw))
			d.UseNumber()
			if err := d.Decode(&next); err != nil {
				t.Fatal(err)
			}
			for key, value := range fields {
				sizes[key] = len(value)
			}
			for key, value := range next {
				switch v := value.(type) {
				case []any:
					counts[key] = len(v)
				case map[string]any:
					counts[key] = len(v)
				}
			}
			result["field_bytes"], result["field_counts"] = sizes, counts
			if priorAutonomy != nil {
				changed := []string{}
				for key, value := range next {
					if !reflect.DeepEqual(value, priorAutonomy[key]) {
						changed = append(changed, key)
					}
				}
				sort.Strings(changed)
				result["changed_top_fields"] = changed
			}
			priorAutonomy = next
		}
		results = append(results, result)
	}
	b, err := json.Marshal(results)
	if err != nil {
		t.Fatal(err)
	}
	t.Log("MEASUREMENT_JSON " + string(b))
}

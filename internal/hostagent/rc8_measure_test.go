package hostagent

import (
	"bufio"
	"bytes"
	"donghuang/internal/storage"
	"encoding/json"
	"io"
	"os"
	"testing"
)

// Explicit read-only lab profiler. Raw production frames remain in memory;
// only numeric receipts are emitted, never snapshots, IDs or message content.
func TestRC8ReadOnlyAutonomyDeltaProfile(t *testing.T) {
	if os.Getenv("DH_RC8_PROFILE_STDIN") != "1" {
		t.Skip("explicit read-only stdin profiler")
	}
	r := bufio.NewReader(os.Stdin)
	var previous []byte
	var samples, lines, fallbacks, encodedTotal, patchTotal, maxLine, maxPatch, mainBytes int
	var chatLogical, chatEncoded int
	var observed []map[string]int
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
		}
		if err = json.Unmarshal(line, &header); err != nil || header.Bytes < 1 || header.Bytes > 16<<20 {
			t.Fatal("invalid frame")
		}
		raw := make([]byte, header.Bytes)
		if _, err = io.ReadFull(r, raw); err != nil {
			t.Fatal(err)
		}
		if header.Name == "conversations" {
			var encoded bytes.Buffer
			if err = storage.WriteStateGzip(&encoded, raw); err != nil {
				t.Fatal(err)
			}
			chatLogical, chatEncoded = len(raw), encoded.Len()
			continue
		}
		if header.Name != "autonomy" {
			t.Fatal("unknown frame")
		}
		var next autonomyStore
		if err = json.Unmarshal(raw, &next); err != nil {
			t.Fatal(err)
		}
		if previous != nil {
			next.CursorPredecessorSHA = stateJSONSHA(previous)
		}
		canonical, err := json.Marshal(next)
		if err != nil {
			t.Fatal(err)
		}
		var full bytes.Buffer
		if err = storage.WriteStateGzip(&full, canonical); err != nil {
			t.Fatal(err)
		}
		mainBytes = max(mainBytes, full.Len())
		samples++
		if previous != nil {
			oldJSON, _ := decodeAutonomyJSON(previous)
			newJSON, _ := decodeAutonomyJSON(canonical)
			patch, err := json.Marshal(diffAutonomyJSON(oldJSON, newJSON))
			if err != nil {
				t.Fatal(err)
			}
			var compressed bytes.Buffer
			if err = storage.WriteStateGzip(&compressed, patch); err != nil {
				t.Fatal(err)
			}
			record := autonomyDeltaRecord{Version: 1, Kind: "delta", Base: stateJSONSHA(previous), Sequence: uint64(samples - 1), Patch: compressed.Bytes(), StateSHA: stateJSONSHA(canonical)}
			if _, err = replayAutonomyDelta(previous, record); err != nil {
				t.Fatal(err)
			}
			encoded, err := encodeAutonomyDelta(record)
			if err != nil {
				fallbacks++
			} else {
				lines++
				encodedTotal += len(encoded)
				patchTotal += len(patch)
				maxLine = max(maxLine, len(encoded))
				maxPatch = max(maxPatch, len(patch))
			}
			observed = append(observed, map[string]int{"patch_logical_bytes": len(patch), "line_bytes": len(encoded), "full_gzip_bytes": full.Len()})
		}
		previous = canonical
	}
	out := map[string]any{"scope": "explicit local Go patch/replay of live read-only samples; sampling may miss intermediate writes; no production deployment", "raw_content_saved": false, "autonomy_samples": samples, "patch_lines": lines, "full_fallbacks": fallbacks, "line_bytes_total": encodedTotal, "line_bytes_max": maxLine, "patch_logical_bytes_total": patchTotal, "patch_logical_bytes_max": maxPatch, "full_gzip_bytes_max": mainBytes, "chat_logical_bytes": chatLogical, "chat_gzip_level3_bytes": chatEncoded, "sample_sizes": observed}
	b, _ := json.Marshal(out)
	t.Log("RC8_PROFILE_JSON " + string(b))
}

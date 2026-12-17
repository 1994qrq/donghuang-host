package inventory

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"
)

func nodeMarker(version, suffix string) string {
	return "\x00https://nodejs.org/download/release/v" + version + "/node-v" + version + suffix + ".tar.gz\x00"
}

func TestNodeVersionRequiresBothSelfConsistentReleaseMarkers(t *testing.T) {
	for _, tc := range []struct {
		name, text string
		want       error
	}{
		{"both", nodeMarker("22.16.0", "") + nodeMarker("22.16.0", "-headers"), nil},
		{"adjacent_c_strings", strings.TrimSuffix(nodeMarker("22.16.0", ""), "\x00") + nodeMarker("22.16.0", "-headers"), nil},
		{"non_boundary", strings.TrimPrefix(nodeMarker("22.16.0", ""), "\x00") + nodeMarker("22.16.0", "-headers"), errNodeReleaseMarkers},
		{"malformed_prefix_before_valid", "\x00https://nodejs.org/download/release/vinvalid\x00" + nodeMarker("22.16.0", "") + nodeMarker("22.16.0", "-headers"), nil},
		{"headers_only", nodeMarker("22.16.0", "-headers"), errNodeReleaseMarkers},
		{"source_only", nodeMarker("22.16.0", ""), errNodeReleaseMarkers},
		{"unrelated_versions", "\x00v22.16.0\x00OpenSSL 3.4.1\x00", errNodeReleaseMarkers},
		{"different_releases", nodeMarker("22.16.0", "") + nodeMarker("22.17.0", "-headers"), errRuntimeSymbolConflict},
		{"inconsistent_url", strings.Replace(nodeMarker("22.16.0", ""), "/node-v22.16.0", "/node-v22.17.0", 1), errRuntimeSymbolConflict},
		{"development", nodeMarker("22.16.0-pre", "") + nodeMarker("22.16.0-pre", "-headers"), errNodeDevelopmentVersion},
		{"custom_domain", strings.ReplaceAll(nodeMarker("22.16.0", "")+nodeMarker("22.16.0", "-headers"), "nodejs.org", "example.invalid"), errNodeReleaseMarkers},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := "\x7fELF" + tc.text
			sum, version, total, err := streamNodeVersion(context.Background(), strings.NewReader(data))
			if !errors.Is(err, tc.want) {
				t.Fatal(version, err, tc.want)
			}
			if err == nil {
				want := sha256.Sum256([]byte(data))
				if sum != hex.EncodeToString(want[:]) || version != "22.16.0" || total != int64(len(data)) {
					t.Fatal(sum, version, total)
				}
			}
		})
	}
}

func TestNodeReleaseMarkersSurviveEveryChunkBoundary(t *testing.T) {
	marker := nodeMarker("22.16.0", "-headers")
	for offset := 0; offset < len(marker); offset++ {
		data := "\x7fELF" + strings.Repeat("x", 64*1024-offset) + marker + nodeMarker("22.16.0", "")
		_, version, _, err := streamNodeVersion(context.Background(), strings.NewReader(data))
		if err != nil || version != "22.16.0" {
			t.Fatal(offset, version, err)
		}
	}
}

func TestNodeVersionParserHonorsCancellationAndELFHeader(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, n, err := streamNodeVersion(ctx, strings.NewReader("\x7fELF")); !errors.Is(err, context.Canceled) || n != 0 {
		t.Fatal(n, err)
	}
	if _, _, _, err := streamNodeVersion(context.Background(), strings.NewReader("text"+nodeMarker("22.16.0", "")+nodeMarker("22.16.0", "-headers"))); err == nil {
		t.Fatal("text was treated as a running ELF")
	}
}

func TestNodeVersionParserHandlesShortReadsAndDataWithEOF(t *testing.T) {
	data := "\x7fELF" + strings.TrimSuffix(nodeMarker("22.16.0", ""), "\x00") + nodeMarker("22.16.0", "-headers")
	for name, wrap := range map[string]func(io.Reader) io.Reader{"half": iotest.HalfReader, "one": iotest.OneByteReader, "dataEOF": iotest.DataErrReader} {
		sum, version, n, err := streamNodeVersion(context.Background(), wrap(strings.NewReader(data)))
		want := sha256.Sum256([]byte(data))
		if err != nil || version != "22.16.0" || n != int64(len(data)) || sum != hex.EncodeToString(want[:]) {
			t.Fatal(name, sum, version, n, err)
		}
	}
	for _, data := range []string{"", "x", "\x7fEL"} {
		if _, _, _, err := streamNodeVersion(context.Background(), strings.NewReader(data)); !errors.Is(err, errRuntimeELFInvalid) {
			t.Fatal("short header lost invalid-evidence state", err)
		}
	}
}

type runtimeZeroReader struct{}

func (runtimeZeroReader) Read(b []byte) (int, error) { clear(b); return len(b), nil }
func TestNodeVersionParserStopsAtFileBudget(t *testing.T) {
	reader := io.MultiReader(strings.NewReader("\x7fELF"+nodeMarker("22.16.0", "")+nodeMarker("22.16.0", "-headers")), io.LimitReader(runtimeZeroReader{}, 128<<20))
	sum, _, _, err := streamNodeVersion(context.Background(), reader)
	if !errors.Is(err, errRuntimeBinarySizeBudget) || sum != "" {
		t.Fatal("oversize file produced a successful fingerprint", sum, err)
	}
}

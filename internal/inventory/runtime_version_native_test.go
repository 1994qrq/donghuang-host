//go:build linux

package inventory

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
)

// Real fixture validation of passive extractors only. This is not yet a full
// collector/engine acceptance and does not execute the inspected executables.
func TestNativeM2CRuntimeVersionExtractors(t *testing.T) {
	if os.Getenv("DONGHUANG_TEST_M2C_FIXTURES") != "1" {
		t.Skip("requires prepared isolated runtime fixtures")
	}
	host, err := os.Hostname()
	if err != nil || host != "donghuang-alinux3-lab" {
		t.Fatal("wrong fixture host")
	}
	root := "/home/devuser/dh-m2c"
	if _, err := os.Stat(filepath.Join(root, "fixtures-ready.json")); err != nil {
		t.Fatal("fixtures are not complete", err)
	}
	for _, tc := range []struct {
		label, path, version string
		absent               bool
	}{
		{"python-shared-3.12.10", "stage-python-3.12.10-shared/opt/dh-m2c/python/current/lib/libpython3.12.so.1.0", "3.12.10", false},
		{"python-shared-3.12.11", "stage-python-3.12.11-shared/opt/dh-m2c/python/current/lib/libpython3.12.so.1.0", "3.12.11", false},
		{"python-static", "stage-python-3.12.11-static/opt/dh-m2c/python/current/bin/python3.12", "3.12.11", false},
		{"python-launcher", "stage-python-3.12.10-shared/opt/dh-m2c/python/current/bin/python3.12", "", true},
	} {
		t.Run(tc.label, func(t *testing.T) {
			file, err := os.Open(filepath.Join(root, tc.path))
			if err != nil {
				t.Fatal(err)
			}
			defer file.Close()
			before, err := file.Stat()
			if err != nil {
				t.Fatal(err)
			}
			value, err := readPythonELFVersion(file, before.Size())
			if tc.absent {
				if !errors.Is(err, errRuntimeSymbolAbsent) {
					t.Fatal("launcher was mistaken for a version-bearing core", value, err)
				}
				return
			}
			if err != nil || value.Version != tc.version || !value.Final {
				t.Fatal(value, err)
			}
			view, err := openRuntimeELF(file, before.Size())
			if err != nil {
				t.Fatal(err)
			}
			definitions, err := view.pythonDefinitions()
			if err != nil {
				t.Fatal(err)
			}
			if err := view.rejectVersionRelocations(definitions); err != nil {
				t.Fatal(err)
			}
			sectionCounts := map[uint32]uint64{}
			for _, section := range view.sections {
				if (section.typ == 4 || section.typ == 9 || section.typ == 19) && section.entsize > 0 {
					sectionCounts[section.typ] += section.size / section.entsize
				}
			}
			t.Logf("fixture=%s relocation_entries_by_type=%v decoded_positions=%d budget_margin=%d", tc.label, sectionCounts, view.relocations, 262144-view.relocations)
			h := sha256.New()
			if _, err := io.Copy(h, file); err != nil {
				t.Fatal(err)
			}
			after, err := file.Stat()
			if err != nil || !sameRuntimeFile(before, after) {
				t.Fatal("fixture changed while read")
			}
			t.Logf("passive fixture=%s version=%s sha256=%s bytes=%d", tc.label, value.Version, hex.EncodeToString(h.Sum(nil)), before.Size())
		})
	}
	for _, tc := range []struct{ version, sha string }{
		{"22.16.0", "8142d37c6f2f372ef040419e7a111a6baf17df89f8078d02447d6c639ae20c1d"},
		{"22.17.0", "8071ae0fca095a272ad698a90c7061801a86fb6392ddb81e922b68a91a4374b9"},
	} {
		t.Run("node-"+tc.version, func(t *testing.T) {
			file, err := os.Open(filepath.Join(root, "stage-node-"+tc.version, "bin/node"))
			if err != nil {
				t.Fatal(err)
			}
			defer file.Close()
			before, err := file.Stat()
			if err != nil {
				t.Fatal(err)
			}
			sum, version, n, err := streamNodeVersion(context.Background(), file)
			if err != nil || sum != tc.sha || version != tc.version || n != before.Size() {
				t.Fatal(sum, version, n, err)
			}
			after, err := file.Stat()
			if err != nil || !sameRuntimeFile(before, after) {
				t.Fatal("fixture changed while read")
			}
			t.Logf("passive node fixture=%s sha256=%s bytes=%d", version, sum, n)
		})
	}
}

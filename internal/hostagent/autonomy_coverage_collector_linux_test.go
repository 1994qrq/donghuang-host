//go:build linux

package hostagent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"donghuang/internal/inventory"
)

func authorityCollectorStat(pid int, kernel bool) string {
	fields := make([]string, 20)
	for i := range fields {
		fields[i] = "0"
	}
	fields[0], fields[19] = "S", "100"
	if kernel {
		fields[6] = "2097152"
	}
	return fmt.Sprintf("%d (fixture) %s", pid, strings.Join(fields, " "))
}

// This is a filesystem fixture for the real collector -> coverage aggregation
// -> wizard coverage gate. Its exe/cwd hints are NOT a native authorization
// identity, and the test never claims that it creates an executable grant.
func TestAuthorityCoverageFromCollector(t *testing.T) {
	for _, mode := range []string{"runtime_maps", "scope_identity", "process_identity", "process_enumeration"} {
		t.Run(mode, func(t *testing.T) {
			root := t.TempDir()
			files := map[string]string{
				"etc/os-release":                 "ID=ubuntu\nVERSION_ID=24.04\n",
				"etc/machine-id":                 strings.Repeat("1", 32),
				"proc/sys/kernel/random/boot_id": "11111111-1111-1111-1111-111111111111\n",
				"proc/stat":                      "btime 1700000000\n",
				"proc/net/tcp":                   "header\n0: 00000000:1F90 00000000:0000 0A 0 0 0 0 0 123\n",
				"proc/net/unix":                  "header\n",
				"proc/1/stat":                    authorityCollectorStat(1, true),
				"proc/9/stat":                    authorityCollectorStat(9, false),
				"proc/9/status":                  "Uid:\t1001\t1001\nThreads:\t1\n",
				"proc/9/cgroup":                  "0::/system.slice/fixture.service\n",
				"proc/9/maps":                    "broken maps record\n",
				"var/lib/dpkg/status":            "",
				"srv/fixture-app/settings.json":  `{"fixture":true}`,
			}
			for name, value := range files {
				full := filepath.Join(root, filepath.FromSlash(name))
				if err := os.MkdirAll(filepath.Dir(full), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(full, []byte(value), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.MkdirAll(filepath.Join(root, "var/lib/dpkg/info"), 0700); err != nil {
				t.Fatal(err)
			}
			links := map[string]string{
				"proc/1/ns/mnt": "mnt:[12345]", "proc/1/root": "../..",
				"proc/self/ns/net": "net:[12345]", "proc/9/ns/net": "net:[12345]",
				"proc/9/ns/mnt": "mnt:[12345]", "proc/9/root": "../..",
				"proc/9/exe": "/usr/bin/fixture-worker", "proc/9/cwd": "/srv/fixture-app",
				"proc/9/fd/3": "socket:[123]",
			}
			for name, target := range links {
				full := filepath.Join(root, filepath.FromSlash(name))
				if err := os.MkdirAll(filepath.Dir(full), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(target, full); err != nil {
					t.Fatal(err)
				}
			}
			switch mode {
			case "scope_identity":
				if err := os.Remove(filepath.Join(root, "proc/9/ns/mnt")); err != nil {
					t.Fatal(err)
				}
			case "process_identity":
				if err := os.WriteFile(filepath.Join(root, "proc/9/stat"), []byte("invalid identity\n"), 0600); err != nil {
					t.Fatal(err)
				}
			case "process_enumeration":
				for pid := 10; pid < 8201; pid++ {
					if err := os.Mkdir(filepath.Join(root, "proc", fmt.Sprint(pid)), 0700); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(filepath.Join(root, "proc", fmt.Sprint(pid), "stat"), []byte(authorityCollectorStat(pid, true)), 0600); err != nil {
						t.Fatal(err)
					}
				}
			}
			var collector inventory.Collector
			snapshot, err := collector.Scan(context.Background(), root)
			if err != nil {
				t.Fatal(err)
			}
			allowed := authorityProcessCoverage(snapshot, time.Now())
			projection, err := json.Marshal(map[string]any{
				"fixture": mode, "status": snapshot.Status, "collection_status": snapshot.CollectionStatus,
				"process_sweep": snapshot.ProcessSweep, "asset_count": len(snapshot.Assets), "candidate_coverage_allowed": allowed,
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("isolated collector coverage: %s", projection)
			if snapshot.Status != "partial" || snapshot.ProcessSweep == nil || !slices.Contains(snapshot.ProcessSweep.PartialReasons, mode) {
				t.Fatalf("collector failed to preserve actual gap: %s", projection)
			}
			for _, reason := range snapshot.ProcessSweep.PartialReasons {
				if reason != "runtime_maps" && reason != mode {
					t.Fatalf("fixture mixed in an unrelated partial cause: %s", projection)
				}
			}
			if mode == "runtime_maps" {
				for _, source := range []string{"processes", "scope_identity", "listeners"} {
					if snapshot.CollectionStatus[source] != "complete" {
						t.Fatalf("maps-only gap incorrectly contaminated %s: %s", source, projection)
					}
				}
				if !allowed || len(snapshot.ProcessSweep.PartialReasons) != 1 || snapshot.ProcessSweep.MapsIncomplete != 1 {
					t.Fatalf("real maps-only aggregation was overblocked: %s", projection)
				}
			} else if allowed {
				t.Fatalf("actual identity/enumeration gap was accepted: %s", projection)
			}
			// This real aggregated snapshot must still be rejected under its
			// combined incomplete conditions. The inventory guard tests separately
			// isolate individual conditions; this is not a missing-package proof.
			if inventory.PackageRuntimeComplete(snapshot, "fixture", "amd64") || inventory.PackageRuntimeProof(snapshot, "fixture", "amd64") != "" {
				t.Fatal("wizard coverage acceptance weakened strict package runtime proof")
			}
		})
	}
}

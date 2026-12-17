package inventory

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// Synthetic proc records used only by filesystem fixtures. An absolute exe
// symlink is still insufficient to prove real file identity in these fixtures.
func seedProcFixtureIdentity(t *testing.T, dir string, pid int) {
	t.Helper()
	for _, n := range []int{1, pid} {
		prefix := filepath.Join(dir, "proc", fmt.Sprint(n))
		if err := os.MkdirAll(filepath.Join(prefix, "ns"), 0700); err != nil {
			t.Fatal(err)
		}
		for name, target := range map[string]string{"ns/mnt": "mnt:[12345]", "ns/net": "net:[12345]", "root": "../.."} {
			if _, err := os.Lstat(filepath.Join(prefix, name)); os.IsNotExist(err) {
				if err := os.Symlink(target, filepath.Join(prefix, name)); err != nil {
					t.Fatal(err)
				}
			}
		}
		if _, err := os.Stat(filepath.Join(prefix, "stat")); os.IsNotExist(err) {
			state := "S"
			if n == 1 && pid != 1 {
				state = "Z"
			}
			fields := make([]string, 20)
			for i := range fields {
				fields[i] = "0"
			}
			fields[0], fields[19] = state, "100"
			if err := os.WriteFile(filepath.Join(prefix, "stat"), []byte(fmt.Sprintf("%d (fixture) %s", n, strings.Join(fields, " "))), 0600); err != nil {
				t.Fatal(err)
			}
			if n == 1 && pid != 1 {
				if err := os.WriteFile(filepath.Join(prefix, "status"), []byte("Threads:\t1\n"), 0600); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
}

func TestRuntimeMapsPreserveSpacesAndReportTruncation(t *testing.T) {
	b := []byte("1000-2000 r-xp 0000 08:01 100 /opt/a b/lib c.so (deleted)\n2000-3000 r-xp 0000 08:01 101 /opt/second\n")
	m, truncated, err := parseRuntimeMappings(b, 1)
	if err != nil || !truncated || len(m) != 1 || m[0].Path != "/opt/a b/lib c.so" || !m[0].Deleted || m[0].Inode != 100 {
		t.Fatal(m, truncated, err)
	}
	if _, _, err := parseRuntimeMappings([]byte("broken line\n"), 128); err == nil {
		t.Fatal("malformed maps silently called complete")
	}
}

func TestRuntimeUsesIncludeNonListenerStaleLibraries(t *testing.T) {
	p := Process{PID: 9, StartTicks: "10", Executable: "/usr/bin/worker", ExecutionScope: &ExecutionScope{ID: "host", Kind: "host", EvidenceID: "scope"}, MapsState: "complete", RuntimeState: "stale", mappings: []runtimeMapping{{Path: "/usr/lib/a.so", HostStale: true, Deleted: true}}}
	rows := []collectedProcess{{Process: p}} // no listener match
	u := runtimeUses(rows, map[string][]Package{"/usr/lib/a.so": {{Name: "liba", Version: "2", Architecture: "x86_64"}}})
	if len(u) != 1 || u[0].Package != "liba" || u[0].State != "stale" || u[0].ProcessCount != 1 {
		t.Fatal(u)
	}
	u = runtimeUses(rows, nil)
	if len(u) != 1 || u[0].State != "unattributed_stale" {
		t.Fatal("lost unresolved old mapping", u)
	}
}

func TestPackageRuntimeGuardRequiresNewCompleteEvidence(t *testing.T) {
	s := Snapshot{Status: "ready"}
	if PackageRuntimeComplete(s, "liba", "x86_64") {
		t.Fatal("legacy absence became proof")
	}
	s.ProcessSweep = &ProcessSweep{Version: 1, StartedAt: time.Now().Add(-time.Second), EndedAt: time.Now(), State: "complete", EvidenceID: "sweep"}
	s.PackageDBIdentity = "fixture-package-generation"
	s.CollectionStatus = map[string]string{"runtime_maps": "complete", "scope_identity": "complete"}
	if !PackageRuntimeComplete(s, "liba", "x86_64") {
		t.Fatal("complete guard rejected")
	}
	for _, state := range []string{"stale", "unknown", "unattributed_stale"} {
		s.RuntimeUses = []RuntimeUse{{Package: "liba", Architecture: "x86_64", State: state}}
		if PackageRuntimeComplete(s, "liba", "x86_64") {
			t.Fatal(state)
		}
	}
	s.RuntimeUses = nil
	s.CollectionStatus["scope_identity"] = "partial"
	if PackageRuntimeComplete(s, "liba", "x86_64") {
		t.Fatal("unknown scope treated as absence")
	}
}

func TestExecutionScopeTargetCompatibilityAndSeparation(t *testing.T) {
	a := Asset{ID: "a", Namespace: "host", Protocol: "tcp", Port: 8080, Processes: []Process{{Executable: "/usr/bin/server", Unit: "app.service"}}}
	key := func() string { return TargetKeys(Snapshot{Assets: []Asset{a}}, []string{"a"})[0] }
	legacy := key()
	a.Processes[0].ExecutionScope = &ExecutionScope{ID: "verified-host", Kind: "host", EvidenceID: "scope"}
	a.Processes[0].HostExecutable = true
	if key() != legacy {
		t.Fatal("verified host target migration changed identity")
	}
	a.Processes[0].ExecutionScope = &ExecutionScope{ID: "container-root", Kind: "foreign", EvidenceID: "scope2"}
	a.Processes[0].HostExecutable = false
	foreign := key()
	if foreign == legacy {
		t.Fatal("foreign target borrowed host target")
	}
	a.Processes[0].ExecutionScope.ID = "another-container-root"
	if key() == foreign {
		t.Fatal("separate roots conflated")
	}
}

func TestRPMOutboundEvidenceUsesLocalProvenance(t *testing.T) {
	p := Package{Name: "nginx", Version: "0:1.2-3.al8", Architecture: "x86_64"}
	id := digest("rpm", p.Name, p.Version, p.Architecture)
	a := Asset{Packages: []Package{p}, EvidenceIDs: []string{id}}
	b, _ := json.Marshal((Snapshot{Assets: []Asset{a}}).OutboundAssets())
	if strings.Contains(string(b), digest("dpkg", p.Name, p.Version, p.Architecture)) || !strings.Contains(string(b), id) {
		t.Fatal(string(b))
	}
}

func TestRuntimeProofBindsAllUsesAndDatabaseGeneration(t *testing.T) {
	now := time.Now()
	s := Snapshot{PackageDBIdentity: "db1", ProcessSweep: &ProcessSweep{Version: 1, State: "complete", StartedAt: now, EndedAt: now, EvidenceID: "sweep"}, CollectionStatus: map[string]string{"scope_identity": "complete", "runtime_maps": "complete"}, RuntimeUses: []RuntimeUse{{State: "current", Package: "other", EvidenceID: "use1"}}}
	proof := PackageRuntimeProof(s, "example", "x86_64")
	if proof == "" {
		t.Fatal("fixture proof missing")
	}
	s.RuntimeUses[0].EvidenceID = "use2"
	if proof == PackageRuntimeProof(s, "example", "x86_64") {
		t.Fatal("unrelated runtime observation omitted from negative proof")
	}
	s.RuntimeUses[0].EvidenceID = "use1"
	s.PackageDBIdentity = "db2"
	if proof == PackageRuntimeProof(s, "example", "x86_64") {
		t.Fatal("database change omitted")
	}
}

func TestProcessSweepPartialReasonsAreExplicitSortedAndBound(t *testing.T) {
	now := time.Now().UTC()
	sweep := ProcessSweep{Version: 1, StartedAt: now, EndedAt: now, State: "complete"}
	for _, reason := range []string{"scope_identity", "runtime_maps", "process_identity", "runtime_maps", "future_reason"} {
		sweep.markPartial(reason)
	}
	want := []string{"future_reason", "process_identity", "runtime_maps", "scope_identity"}
	if sweep.Version != 1 || sweep.State != "partial" || !reflect.DeepEqual(sweep.PartialReasons, want) {
		t.Fatalf("partial reasons are not canonical: %+v", sweep)
	}
	encoded, err := json.Marshal(sweep)
	if err != nil || !strings.Contains(string(encoded), `"partial_reasons":["future_reason","process_identity","runtime_maps","scope_identity"]`) {
		t.Fatalf("reasons missing from wire evidence: %s %v", encoded, err)
	}
	before := processSweepEvidenceID(&sweep, nil)
	sweep.PartialReasons = []string{"runtime_maps"}
	if before == processSweepEvidenceID(&sweep, nil) {
		t.Fatal("reason set was omitted from the evidence digest")
	}
	// A future reason containing punctuation cannot collide with two reasons.
	sweep.PartialReasons = []string{"one,two"}
	before = processSweepEvidenceID(&sweep, nil)
	sweep.PartialReasons = []string{"one", "two"}
	if before == processSweepEvidenceID(&sweep, nil) {
		t.Fatal("reason array boundaries were omitted from the digest")
	}
	for _, reason := range []string{"runtime_maps", "scope_identity", "process_identity", "process_enumeration", "future_reason"} {
		current := ProcessSweep{Version: 1, StartedAt: now, EndedAt: now, State: "complete", EvidenceID: "fixture"}
		current.markPartial(reason)
		snapshot := Snapshot{ProcessSweep: &current, PackageDBIdentity: "fixture-db", CollectionStatus: map[string]string{"runtime_maps": "complete", "scope_identity": "complete"}}
		if PackageRuntimeComplete(snapshot, "example", "amd64") || PackageRuntimeProof(snapshot, "example", "amd64") != "" {
			t.Fatalf("partial reason %q weakened the strict runtime guard", reason)
		}
	}
}

func TestProcessSweepEarlyExitHasNoCompletedEvidence(t *testing.T) {
	for _, mode := range []string{"enumeration_error", "cancelled"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if mode == "cancelled" {
				if err := os.MkdirAll(filepath.Join(dir, "proc", "1"), 0700); err != nil {
					t.Fatal(err)
				}
				cancel()
			}
			root, err := os.OpenRoot(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()
			_, sweep, err := collectProcessSet(ctx, root, false, nil, &scanCache{}, func(string, string) {})
			if err == nil || sweep.EvidenceID != "" || !sweep.EndedAt.IsZero() || sweep.StartedAt.IsZero() || sweep.Version != 1 {
				t.Fatalf("early exit supplied completed evidence: %+v %v", sweep, err)
			}
			snapshot := Snapshot{ProcessSweep: sweep, PackageDBIdentity: "fixture-db", CollectionStatus: map[string]string{"runtime_maps": "complete", "scope_identity": "complete"}}
			if PackageRuntimeComplete(snapshot, "example", "amd64") || PackageRuntimeProof(snapshot, "example", "amd64") != "" {
				t.Fatal("early exit certified process absence")
			}
		})
	}
}

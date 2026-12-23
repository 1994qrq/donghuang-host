//go:build linux

package inventory

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// Real filesystem fixtures exercise the collector's /proc branches without
// installing services or executing the paths recorded in their exe links.
func seedSweepReasonProcess(t *testing.T, dir string, pid int, withFD bool) {
	t.Helper()
	seedProcFixtureIdentity(t, dir, pid)
	prefix := filepath.Join(dir, "proc", fmt.Sprint(pid))
	if err := os.Symlink("/usr/bin/fixture-worker", filepath.Join(prefix, "exe")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(prefix, "maps"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if withFD {
		if err := os.Mkdir(filepath.Join(prefix, "fd"), 0700); err != nil {
			t.Fatal(err)
		}
	}
}

func collectSweepReasonFixture(t *testing.T, dir string, warn func(string, string)) ([]collectedProcess, *ProcessSweep) {
	t.Helper()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	rows, sweep, err := collectProcessSet(context.Background(), root, false, nil, &scanCache{}, warn)
	if err != nil || sweep.EvidenceID == "" || sweep.EndedAt.Before(sweep.StartedAt) || sweep.Version != 1 {
		t.Fatalf("fixture failed to finish: %+v %v", sweep, err)
	}
	if sweep.Enumerated != sweep.Inspected+sweep.Vanished+sweep.KernelThreads+sweep.Zombies+sweep.Unreadable {
		t.Fatalf("process counters lost conservation: %+v", sweep)
	}
	return rows, sweep
}

func assertStrictSweepRejects(t *testing.T, sweep *ProcessSweep) {
	t.Helper()
	// Even complete outer collection flags cannot turn a partial sweep into a
	// package absence/fixed proof. The wizard's different gate cannot weaken it.
	snapshot := Snapshot{ProcessSweep: sweep, PackageDBIdentity: "fixture-db", CollectionStatus: map[string]string{"runtime_maps": "complete", "scope_identity": "complete"}}
	if PackageRuntimeComplete(snapshot, "example", "x86_64") || PackageRuntimeProof(snapshot, "example", "x86_64") != "" {
		t.Fatal("partial sweep weakened strict package runtime proof")
	}
}

func TestProcessSweepMapsScopeAndIdentityReasonsFromFiles(t *testing.T) {
	for _, mode := range []string{"runtime_maps", "scope_identity", "process_identity", "maps_and_scope"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			seedSweepReasonProcess(t, dir, 9, true)
			want := []string{mode}
			switch mode {
			case "runtime_maps":
				if err := os.WriteFile(filepath.Join(dir, "proc/9/maps"), []byte("broken maps record\n"), 0600); err != nil {
					t.Fatal(err)
				}
			case "scope_identity":
				if err := os.Remove(filepath.Join(dir, "proc/9/ns/mnt")); err != nil {
					t.Fatal(err)
				}
			case "process_identity":
				if err := os.WriteFile(filepath.Join(dir, "proc/9/stat"), []byte("broken stat\n"), 0600); err != nil {
					t.Fatal(err)
				}
			case "maps_and_scope":
				if err := os.WriteFile(filepath.Join(dir, "proc/9/maps"), []byte("broken maps record\n"), 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.Remove(filepath.Join(dir, "proc/9/ns/mnt")); err != nil {
					t.Fatal(err)
				}
				want = []string{"runtime_maps", "scope_identity"}
			}
			rows, sweep := collectSweepReasonFixture(t, dir, func(string, string) {})
			if sweep.State != "partial" || !reflect.DeepEqual(sweep.PartialReasons, want) {
				t.Fatalf("wrong cause for %s: %+v", mode, sweep)
			}
			switch mode {
			case "runtime_maps":
				if len(rows) != 1 || !rows[0].Process.ExecutionScope.HostDerived() || sweep.Unreadable != 0 || sweep.UnknownScopes != 0 || sweep.MapsIncomplete != 1 {
					t.Fatalf("maps-only partial lost verified process/scope evidence: %+v", sweep)
				}
			case "scope_identity":
				if len(rows) != 1 || rows[0].Process.ExecutionScope.Kind != "unknown" || sweep.UnknownScopes != 1 || sweep.Unreadable != 0 || sweep.MapsIncomplete != 0 {
					t.Fatalf("unknown scope was mislabeled as a maps gap: %+v", sweep)
				}
			case "process_identity":
				if sweep.Unreadable != 2 || sweep.MapsIncomplete != 0 || sweep.UnknownScopes != 0 {
					t.Fatalf("unreadable identity was not captured: %+v", sweep)
				}
			}
			withoutReason := *sweep
			withoutReason.PartialReasons = nil
			if sweep.EvidenceID == processSweepEvidenceID(&withoutReason, rows) {
				t.Fatal("actual collector evidence omitted partial reasons")
			}
			assertStrictSweepRejects(t, sweep)
		})
	}
}

func TestProcessSweepSecondPassStatFailureRecordsReasonWithoutUnreadable(t *testing.T) {
	dir := t.TempDir()
	seedSweepReasonProcess(t, dir, 9, true)
	seedSweepReasonProcess(t, dir, 10, false)
	changed := false
	rows, sweep := collectSweepReasonFixture(t, dir, func(scope, detail string) {
		// PID 9 has completed its identity checks when PID 10 reports its
		// intentionally absent fd directory. No race or production hook needed.
		if !changed && scope == "listeners" && strings.Contains(detail, "文件描述符无法读取") {
			if err := os.WriteFile(filepath.Join(dir, "proc/9/stat"), []byte("no longer a valid stat\n"), 0600); err != nil {
				t.Fatal(err)
			}
			changed = true
		}
	})
	if !changed || len(rows) != 2 || sweep.Unreadable != 0 || sweep.MapsIncomplete != 0 || sweep.UnknownScopes != 0 || sweep.State != "partial" || !reflect.DeepEqual(sweep.PartialReasons, []string{"process_identity"}) {
		t.Fatalf("second-pass identity loss was invisible to consumers: %+v", sweep)
	}
	assertStrictSweepRejects(t, sweep)
}

func TestProcessSweepEnumerationAndInstanceBudgetsRecordReasons(t *testing.T) {
	for _, count := range []int{8192, 8193} {
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			dir := t.TempDir()
			proc := filepath.Join(dir, "proc")
			if err := os.Mkdir(proc, 0700); err != nil {
				t.Fatal(err)
			}
			for pid := 1; pid <= count; pid++ {
				// Empty directories represent processes gone before stat. They
				// consume the real 8192 observation budget without inventing rows.
				if err := os.Mkdir(filepath.Join(proc, fmt.Sprint(pid)), 0700); err != nil {
					t.Fatal(err)
				}
			}
			truncated, instanceLimit := 0, 0
			_, sweep := collectSweepReasonFixture(t, dir, func(_, detail string) {
				if detail == "进程枚举达到 8192 项预算" {
					truncated++
				}
				if detail == "两轮观测的进程实例达到预算" {
					instanceLimit++
				}
			})
			if (truncated > 0) != (count == 8193) || instanceLimit != 1 || sweep.Enumerated != 8192 || sweep.Unreadable != 0 || !reflect.DeepEqual(sweep.PartialReasons, []string{"process_enumeration"}) {
				t.Fatalf("enumeration=%d instances=%d sweep=%+v", truncated, instanceLimit, sweep)
			}
			assertStrictSweepRejects(t, sweep)
		})
	}
}

// Several services can share one interpreter. The name of the program would
// not tell the owner which of them to restart.
func TestReplacedFileNamesTheServiceWithoutASocket(t *testing.T) {
	dir := t.TempDir()
	deleted := "7f0000000000-7f0000001000 r-xp 0000 08:01 100 /usr/lib64/python3.6/site-packages/perf.so (deleted)\n"
	want := map[int]string{}
	for pid, process := range map[int]struct{ cgroup, maps, user string }{
		9:  {"8:blkio:/system.slice/tuned.service\n1:name=systemd:/system.slice/tuned.service\n", deleted, "tuned.service"},
		10: {"13:perf_event:/\n1:name=systemd:/user.slice/user-0.slice/session-3.scope\n", deleted, "fixture-worker"},
		11: {"0::/system.slice/current.service\n", "", "fixture-worker"},
	} {
		seedSweepReasonProcess(t, dir, pid, true)
		for name, content := range map[string]string{"cgroup": process.cgroup, "maps": process.maps} {
			if err := os.WriteFile(filepath.Join(dir, "proc", fmt.Sprint(pid), name), []byte(content), 0600); err != nil {
				t.Fatal(err)
			}
		}
		want[pid] = process.user
	}
	rows, _ := collectSweepReasonFixture(t, dir, func(string, string) {})
	if len(rows) != len(want) {
		t.Fatalf("%+v", rows)
	}
	for _, row := range rows {
		p := row.Process
		if got := processUser(p); got != want[p.PID] || p.Unit != "" || p.Cgroup != "" {
			t.Errorf("pid %d: named %q, want %q; state %s unit %q", p.PID, got, want[p.PID], p.RuntimeState, p.Unit)
		}
	}
}

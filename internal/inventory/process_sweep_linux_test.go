package inventory

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestProcessFDExhaustionDoesNotStopMappingInspection(t *testing.T) {
	r, err := os.OpenRoot("/")
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	ns, _ := r.Readlink("proc/1/ns/mnt")
	info, _ := r.Stat(".")
	budgets := processBudgets{maps: 64 << 20, dependencies: 64 << 20}
	warnings := map[string]bool{}
	row, state := inspectProcess(context.Background(), r, true, os.Getpid(), ns, info, nil, &budgets, &scanCache{}, func(scope, detail string) { warnings[scope] = true })
	if state != "inspected" || row.Process.StartTicks == "" || row.Process.MapsState != "complete" || !warnings["listeners"] {
		t.Fatal(state, row, warnings)
	}
}

func TestProcessDirectoryKeepsOriginalDirectoryAcrossReplacement(t *testing.T) {
	dir := t.TempDir()
	seedProcFixtureIdentity(t, dir, 9)
	r, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	pd, err := openProcessDirectory(r, 9, false)
	if err != nil {
		t.Fatal(err)
	}
	defer pd.close()
	before, err := pd.stat()
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Rename(filepath.Join(dir, "proc/9"), filepath.Join(dir, "proc/old9")); err != nil {
		t.Fatal(err)
	}
	seedProcFixtureIdentity(t, dir, 9)
	file := filepath.Join(dir, "proc/9/stat")
	b, _ := os.ReadFile(file)
	b = []byte(strings.TrimSuffix(string(b), "100") + "200")
	if err = os.WriteFile(file, b, 0600); err != nil {
		t.Fatal(err)
	}
	after, err := pd.stat()
	if err != nil || after.Start != before.Start {
		t.Fatal("directory handle rebound", before, after, err)
	}
	fresh, _ := read(r, "proc/9/stat", 64<<10)
	s, _ := parseProcessStat(fresh)
	if s.Start == after.Start {
		t.Fatal("fixture did not replace path")
	}
}

func TestExitedLeaderWithLiveThreadsCannotBeIgnored(t *testing.T) {
	dir := t.TempDir()
	seedProcFixtureIdentity(t, dir, 9)
	file := filepath.Join(dir, "proc/9/stat")
	b, _ := os.ReadFile(file)
	if err := os.WriteFile(file, []byte(strings.Replace(string(b), ") S ", ") Z ", 1)), 0600); err != nil {
		t.Fatal(err)
	}
	r, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	for _, threads := range []int{1, 2, 0} {
		os.WriteFile(filepath.Join(dir, "proc/9/status"), []byte(fmt.Sprintf("Threads:\t%d\n", threads)), 0600)
		_, state := inspectProcess(context.Background(), r, false, 9, "", nil, nil, &processBudgets{}, &scanCache{}, func(string, string) {})
		if (state == "zombie") != (threads == 1) {
			t.Fatal(threads, state)
		}
	}
}

func TestNativeInventoryManifestHelper(t *testing.T) {
	if os.Getenv("DONGHUANG_INVENTORY_TEST_HELPER") != "1" {
		return
	}
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		os.Exit(2)
	}
	defer l.Close()
	port := l.Addr().(*net.TCPAddr).Port
	if os.WriteFile("port", []byte(strconv.Itoa(port)), 0600) != nil {
		os.Exit(3)
	}
	time.Sleep(40 * time.Second)
}

func TestNativeInventoryCollectsScopedManifest(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root to verify host /proc/1 root identity")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{"name":"native-scope-fixture","dependencies":{}}`), 0600); err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.run=^TestNativeInventoryManifestHelper$")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "DONGHUANG_INVENTORY_TEST_HELPER=1")
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cmd.Process.Kill(); cmd.Wait() }()
	port := 0
	for i := 0; i < 100; i++ {
		b, e := os.ReadFile(filepath.Join(dir, "port"))
		if e == nil {
			port, _ = strconv.Atoi(string(b))
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if port == 0 {
		t.Fatal("helper listener did not start")
	}
	s, err := Scan(context.Background(), "/")
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range s.Assets {
		if int(a.Port) == port && a.Protocol == "tcp" {
			for _, p := range a.Processes {
				if p.PID == cmd.Process.Pid {
					if p.AppManifest != "native-scope-fixture" || !p.ExecutionScope.HostDerived() {
						t.Fatalf("scoped manifest missing: %+v", p)
					}
					return
				}
			}
		}
	}
	t.Fatal(fmt.Sprintf("native listener %d not collected", port))
}

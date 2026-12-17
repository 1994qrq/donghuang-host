package hostagent

import (
	"donghuang/internal/vuln"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Explicit component replay, not a production/full-product throughput claim.
// This source also compiles against dbd490d to compare identical inputs/codepaths.
func TestPerformanceQuietBehaviorReplay(t *testing.T) {
	if os.Getenv("DONGHUANG_PERF_REPLAY") != "1" {
		t.Skip("opt-in isolated resource replay")
	}
	rows, err := strconv.Atoi(os.Getenv("DONGHUANG_PERF_ROWS"))
	if err != nil || rows < 1 || rows > 10000 {
		t.Fatal("invalid replay rows")
	}
	output := os.Getenv("DONGHUANG_PERF_OUTPUT")
	if output == "" {
		t.Fatal("output required")
	}
	a, _ := newConfiguredAgent(t)
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "proc"), 0700); err != nil {
		t.Fatal(err)
	}
	at := time.Unix(1700000000, 0).UTC()
	for i := 0; i < rows; i++ {
		a.state.Events = append(a.state.Events, Event{ID: fmt.Sprint(i), Time: at, Kind: "process_exec", Detail: strings.Repeat("harmless evidence ", 24)})
	}
	if err := a.ScanBehavior(root, at); err != nil {
		t.Fatal(err)
	}
	beforeWrites, beforeBytes := a.persistence.writes.Load(), a.persistence.bytes.Load()
	started := time.Now()
	for i := 0; i < 5; i++ {
		if err := a.ScanBehavior(root, at); err != nil {
			t.Fatal(err)
		}
	}
	quietTime := time.Since(started)
	dir := t.TempDir()
	engine := vuln.New(dir)
	defer engine.Close()
	s := vuln.Empty()
	s.State = "ready"
	s.Completed = at
	for i := 0; i < rows*3; i++ {
		s.Findings = append(s.Findings, vuln.Finding{ID: fmt.Sprint(i), Vulnerability: fmt.Sprintf("FIXTURE-%d", i), Component: "fixture", Status: "unknown", Summary: strings.Repeat("fixture reference ", 60)})
	}
	started = time.Now()
	if err := engine.Save(s); err != nil {
		t.Fatal(err)
	}
	loaded, err := engine.Load()
	if err != nil || len(loaded.Findings) != rows*3 {
		t.Fatal("replay lost findings", err)
	}
	if _, err := prepareGroupVulnerabilities(loaded); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(dir, "snapshot.json"))
	if err != nil {
		t.Fatal(err)
	}
	var memory runtime.MemStats
	runtime.ReadMemStats(&memory)
	report := map[string]any{"scope": "synthetic component replay, not full product or real vulnerability discovery", "go": runtime.Version(), "rows": rows, "quiet_scans": 5, "quiet_duration_ms": quietTime.Milliseconds(), "quiet_writes": a.persistence.writes.Load() - beforeWrites, "quiet_written_bytes": a.persistence.bytes.Load() - beforeBytes, "vulnerability_file_bytes": info.Size(), "save_load_digest_ms": time.Since(started).Milliseconds(), "heap_alloc": memory.HeapAlloc, "total_alloc": memory.TotalAlloc, "gc_cycles": memory.NumGC}
	limitsVerified := false
	_, controllerErr := os.Stat("/sys/fs/cgroup/cgroup.controllers")
	pureV2 := controllerErr == nil
	matched := 0
	if b, e := os.ReadFile("/proc/self/cgroup"); e == nil {
		for _, line := range strings.Split(string(b), "\n") {
			parts := strings.SplitN(line, ":", 3)
			if len(parts) != 3 {
				continue
			}
			v2 := parts[1] == ""
			if pureV2 && v2 || !pureV2 && strings.Contains(","+parts[1]+",", ",memory,") {
				matched++
				base := filepath.Join("/sys/fs/cgroup/memory", parts[2])
				names := []string{"memory.limit_in_bytes", "memory.memsw.limit_in_bytes", "memory.max_usage_in_bytes", "memory.failcnt"}
				if v2 {
					base = filepath.Join("/sys/fs/cgroup", parts[2])
					names = []string{"memory.max", "memory.swap.max", "memory.peak", "memory.events"}
				}
				counters := map[string]string{}
				for _, name := range names {
					if value, e := os.ReadFile(filepath.Join(base, name)); e == nil {
						counters[name] = strings.TrimSpace(string(value))
					}
				}
				report["cgroup"] = counters
				memoryKey, swapKey := "memory.limit_in_bytes", "memory.memsw.limit_in_bytes"
				swapMiB, err := strconv.Atoi(os.Getenv("DONGHUANG_PERF_SWAP_MIB"))
				if err != nil {
					t.Fatal(err)
				}
				expectedSwap := (256 + int64(swapMiB)) << 20
				if v2 {
					memoryKey, swapKey = "memory.max", "memory.swap.max"
					expectedSwap = int64(swapMiB) << 20
				}
				if counters[memoryKey] != "268435456" || counters[swapKey] != strconv.FormatInt(expectedSwap, 10) {
					t.Fatal("replay missing actual 256MiB limit", counters)
				}
				limitsVerified = true
			}
		}
	}
	if !limitsVerified || matched != 1 {
		t.Fatal("no verifiable memory controller")
	}
	report["vulnerability_records"] = len(loaded.Findings)
	if b, e := os.ReadFile("/proc/self/status"); e == nil {
		for _, line := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(line, "VmHWM:") || strings.HasPrefix(line, "VmRSS:") || strings.HasPrefix(line, "VmSwap:") {
				parts := strings.Fields(line)
				if len(parts) >= 2 {
					report[strings.TrimSuffix(parts[0], ":")+"_kib"], _ = strconv.ParseUint(parts[1], 10, 64)
				}
			}
		}
	}
	b, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(output, append(b, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
	t.Log(string(b))
}

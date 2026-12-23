package workload

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func healthy() Sample {
	return Sample{At: time.Now(), Known: true, CPUs: 8, HostTotal: 8 << 30, HostAvailable: 4 << 30, MemoryLimit: 2 << 30, Headroom: 1 << 30}
}
func TestBudgetPausesRecoversAndCancels(t *testing.T) {
	b := New()
	s := healthy()
	b.Update(s)
	if b.Snapshot().Workers != 2 {
		t.Fatal(b.Snapshot())
	}
	s.HostAvailable = 32 * MiB
	b.Update(s)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	ctx, done := b.Task(ctx, "test")
	defer done()
	if err := Checkpoint(ctx, "large read"); err == nil {
		t.Fatal("ran under critical pressure")
	}
	if b.active != 0 {
		t.Fatal("cancelled task retained permit")
	}
	s = healthy()
	b.Update(s)
	b.Update(s)
	if b.Snapshot().Mode != "paused" {
		t.Fatal("no hysteresis")
	}
	b.Update(s)
	if b.Snapshot().Mode != "normal" {
		t.Fatal("failed to recover")
	}
}
func TestBudgetRespectsCapacityAndReleasesForNetwork(t *testing.T) {
	b := New()
	s := healthy()
	s.MemoryLimit = 256 * MiB
	s.Headroom = 128 * MiB
	b.Update(s)
	a, done := b.Task(context.Background(), "first")
	defer done()
	if err := Checkpoint(a, "collect"); err != nil {
		t.Fatal(err)
	}
	c, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
	defer cancel()
	c, end := b.Task(c, "second")
	defer end()
	if err := Checkpoint(c, "collect"); err == nil {
		t.Fatal("exceeded one-slot budget")
	}
	Release(a)
	jobState := func(name string) string {
		t.Helper()
		for _, job := range b.Snapshot().Jobs {
			if job.Name == name {
				return job.State
			}
		}
		t.Fatalf("task %q missing from resource view", name)
		return ""
	}
	// Creation timestamps may tie on Windows. Snapshot ordering is not task
	// identity, and the cancelled second task is still present until end().
	if jobState("first") != "queued" {
		t.Fatal("local slot wait labelled as external")
	}
	Release(a, true)
	if jobState("first") != "waiting" || jobState("second") != "cancelled" {
		t.Fatal("model wait not identified")
	}
	d, finish := b.Task(context.Background(), "next")
	defer finish()
	if err := Checkpoint(d, "scan"); err != nil {
		t.Fatal(err)
	}
	if v := b.Snapshot(); v.InventorySeconds < 300 {
		t.Fatal("a constrained host is polled faster than a healthy one", v)
	}
}
func TestUnknownAndStaleVisible(t *testing.T) {
	b := New()
	s := healthy()
	s.At = time.Now().Add(-time.Minute)
	b.Update(s)
	if b.Snapshot().Mode != "unknown" {
		t.Fatal("stale displayed healthy")
	}
	s.Known = false
	s.At = time.Now()
	b.Update(s)
	if b.Snapshot().Workers != 1 || b.Snapshot().Mode != "unknown" {
		t.Fatal(b.Snapshot())
	}
}
func TestUnknownCgroupStillPausesHostMemoryEmergency(t *testing.T) {
	b := New()
	s := healthy()
	s.Known = false
	s.HostKnown = true
	s.HostAvailable = 32 * MiB
	b.Update(s)
	if b.Snapshot().Mode != "paused" || b.Snapshot().PausedSince.IsZero() {
		t.Fatal(b.Snapshot())
	}
	s.HostKnown = false
	s.HostAvailable = 0
	b.Update(s)
	if b.Snapshot().Mode != "paused" {
		t.Fatal("unknown telemetry resumed emergency work")
	}
	s.HostKnown = true
	s.HostAvailable = 256 * MiB
	b.Update(s)
	b.Update(s)
	if b.Snapshot().Mode != "paused" {
		t.Fatal("host-only recovery skipped hysteresis")
	}
	b.Update(s)
	if b.Snapshot().Mode != "unknown" {
		t.Fatal("unavailable cgroup stranded a recovered host")
	}
}
func TestServiceMemoryPauseNeedsServiceEvidence(t *testing.T) {
	b := New()
	s := healthy()
	s.Headroom = 16 * MiB
	b.Update(s)
	s.Known = false
	s.HostKnown = true
	s.HostAvailable = 512 * MiB
	for i := 0; i < 4; i++ {
		b.Update(s)
	}
	if b.Snapshot().Mode != "paused" {
		t.Fatal("unknown service memory resumed work")
	}
	s = healthy()
	for i := 0; i < 3; i++ {
		b.Update(s)
	}
	if b.Snapshot().Mode != "normal" {
		t.Fatal("service recovery failed")
	}
}
func TestCPUPressureLowersConcurrency(t *testing.T) {
	b := New()
	s := healthy()
	s.total = 100
	s.idle = 50
	b.Update(s)
	s.total = 200
	s.idle = 51
	b.Update(s)
	if v := b.Snapshot(); v.Mode != "limited" || v.Workers != 1 || v.InventorySeconds != 600 || v.SmallHost {
		t.Fatal("busy host did not slow background work", v)
	}
	for i := 0; i < 3; i++ {
		s.total += 100
		s.idle += 95
		b.Update(s)
	}
	if b.Snapshot().Mode != "normal" || b.Snapshot().Workers != 2 {
		t.Fatal("idle powerful host did not recover")
	}
}
func TestSmallCPUQuotaIsConservativeEvenWithAmpleMemory(t *testing.T) {
	b := New()
	s := healthy()
	s.CPUs = 0.5
	b.Update(s)
	v := b.Snapshot()
	if v.Mode != "limited" || v.Workers != 1 || v.InventorySeconds != 300 || !v.SmallHost {
		t.Fatal(v)
	}
}
func TestClosedTaskCannotReacquirePermit(t *testing.T) {
	b := New()
	b.Update(healthy())
	ctx, done := b.Task(context.Background(), "closed")
	done()
	if err := Checkpoint(ctx, "after-close"); err == nil || b.active != 0 {
		t.Fatal("closed task leaked permit", err, b.active)
	}
}
func fixture(t *testing.T, files map[string]string) string {
	t.Helper()
	r := t.TempDir()
	for p, v := range files {
		p = filepath.Join(r, filepath.FromSlash(p))
		if e := os.MkdirAll(filepath.Dir(p), 0700); e != nil {
			t.Fatal(e)
		}
		if e := os.WriteFile(p, []byte(v), 0600); e != nil {
			t.Fatal(e)
		}
	}
	return r
}
func TestCgroupV2ParentAndCPUQuota(t *testing.T) {
	r := fixture(t, map[string]string{
		"proc/meminfo":                              "MemTotal: 8388608 kB\nMemAvailable: 4194304 kB\n",
		"proc/self/status":                          "Cpus_allowed_list: 0-7\n",
		"proc/self/cgroup":                          "0::/parent/agent\n",
		"proc/self/mountinfo":                       "1 0 0:1 / /sys/fs/cgroup rw - cgroup2 cgroup rw\n",
		"sys/fs/cgroup/parent/agent/memory.max":     "max",
		"sys/fs/cgroup/parent/agent/memory.current": "10000000",
		"sys/fs/cgroup/parent/memory.max":           "268435456",
		"sys/fs/cgroup/parent/memory.current":       "230000000",
		"sys/fs/cgroup/parent/memory.stat":          "inactive_file 10000000\n",
		"sys/fs/cgroup/parent/cpu.max":              "50000 100000",
	})
	s := ReadSample(r)
	if !s.Known || s.MemoryLimit != 256*MiB || s.Headroom != 48435456 || s.CPUs != 0.5 {
		t.Fatalf("%+v", s)
	}
}
func TestCgroupV1MemoryAndUnknown(t *testing.T) {
	r := fixture(t, map[string]string{
		"proc/meminfo":        "MemTotal: 2000000 kB\nMemAvailable: 160000 kB\n",
		"proc/self/cgroup":    "4:memory:/system.slice/agent\n8:cpu,cpuacct:/system.slice/agent\n",
		"proc/self/mountinfo": "1 0 0:1 / /sys/fs/cgroup/memory rw - cgroup cgroup rw,memory\n2 0 0:2 / /sys/fs/cgroup/cpu,cpuacct rw - cgroup cgroup rw,cpu,cpuacct\n",
		"sys/fs/cgroup/memory/system.slice/agent/memory.limit_in_bytes":  "268435456",
		"sys/fs/cgroup/memory/system.slice/agent/memory.usage_in_bytes":  "150000000",
		"sys/fs/cgroup/memory/system.slice/memory.limit_in_bytes":        "9223372036854771712",
		"sys/fs/cgroup/memory/memory.limit_in_bytes":                     "9223372036854771712",
		"sys/fs/cgroup/cpu,cpuacct/system.slice/agent/cpu.cfs_quota_us":  "25000",
		"sys/fs/cgroup/cpu,cpuacct/system.slice/agent/cpu.cfs_period_us": "100000",
	})
	s := ReadSample(r)
	if !s.Known || s.Headroom != 118435456 || s.CPUs != 0.25 {
		t.Fatalf("%+v", s)
	}
	cg := filepath.Join(r, "proc/self/cgroup")
	mi := filepath.Join(r, "proc/self/mountinfo")
	c, _ := os.ReadFile(cg)
	m, _ := os.ReadFile(mi)
	os.WriteFile(cg, append(c, []byte("0::/system.slice/agent\n")...), 0600)
	os.WriteFile(mi, append(m, []byte("3 0 0:3 / /sys/fs/cgroup/unified rw - cgroup2 cgroup rw\n4 0 0:4 /not-this-process /other-memory rw - cgroup cgroup rw,memory\n")...), 0600)
	if hybrid := ReadSample(r); !hybrid.Known || hybrid.MemoryLimit != 256*MiB {
		t.Fatalf("hybrid/alias mount rejected valid v1 budget: %+v", hybrid)
	}
	os.Remove(filepath.Join(r, "sys/fs/cgroup/memory/system.slice/agent/memory.usage_in_bytes"))
	if ReadSample(r).Known {
		t.Fatal("missing usage treated healthy")
	}
}

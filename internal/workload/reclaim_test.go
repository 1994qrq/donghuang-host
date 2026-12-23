package workload

import (
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strconv"
	"testing"
	"time"
)

// smallService is a 2 GB host whose agent may use 224 MiB before the kernel
// slows it down.
func smallService(t *testing.T, used int64) (string, func(int64)) {
	t.Helper()
	root := fixture(t, map[string]string{
		"proc/meminfo":                                    "MemTotal: 2013184 kB\nMemAvailable: 1400000 kB\n",
		"proc/self/status":                                "Cpus_allowed_list: 0-1\n",
		"proc/self/cgroup":                                "0::/system.slice/agent\n",
		"proc/self/mountinfo":                             "1 0 0:1 / /sys/fs/cgroup rw - cgroup2 cgroup rw\n",
		"sys/fs/cgroup/system.slice/memory.max":           "max",
		"sys/fs/cgroup/system.slice/agent/memory.max":     strconv.FormatInt(256*MiB, 10),
		"sys/fs/cgroup/system.slice/agent/memory.high":    strconv.FormatInt(224*MiB, 10),
		"sys/fs/cgroup/system.slice/agent/memory.current": strconv.FormatInt(used, 10),
	})
	return root, func(n int64) {
		if err := os.WriteFile(filepath.Join(root, "sys/fs/cgroup/system.slice/agent/memory.current"), []byte(strconv.FormatInt(n, 10)), 0600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestOwnGarbageDoesNotKeepScansPaused(t *testing.T) {
	root, set := smallService(t, 202*MiB)
	b := New()
	b.Update(ReadSample(root))
	if b.Snapshot().Mode != "paused" {
		t.Fatal("fixture does not reproduce the pause", b.Snapshot())
	}
	garbage := 90 * MiB
	r := &reclaimer{unused: func() int64 { return garbage }}
	r.release = func() { set(202*MiB - garbage); garbage = 0 }
	for i := 0; i < 3; i++ {
		b.Update(r.read(root, resumeHeadroom, resumeHost))
	}
	if v := b.Snapshot(); v.Mode != "limited" || !v.SmallHost || r.count() != 1 {
		t.Fatal("the agent's own garbage still holds back its scans", v, r.count())
	}
}

func TestMemoryInUseStillPauses(t *testing.T) {
	root, _ := smallService(t, 210*MiB)
	b := New()
	unused := 40 * MiB
	r := &reclaimer{unused: func() int64 { return unused }}
	// Everything allocated since the last mark turned out to be in use.
	r.release = func() { unused = 0 }
	for i := 0; i < 4; i++ {
		b.Update(r.read(root, resumeHeadroom, resumeHost))
		r.last = r.last.Add(-time.Minute)
	}
	if v := b.Snapshot(); v.Mode != "paused" || r.count() != 1 {
		t.Fatal("a full heap must pause the work and must not be collected repeatedly", v, r.count())
	}
}

func TestReleaseIsRareAndOnlyUnderPressure(t *testing.T) {
	root, set := smallService(t, 100*MiB)
	r := &reclaimer{unused: func() int64 { return 80 * MiB }, release: func() {}}
	r.read(root, resumeHeadroom, resumeHost)
	if r.count() != 0 {
		t.Fatal("collected although there was room")
	}
	set(210 * MiB)
	for i := 0; i < 5; i++ {
		r.read(root, resumeHeadroom, resumeHost)
	}
	if r.count() != 1 {
		t.Fatal("collections are not spaced out", r.count())
	}
	r.last = time.Now().Add(-releaseInterval)
	if r.read(root, resumeHeadroom, resumeHost); r.count() != 2 {
		t.Fatal("no further attempt once the interval passed", r.count())
	}
}

func TestUnusedHeapFallsAfterCollection(t *testing.T) {
	// No collection may run in between and tidy up before the measurement.
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	waste := make([]byte, 64<<20)
	runtime.KeepAlive(waste)
	before := unusedHeap()
	process.release()
	if after := unusedHeap(); before < 64*MiB || after > worthReleasing {
		t.Fatal("runtime accounting does not reflect a collection", before, after)
	}
}

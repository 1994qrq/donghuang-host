package workload

import (
	"runtime/debug"
	"runtime/metrics"
	"sync"
	"time"
)

const (
	pauseHeadroom  = 24 * MiB
	resumeHeadroom = 48 * MiB
	pauseHost      = 64 * MiB
	resumeHost     = 128 * MiB
	// Below this a collection costs more than it returns.
	worthReleasing  = 16 * MiB
	releaseInterval = 10 * time.Second
)

// Memory the Go runtime no longer needs stays charged to the service until the
// runtime hands it back, and it does that while allocating. A paused service
// hardly allocates, so on a small memory limit the agent's own garbage could
// keep background scans paused for as long as the process lived. Under
// pressure the unused part is therefore returned first and the cgroup read
// again: the decision rests on what is measured afterwards, and a heap that is
// really in use still pauses the work.
type reclaimer struct {
	mu       sync.Mutex
	last     time.Time
	releases uint64
	unused   func() int64
	release  func()
}

var process = &reclaimer{unused: unusedHeap, release: debug.FreeOSMemory}

// unusedHeap is what a collection could return at most: pages already free plus
// everything allocated since the last mark. The second part may turn out to be
// in use; right after a collection it is close to zero, which is what keeps a
// genuinely full heap from being collected over and over.
func unusedHeap() int64 {
	s := []metrics.Sample{{Name: "/memory/classes/heap/free:bytes"}, {Name: "/memory/classes/heap/objects:bytes"}, {Name: "/gc/heap/live:bytes"}}
	metrics.Read(s)
	for _, v := range s {
		if v.Value.Kind() != metrics.KindUint64 {
			return 0
		}
	}
	free, objects, live := int64(s[0].Value.Uint64()), int64(s[1].Value.Uint64()), int64(s[2].Value.Uint64())
	return free + max(0, objects-live)
}

func (r *reclaimer) read(root string, headroom, host int64) Sample {
	s := ReadSample(root)
	if !(s.Known && s.Headroom <= headroom || s.HostKnown && s.HostAvailable <= host) {
		return s
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.last.IsZero() && time.Since(r.last) < releaseInterval || r.unused() < worthReleasing {
		return s
	}
	r.release()
	r.last = time.Now()
	r.releases++
	return ReadSample(root)
}

func (r *reclaimer) count() uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.releases
}

// ReadSampleFor reads the budget for work that needs the given service headroom
// and host memory, returning unused runtime memory first when either is short.
func ReadSampleFor(root string, headroom, host int64) Sample {
	return process.read(root, headroom, host)
}

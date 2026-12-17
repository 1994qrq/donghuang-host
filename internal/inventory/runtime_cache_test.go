package inventory

import (
	"runtime"
	"testing"
	"time"
)

func cacheWithCollectibleContext(done chan struct{}) *runtimeProbeCache {
	c := &runtimeProbeContext{current: runtimeProbeCache{bytes: map[string]runtimeByteProbe{"fixture": {}}, views: map[string]RuntimeBuild{}, bindings: map[string]string{}}}
	runtime.SetFinalizer(c, func(*runtimeProbeContext) { close(done) })
	return nextRuntimeCache(c)
}

func TestRuntimeCacheDoesNotKeepCollectionContext(t *testing.T) {
	done := make(chan struct{})
	cache := cacheWithCollectibleContext(done)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		runtime.GC()
		select {
		case <-done:
			runtime.KeepAlive(cache)
			return
		case <-time.After(10 * time.Millisecond):
		}
		runtime.KeepAlive(cache)
	}
	t.Fatal("retained cache keeps the previous collection context reachable")
}

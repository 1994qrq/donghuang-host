package inventory

import (
	"context"
	"donghuang/internal/workload"
	"sync"
	"sync/atomic"
	"time"
)

type scanCache struct {
	rpmKey            string
	rpmAt             time.Time
	packages          []Package
	owners            map[string][]Package
	runtimes          *runtimeProbeCache
	runtimeCollection RuntimeCollection
	apps              *appCollector
}

// Collector serializes expensive reads. A cancelled owner releases the slot;
// other callers retry independently. Only successful, very recent evidence is
// coalesced, and the collection timestamp is never advanced on a cache hit.
type Collector struct {
	invalid   atomic.Bool
	once      sync.Once
	slot      chan struct{}
	root      string
	last      Snapshot
	cache     scanCache
	protocols map[string]protocolObservation
}

func (c *Collector) Invalidate()       { c.invalid.Store(true) }
func copySnapshot(s Snapshot) Snapshot { s.Assets = append([]Asset{}, s.Assets...); return s }
func (c *Collector) Scan(ctx context.Context, root string) (Snapshot, error) {
	// Never wait for the collector while holding a background permit. A paused
	// collector may need to reacquire that same permit before it can finish.
	workload.Release(ctx)
	c.once.Do(func() { c.slot = make(chan struct{}, 1) })
	select {
	case c.slot <- struct{}{}:
	case <-ctx.Done():
		return Snapshot{}, ctx.Err()
	}
	defer func() { <-c.slot }()
	if err := ctx.Err(); err != nil {
		return Snapshot{}, err
	}
	if err := workload.Checkpoint(ctx, "等待资产采集预算"); err != nil {
		return Snapshot{}, err
	}
	if c.root != root {
		c.cache = scanCache{}
		c.last = Snapshot{}
		c.root = root
	}
	if c.invalid.Swap(false) {
		c.cache = scanCache{}
		c.last = Snapshot{}
	}
	if !c.last.CollectedAt.IsZero() && time.Since(c.last.CollectedAt) < 15*time.Second {
		return copySnapshot(c.last), nil
	}
	result, err := scan(ctx, root, &c.cache)
	if err == nil {
		c.last = result
	}
	return copySnapshot(result), err
}

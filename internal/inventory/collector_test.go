package inventory

import (
	"context"
	"donghuang/internal/workload"
	"testing"
	"time"
)

func TestCollectorWaitNeverHoldsBudgetPermit(t *testing.T) {
	b := workload.New()
	b.Update(workload.Sample{At: time.Now(), Known: true, CPUs: 1, HostTotal: 2 << 30, HostAvailable: 512 << 20, MemoryLimit: 256 << 20, Headroom: 128 << 20})
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	owner, closeOwner := b.Task(ctx, "owner")
	defer closeOwner()
	next, closeNext := b.Task(ctx, "contender")
	defer closeNext()
	c := Collector{root: "fixture", last: Snapshot{CollectedAt: time.Now(), Assets: []Asset{{ID: "one"}}}}
	c.once.Do(func() { c.slot = make(chan struct{}, 1) })
	c.slot <- struct{}{} // The first collection keeps the collector during a pause.
	if err := workload.Checkpoint(next, "before collector"); err != nil {
		t.Fatal(err)
	}
	returned := make(chan error, 1)
	go func() { _, err := c.Scan(next, "fixture"); returned <- err }()
	// The waiting collection must release its permit, allowing the owner to resume.
	if err := workload.Checkpoint(owner, "resume"); err != nil {
		t.Fatal("crossed collector/budget wait", err)
	}
	<-c.slot
	workload.Release(owner)
	if err := <-returned; err != nil {
		t.Fatal(err)
	}
}
func TestCollectorInvalidateDoesNotReturnOldEvidence(t *testing.T) {
	c := Collector{root: "missing-fixture", last: Snapshot{CollectedAt: time.Now(), Status: "ready"}}
	c.Invalidate()
	if _, err := c.Scan(context.Background(), "missing-fixture"); err == nil {
		t.Fatal("manual rescan returned stale cached result")
	}
}

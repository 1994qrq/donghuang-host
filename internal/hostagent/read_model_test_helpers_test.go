package hostagent

import (
	"context"
	"testing"
	"time"
)

// Tests which directly seed raw fixture fields must publish their inputs just
// as real collectors do. This is setup, not a fallback in a production reader.
func publishTestReadModels(t testing.TB, a *Agent) {
	t.Helper()
	a.mu.Lock()
	inv, scan, state := a.inventory, a.vulnState, a.state
	a.mu.Unlock()
	ip, err := prepareGroupInventory(inv)
	if err != nil {
		t.Fatal(err)
	}
	vp, err := prepareGroupVulnerabilities(scan)
	if err != nil {
		t.Fatal(err)
	}
	attention := buildAttentionProjection(state, time.Now().UTC())
	a.mu.Lock()
	a.inventoryEvidenceGeneration++
	a.vulnEvidenceGeneration++
	a.combineGroupInputsLocked(ip, vp)
	a.publishStateLocked(state, attention)
	a.mu.Unlock()
	cleanupTestReadModels(t, a)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := a.buildCurrentGroup(ctx); err != nil {
		t.Fatal(err)
	}
}

func cleanupTestReadModels(t testing.TB, a *Agent) {
	t.Helper()
	t.Cleanup(func() {
		a.StopReadModels()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := a.WaitReadModels(ctx); err != nil {
			t.Errorf("read-model cleanup: %v", err)
		}
	})
}

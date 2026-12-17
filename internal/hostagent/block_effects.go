package hostagent

import (
	"context"
	"time"
)

// A block that was applied is not yet a block that worked. The kernel counts
// every packet a blocked source keeps sending and has dropped; that count is
// the evidence shown to the owner. A source that simply went away leaves a
// zero, which is reported as such and never dressed up as a success.

type BlockEffect struct {
	// Packets is the total dropped while this source was blocked, summed over
	// every block on record.
	Packets uint64 `json:"packets"`
	// Raw is the kernel counter at the last reading. The counter restarts
	// whenever the element or the table is recreated.
	Raw     uint64    `json:"raw,omitempty"`
	Since   time.Time `json:"since"`
	Updated time.Time `json:"updated"`
}

const (
	blockEffectPeriod    = 30 * time.Second
	blockEffectRetention = 7 * 24 * time.Hour
	maxBlockEffects      = 1024
)

func cloneBlockEffects(in map[string]BlockEffect) map[string]BlockEffect {
	out := make(map[string]BlockEffect, len(in))
	for source, effect := range in {
		out[source] = effect
	}
	return out
}

// mergeDropped folds one reading of the kernel counters into the record and
// reports whether anything worth saving changed.
func mergeDropped(state *State, dropped map[string]uint64, now time.Time) bool {
	if state.BlockEffects == nil {
		state.BlockEffects = map[string]BlockEffect{}
	}
	changed := false
	active := map[string]bool{}
	for index, blocks := range []map[string]time.Time{state.Blocks, state.ManualBlocks} {
		for source, until := range blocks {
			if until.After(now) || index == 1 && until.IsZero() {
				active[source] = true
			}
		}
	}
	for source := range active {
		effect, known := state.BlockEffects[source]
		current := dropped[source]
		delta := current
		if current >= effect.Raw {
			delta = current - effect.Raw
		}
		if known && delta == 0 && current == effect.Raw {
			continue
		}
		if !known {
			if len(state.BlockEffects) >= maxBlockEffects {
				continue
			}
			effect.Since = now.UTC()
		}
		effect.Packets += delta
		effect.Raw, effect.Updated = current, now.UTC()
		state.BlockEffects[source] = effect
		changed = true
	}
	for source, effect := range state.BlockEffects {
		switch {
		case active[source]:
		case now.Sub(effect.Updated) > blockEffectRetention:
			delete(state.BlockEffects, source)
			changed = true
		case effect.Raw != 0:
			// The block ended; the next one starts from a fresh counter.
			effect.Raw = 0
			state.BlockEffects[source] = effect
			changed = true
		}
	}
	return changed
}

func (a *Agent) refreshBlockEffects(ctx context.Context, now time.Time) {
	a.mu.Lock()
	firewall := a.firewall
	live := len(a.activeBlocksLocked(now)) > 0
	for _, effect := range a.currentBlockEffectsLocked() {
		live = live || effect.Raw != 0
	}
	replay := a.status.Replay
	a.mu.Unlock()
	if firewall == nil || !live || replay {
		return
	}
	dropped, counted, err := firewall.Dropped(ctx)
	if err != nil || !counted && plainBlockSets.Load() {
		return
	}
	a.processMu.Lock()
	defer a.processMu.Unlock()
	a.mu.Lock()
	if !a.status.StorageOK {
		a.mu.Unlock()
		return
	}
	state := a.stateCopyLocked(a.effectiveCursorLocked())
	if !mergeDropped(&state, dropped, now) {
		a.mu.Unlock()
		return
	}
	if !evidenceCheckpointDue(now, a.lastCursorPersist, a.bulkCheckpointInterval()) {
		// Publish only the sampled counters. Cursors and security evidence still wait for the durable checkpoint.
		a.sampledBlockEffects = cloneBlockEffects(state.BlockEffects)
		a.touchReadModelLocked()
		a.pendingState, a.pendingCursor = &state, state.Cursor
		a.mu.Unlock()
		return
	}
	a.mu.Unlock()
	_ = a.commitEvidenceFor(saveBlockEffects, state, now)
}

// MonitorBlockEffects reads the kernel's drop counters while blocks are live.
func (a *Agent) MonitorBlockEffects(ctx context.Context) {
	ticker := time.NewTicker(blockEffectPeriod)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			a.refreshProbeSampling(ctx, now.UTC())
			a.refreshBlockEffects(ctx, now.UTC())
		}
	}
}

// blockTotalsLocked sums what blocking has demonstrably done on the retained
// record: sources ever blocked, sources whose packets were dropped, and the
// packets themselves.
func (a *Agent) blockTotalsLocked() (sources, proven int, packets uint64) {
	seen := map[string]bool{}
	for _, alert := range a.state.Alerts {
		if alert.Action == "blocked" {
			seen[alert.Source] = true
		}
	}
	for _, action := range a.state.Actions {
		if action.Kind == "block" && action.Status == "applied" {
			seen[action.Source] = true
		}
	}
	for source, effect := range a.currentBlockEffectsLocked() {
		seen[source] = true
		if effect.Packets > 0 {
			proven++
			packets += effect.Packets
		}
	}
	return len(seen), proven, packets
}

func (a *Agent) currentBlockEffectsLocked() map[string]BlockEffect {
	if a.sampledBlockEffects != nil {
		return a.sampledBlockEffects
	}
	return a.state.BlockEffects
}

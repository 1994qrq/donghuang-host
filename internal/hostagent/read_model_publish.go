package hostagent

import (
	"context"
	"reflect"
	"time"
)

// publishStateLocked is the sole runtime durable-State exchange. The caller
// owns processMu, prepared attention outside a.mu and already persisted state.
func (a *Agent) publishStateLocked(state State, attention *attentionProjection) {
	a.state = state
	a.sampledBlockEffects = nil
	a.readStateGeneration++
	a.touchReadModelLocked()
	if attention != nil {
		attention.Epoch = a.ReadModelEpoch()
		attention.Generation = a.ReadModelGeneration()
		a.attention.Store(attention)
	}
	a.requestCorrelationRefresh()
}

func cloneCorrelationLoss(loss CorrelationLossSummary) CorrelationLossSummary {
	loss.Examples = append([]CorrelationLossExample(nil), loss.Examples...)
	return loss
}

func (a *Agent) refreshAttentionClock(ctx context.Context, now time.Time) {
	if err := a.mu.LockContext(ctx, time.Second); err != nil {
		return
	}
	state, generation := a.state, a.readStateGeneration
	a.mu.Unlock()
	view := buildAttentionProjection(state, now)
	if err := a.mu.LockContext(ctx, time.Second); err != nil {
		return
	}
	defer a.mu.Unlock()
	if a.readStateGeneration != generation {
		return
	}
	if old := a.attention.Load(); old != nil && (old.Counts != view.Counts || !reflect.DeepEqual(old.Items, view.Items) || old.CountsComplete != view.CountsComplete || old.ItemsTotal != view.ItemsTotal) {
		a.touchReadModelLocked()
	}
	view.Epoch, view.Generation = a.ReadModelEpoch(), a.ReadModelGeneration()
	a.attention.Store(view)
}

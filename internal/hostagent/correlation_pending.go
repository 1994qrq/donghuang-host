package hostagent

import (
	"context"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type correlationDelta struct {
	id, expected, state, detail string
	basis                       string
	viewKey                     string
	rows                        []correlationRisk
	at                          time.Time
	stateGeneration             uint64
}

// A pending evaluation owns only bounded correlation facts. In particular it
// cannot pin a full FindingCore while it waits for a State or disk transaction.
func correlationViewFacts(view *groupReadView) *groupReadView {
	if view == nil {
		return nil
	}
	return &groupReadView{key: view.key, coreBasis: view.coreBasis, runtimeBasis: view.runtimeBasis,
		proofBasis: view.proofBasis, completed: view.completed, collected: view.collected,
		assets: view.assets, positive: view.positive}
}

type correlationCoordinator struct {
	init        sync.Mutex
	closed      atomic.Bool
	dirty       atomic.Bool
	runtime     atomic.Pointer[groupRuntime]
	mu          sync.Mutex
	deltas      map[string]correlationDelta
	lastView    string
	lastState   uint64
	lastCurrent bool
}

func correlationBasisKey(b *CorrelationBasis) string {
	if b == nil {
		return ""
	}
	value := struct {
		Rules, Core, Runtime, Proof string
		Completed, Collected        time.Time
		Fresh                       bool
		Assets                      []correlationAssetBind
	}{b.RulesVersion, b.CoreDigest, b.RuntimeDigest, b.ProofDigest, b.Completed, b.CollectedAt, b.AssetFresh, b.Assets}
	key, err := readModelCanonicalDigest(value)
	if err != nil {
		return ""
	}
	return key
}

func correlationRecordDigest(alert Alert, review AlertReview) string {
	value := struct {
		Alert  Alert
		Review AlertReview
	}{alert, review}
	key, err := readModelExactDigest(value)
	if err != nil {
		return ""
	}
	return key
}

func (a *Agent) correlationBasisLocked(ev Event, now time.Time) *CorrelationBasis {
	input := a.groupInputs
	if input == nil {
		return nil
	}
	when := ev.Time
	if when.IsZero() {
		when = now
	}
	collected := input.inventory.runtime.CollectedAt
	b := &CorrelationBasis{RulesVersion: correlationRulesVersion, CoreDigest: input.coreBasis,
		RuntimeDigest: input.inventory.runtimeBasis, ProofDigest: input.vulnerabilities.proofBasis,
		Completed: input.vulnerabilities.completed, CollectedAt: collected, EventTime: when, QueuedAt: now,
		EventID: ev.ID, OriginEpoch: input.epoch, OriginGeneration: a.ReadModelGeneration(),
		AssetFresh: !collected.IsZero() && !collected.After(when.Add(time.Second)) && when.Sub(collected) <= 5*time.Minute}
	for _, id := range ev.AssetIDs {
		if len(b.Assets) >= 16 {
			break
		}
		bind, ok := input.inventory.assets[id]
		if !ok {
			bind.ID = id
		}
		bind.Scan = input.vulnerabilities.assets[id]
		b.Assets = append(b.Assets, bind)
	}
	return b
}

func comparableCorrelationBasis(view *groupReadView, b *CorrelationBasis) bool {
	if view == nil || b == nil || b.RulesVersion != correlationRulesVersion || b.CoreDigest == "" ||
		b.CoreDigest != view.coreBasis || b.RuntimeDigest != view.runtimeBasis || b.ProofDigest != view.proofBasis || !b.Completed.Equal(view.completed) {
		return false
	}
	for _, bind := range b.Assets {
		if current, ok := view.assets[bind.ID]; !ok || current != bind {
			return false
		}
	}
	return true
}

func positiveCorrelationRows(view *groupReadView, b *CorrelationBasis) []correlationRisk {
	rows := []correlationRisk{}
	seen := map[string]bool{}
	if view == nil || b == nil {
		return rows
	}
	for _, bind := range b.Assets {
		for _, risk := range view.positive[bind.ID] {
			if seen[risk.Evidence.FindingID] {
				continue
			}
			seen[risk.Evidence.FindingID] = true
			rows = append(rows, risk)
			if len(rows) == 8 {
				return rows
			}
		}
	}
	return rows
}

func decideCorrelation(view *groupReadView, alert Alert, now time.Time) correlationDelta {
	delta := correlationDelta{id: alert.ID, basis: correlationBasisKey(alert.CorrelationBasis), at: now}
	if view != nil {
		delta.viewKey = view.key
	}
	b := alert.CorrelationBasis
	switch {
	case !alert.CorrelationDeadline.IsZero() && !now.Before(alert.CorrelationDeadline):
		delta.state, delta.detail = "unresolved_timeout", "关联等待已超过10分钟；基础告警仍需核验，未作无风险结论"
	case b == nil || b.RulesVersion != correlationRulesVersion:
		delta.state, delta.detail = "unresolved_evidence_changed", "历史关联缺少可比较的证据身份，需要重新核验"
	case view == nil:
		return delta
	case !comparableCorrelationBasis(view, b):
		delta.state, delta.detail = "unresolved_evidence_changed", "版本或资产证据已经变化，不能把新证据当作原事件时的结论"
	case view.completed.IsZero():
		delta.state, delta.detail = "unresolved_no_scan", "尚无已完成漏洞扫描，不能将空结果解释为没有风险"
	case !b.AssetFresh:
		delta.state, delta.detail = "current_recheck", "事件时的资产证据已过期；本次仅作当前再核验，不证明事件发生时的版本风险"
		if !view.collected.After(now.Add(time.Second)) && now.Sub(view.collected) <= 5*time.Minute {
			delta.rows = positiveCorrelationRows(view, b)
		}
	default:
		delta.rows = positiveCorrelationRows(view, b)
		if len(delta.rows) > 0 {
			delta.state, delta.detail = "at_event", "按同一资产与可比较证据补充事件时正向风险关联，不代表利用成功或当前处置授权"
		} else {
			delta.state, delta.detail = "completed_no_positive_match", "本次可比较证据未新增正向版本风险关联；不代表安全、已修复或已排除漏洞"
		}
	}
	for i := range delta.rows {
		delta.rows[i].Evidence.BasisDigest = delta.basis
		if b != nil {
			delta.rows[i].Evidence.BasisTime = b.EventTime
		}
		if delta.state == "current_recheck" {
			delta.rows[i].Evidence.Relationship = "current_recheck_only"
		}
	}
	return delta
}

func applyCorrelationDelta(alert *Alert, delta correlationDelta) {
	alert.CorrelationState, alert.CorrelationDetail, alert.CorrelationUpdatedAt = delta.state, delta.detail, delta.at
	if len(delta.rows) == 0 {
		return
	}
	alert.FindingIDs = append([]string(nil), alert.FindingIDs...)
	alert.RiskEvidence = append([]RiskEvidence(nil), alert.RiskEvidence...)
	for _, risk := range delta.rows {
		if !stringIn(alert.FindingIDs, risk.Evidence.FindingID) {
			alert.FindingIDs = append(alert.FindingIDs, risk.Evidence.FindingID)
			alert.RiskEvidence = append(alert.RiskEvidence, risk.Evidence)
		}
		if alertSeverity(alert.Severity) < alertSeverity("high") {
			alert.Severity = "high"
		}
		if risk.KEV {
			alert.Severity = "critical"
		}
	}
	alert.Summary = "存在版本风险的对外监听服务同时出现探测特征"
	alert.Recommendation = "核对来源与业务影响；管理员确认后限制该服务端口的允许来源，并设置到期恢复"
	if alert.Action == "protected" {
		alert.Recommendation = "核对此次管理来源的活动，检查关联服务的版本和配置，按需修复并复扫；东皇钟的来源限制不拦截管理白名单。"
	}
	// Correlation adds evidence and a recommendation, never a firewall receipt.
	if alert.Action == "observe" || alert.Action == "" {
		alert.ActionDetail = "按同一直接运行资产关联，不代表探测已命中列出的 CVE；未确认失陷"
	}
	alert.Compromise = "unconfirmed"
}

func correlationDeltaRank(state string) int {
	switch state {
	case "at_event":
		return 5
	case "current_recheck":
		return 4
	case "completed_no_positive_match":
		return 3
	default:
		return 1
	}
}

func (a *Agent) queueCorrelationForView(ctx context.Context, view *groupReadView) error {
	if view == nil {
		return nil
	}
	view = correlationViewFacts(view)
	if err := waitForBackgroundLock(ctx, a.mu.TryLock); err != nil {
		return err
	}
	state, generation := a.state, a.readStateGeneration
	current := a.groupInputs != nil && a.groupInputs.key == view.key
	a.mu.Unlock()
	c := &a.correlationReads
	if !c.beginEvaluation(view.key, generation, current) {
		return nil
	}
	rows := make([]correlationDelta, 0)
	retained := map[string]bool{}
	now := time.Now().UTC()
	for _, alert := range state.Alerts {
		if alert.CorrelationState != "pending" {
			continue
		}
		retained[alert.ID] = true
		delta := decideCorrelation(view, alert, now)
		if delta.state == "" {
			continue
		}
		if !current && (delta.state == "unresolved_evidence_changed" || delta.state == "current_recheck") {
			// The published view may predate this event's latest input basis.
			// Let the matching build finish (or the durable deadline expire),
			// while still accepting comparable at-event historical evidence.
			// A current recheck must use the current view, never an old one.
			continue
		}
		delta.expected = correlationRecordDigest(alert, state.Reviews[alert.ID])
		if delta.expected != "" {
			rows = append(rows, delta)
		}
	}
	c.mergeDeltas(generation, rows, retained)
	if len(rows) > 0 {
		a.requestCorrelationRefresh()
	}
	return nil
}

func (c *correlationCoordinator) beginEvaluation(view string, generation uint64, current bool) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.lastView == view && c.lastState == generation && c.lastCurrent == current {
		return false
	}
	// An older in-flight capture may still carry the only view matching an
	// event's original basis. Evaluate it, but never regress the state watermark.
	if generation >= c.lastState {
		c.lastView, c.lastState = view, generation
		c.lastCurrent = current
	}
	return true
}

func (c *correlationCoordinator) mergeDeltas(generation uint64, rows []correlationDelta, retained map[string]bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.deltas == nil {
		c.deltas = map[string]correlationDelta{}
	}
	for id, before := range c.deltas {
		if !retained[id] && before.stateGeneration <= generation {
			delete(c.deltas, id)
		}
	}
	for _, delta := range rows {
		delta.stateGeneration = generation
		before, exists := c.deltas[delta.id]
		if exists {
			if before.expected == delta.expected && before.basis == delta.basis {
				// Same immutable alert/review: an older view may prove the original
				// event basis even after a newer view can only say evidence changed.
				if correlationDeltaRank(before.state) > correlationDeltaRank(delta.state) {
					before.stateGeneration = max(before.stateGeneration, generation)
					c.deltas[delta.id] = before
					continue
				}
				delta.stateGeneration = max(before.stateGeneration, generation)
			} else if before.stateGeneration > generation {
				// Do not replace a newer record/review with a stale capture. Commit
				// still performs its independent exact-record CAS against disk state.
				continue
			}
		}
		if exists || len(c.deltas) < maxHostAlerts {
			c.deltas[delta.id] = delta
		}
	}
}

func (a *Agent) requestCorrelationRefresh() {
	c := &a.correlationReads
	c.dirty.Store(true)
	if runtime := c.runtime.Load(); runtime != nil {
		select {
		case runtime.wake <- struct{}{}:
		default:
		}
	}
}

func (a *Agent) startCorrelationReadModels(parent context.Context) {
	c := &a.correlationReads
	c.init.Lock()
	if c.closed.Load() || c.runtime.Load() != nil {
		c.init.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(parent)
	runtime := &groupRuntime{ctx: ctx, cancel: cancel, wake: make(chan struct{}, 1), done: make(chan struct{})}
	c.runtime.Store(runtime)
	c.init.Unlock()
	go a.runCorrelationReader(runtime)
	a.requestCorrelationRefresh()
}

func (a *Agent) stopCorrelationReadModels() {
	c := &a.correlationReads
	c.init.Lock()
	c.closed.Store(true)
	if runtime := c.runtime.Load(); runtime != nil {
		runtime.cancel()
	}
	c.init.Unlock()
}

func (a *Agent) waitCorrelationReadModels(ctx context.Context) error {
	if runtime := a.correlationReads.runtime.Load(); runtime != nil {
		select {
		case <-runtime.done:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

func (a *Agent) nextCorrelationBoundary(ctx context.Context, now time.Time) time.Time {
	if err := a.mu.LockContext(ctx, time.Second); err != nil {
		return time.Time{}
	}
	state := a.state
	a.mu.Unlock()
	var next time.Time
	add := func(at time.Time) {
		if !at.IsZero() && (next.IsZero() || at.Before(next)) {
			next = at
		}
	}
	for _, alert := range state.Alerts {
		if alert.CorrelationState == "pending" {
			add(alert.CorrelationDeadline)
		}
		if alert.Expires.After(now) {
			add(alert.Expires)
		}
	}
	for _, blocks := range []map[string]time.Time{state.Blocks, state.ManualBlocks} {
		for _, expires := range blocks {
			if expires.After(now) {
				add(expires)
			}
		}
	}
	return next
}

func (a *Agent) runCorrelationReader(runtime *groupRuntime) {
	defer close(runtime.done)
	var retry time.Time
	for {
		next := a.nextCorrelationBoundary(runtime.ctx, time.Now().UTC())
		if !retry.IsZero() && (next.IsZero() || retry.After(next)) {
			next = retry
		}
		var timer *time.Timer
		var deadline <-chan time.Time
		if !next.IsZero() {
			timer = time.NewTimer(max(0, time.Until(next)))
			deadline = timer.C
		}
		select {
		case <-runtime.ctx.Done():
			if timer != nil {
				timer.Stop()
			}
			return
		case <-runtime.wake:
			if timer != nil {
				timer.Stop()
			}
		case <-deadline:
		}
		if !retry.IsZero() && time.Now().Before(retry) {
			timer := time.NewTimer(time.Until(retry))
			select {
			case <-runtime.ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
		}
		a.correlationReads.dirty.Store(false)
		if view := correlationViewFacts(a.groupReads.published.Load()); view != nil {
			_ = a.queueCorrelationForView(runtime.ctx, view)
		}
		err := a.commitCorrelationBatch(runtime.ctx, time.Now().UTC())
		if err != nil {
			retry = time.Now().Add(5 * time.Second)
		} else {
			retry = time.Time{}
		}
		a.refreshAttentionClock(runtime.ctx, time.Now().UTC())
	}
}

func (a *Agent) commitCorrelationBatch(ctx context.Context, now time.Time) error {
	if err := a.mu.LockContext(ctx, time.Second); err != nil {
		return err
	}
	alerts := a.state.Alerts
	a.mu.Unlock()
	hasPending := false
	for _, alert := range alerts {
		hasPending = hasPending || alert.CorrelationState == "pending"
	}
	if !hasPending {
		return nil
	}
	if err := waitForLock(ctx, time.Second, a.processMu.TryLock); err != nil {
		return err
	}
	defer a.processMu.Unlock()
	if err := a.mu.LockContext(ctx, time.Second); err != nil {
		return err
	}
	if !a.status.StorageOK {
		a.mu.Unlock()
		return ErrStorageUnavailable
	}
	// This is a write transaction, deliberately based on buffered state/cursor.
	state := a.stateCopyLocked(a.effectiveCursorLocked())
	currentInputKey := ""
	if a.groupInputs != nil {
		currentInputKey = a.groupInputs.key
	}
	a.mu.Unlock()
	c := &a.correlationReads
	c.mu.Lock()
	deltas := c.deltas
	c.deltas = map[string]correlationDelta{}
	c.mu.Unlock()
	changed, requeue := false, false
	events := map[string]bool{}
	for _, event := range state.Events {
		events[event.ID] = true
	}
	for i, alert := range state.Alerts {
		if alert.CorrelationState != "pending" {
			continue
		}
		delta, available := deltas[alert.ID]
		if !alert.CorrelationDeadline.IsZero() && !now.Before(alert.CorrelationDeadline) {
			delta, available = decideCorrelation(nil, alert, now), true
		} else if available && (delta.expected == "" || delta.expected != correlationRecordDigest(alert, state.Reviews[alert.ID])) {
			continue
		}
		if !available || delta.state == "" {
			continue
		}
		if delta.state == "current_recheck" && (delta.viewKey == "" || delta.viewKey != currentInputKey) {
			// Record CAS alone cannot detect newer inventory/scan input. Recheck
			// the source view at this transaction's capture boundary; historical
			// at-event evidence intentionally remains valid across input changes.
			requeue = true
			continue
		}
		appliedPositive := false
		if basis := alert.CorrelationBasis; basis != nil && basis.EventID != "" && !events[basis.EventID] {
			markCorrelationLoss(&state, &alert, "evidence_missing", now)
		} else {
			applyCorrelationDelta(&alert, delta)
			appliedPositive = len(delta.rows) > 0
		}
		state.Alerts[i], changed = alert, true
		if state.Reviews[alert.ID].Status == "suppressed" && appliedPositive {
			// A system suppression never hides a later risk upgrade. Preserve the
			// original suppressed record and create an explicit causal escalation.
			escalated := alert
			escalated.ID = sensorID("correlation-escalation-v1", alert.ID, delta.basis)
			escalated.Time = now
			escalated.MemberIDs = append(append([]string(nil), alert.MemberIDs...), alert.ID)
			escalated.Action, escalated.ActionDetail = "observe", "关联补证发现新的版本风险；原抑制记录保留，本条需重新核验"
			exists := false
			for _, other := range state.Alerts {
				exists = exists || other.ID == escalated.ID
			}
			if !exists {
				state.Alerts = append(state.Alerts, escalated)
			}
		}
	}
	if requeue {
		// A current view may already have been evaluated while its weaker delta
		// was masked by the discarded row. Permit one fresh evaluation of that
		// same view/state instead of leaving this pending until its deadline.
		c.mu.Lock()
		c.lastView = ""
		c.mu.Unlock()
		a.requestCorrelationRefresh()
	}
	if !changed {
		return nil
	}
	trimAlerts(&state)
	if err := a.commitEvidenceFor(saveCorrelationDelta, state, now); err != nil {
		c.mu.Lock()
		if c.deltas == nil {
			c.deltas = map[string]correlationDelta{}
		}
		for id, delta := range deltas {
			if _, exists := c.deltas[id]; !exists && len(c.deltas) < maxHostAlerts {
				c.deltas[id] = delta
			}
		}
		c.mu.Unlock()
		return err
	}
	return nil
}

func markCorrelationLoss(state *State, alert *Alert, reason string, now time.Time) {
	if alert.CorrelationState != "pending" {
		return
	}
	alert.CorrelationState, alert.CorrelationDetail, alert.CorrelationUpdatedAt = "incomplete", "关联所需记录未能完整保留；基础告警需核验，不能据此确认无风险", now
	state.CorrelationLoss.Count++
	state.CorrelationLoss.LastAt = now
	state.CorrelationLoss.Examples = append(append([]CorrelationLossExample(nil), state.CorrelationLoss.Examples...), CorrelationLossExample{alert.ID, reason})
	if len(state.CorrelationLoss.Examples) > 5 {
		state.CorrelationLoss.Examples = state.CorrelationLoss.Examples[len(state.CorrelationLoss.Examples)-5:]
	}
}

func mergeableCorrelation(a, b Alert) bool {
	if a.CorrelationState == "" && b.CorrelationState == "" {
		return true
	}
	if a.CorrelationState != b.CorrelationState {
		return false
	}
	if a.CorrelationBasis == nil || b.CorrelationBasis == nil {
		return false
	}
	return correlationBasisKey(a.CorrelationBasis) == correlationBasisKey(b.CorrelationBasis) && reflect.DeepEqual(a.CorrelationBasis.Assets, b.CorrelationBasis.Assets)
}

func correlationPendingState(value string) bool {
	return value == "pending" || value == "incomplete" || strings.HasPrefix(value, "unresolved_")
}

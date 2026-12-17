package hostagent

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"strconv"
	"time"
)

const summaryRefreshFloor = 5 * time.Second
const summaryMaxDisplayAge = 30 * time.Second
const summaryMaxPollDelay = 30 * time.Second

// A published response is a complete, immutable view of one captured input.
// It is a read model only: no authorization or action code consumes this cache.
type completeSummary struct {
	body       []byte
	captured   time.Time
	completed  time.Time
	validUntil time.Time
	generation uint64
}

type summaryRefreshState struct {
	state       string
	next        time.Time
	lastError   string
	lastFailure time.Time
	// Structural failures cannot recover by rebuilding unchanged input. A
	// future business boundary or a new generation makes them eligible again.
	inputFailure     bool
	failedGeneration uint64
	validUntil       time.Time
}

type summaryNotification struct{ done chan struct{} }

type summaryRuntime struct {
	ctx    context.Context
	cancel context.CancelFunc
	wake   chan struct{}
	done   chan struct{}
	// Protected by summaryReads.init. A lazy reader can later be attached to
	// the explicit application's cancellation without restarting its work.
	parentStop func() bool
}

type summaryReadMetadata struct {
	Cached                 bool                  `json:"cached"`
	Stale                  bool                  `json:"stale"`
	StaleReasons           []string              `json:"stale_reasons"`
	ServedAt               time.Time             `json:"served_at"`
	CapturedAt             *time.Time            `json:"captured_at,omitempty"`
	CompletedAt            *time.Time            `json:"completed_at,omitempty"`
	AgeSeconds             float64               `json:"age_seconds"`
	RefreshState           string                `json:"refresh_state"`
	Phase                  string                `json:"phase,omitempty"`
	PhaseSince             *time.Time            `json:"phase_since,omitempty"`
	RetryAfter             int                   `json:"retry_after_seconds"`
	LastError              string                `json:"last_error,omitempty"`
	LastFailure            *time.Time            `json:"last_failure_at,omitempty"`
	SnapshotGeneration     uint64                `json:"snapshot_generation"`
	CurrentGeneration      uint64                `json:"current_generation"`
	ValidUntil             *time.Time            `json:"valid_until,omitempty"`
	BootEpoch              string                `json:"boot_epoch"`
	RefreshTrigger         string                `json:"refresh_trigger,omitempty"`
	NextTimeTrigger        *time.Time            `json:"next_time_trigger_at,omitempty"`
	FailureCount           uint64                `json:"failure_count"`
	LastRefreshFailure     *summaryFailureRecord `json:"last_refresh_failure,omitempty"`
	DiagnosticLogScope     string                `json:"diagnostic_log_scope"`
	DiagnosticLogDropped   uint64                `json:"diagnostic_log_dropped"`
	DiagnosticLogTruncated uint64                `json:"diagnostic_log_truncated"`
}

// StartReadModels ties the event-driven reader to the application's lifetime.
// It does not poll: writes and reads coalesce into one bounded wake-up channel.
func (a *Agent) StartReadModels(ctx context.Context) {
	a.StartGroupReadModels(ctx)
	runtime := a.ensureSummaryRuntime(ctx)
	if runtime != nil && ctx.Done() != nil {
		a.summaryReads.init.Lock()
		if !a.summaryReads.closed.Load() && runtime.parentStop == nil {
			runtime.parentStop = context.AfterFunc(ctx, a.StopReadModels)
		}
		a.summaryReads.init.Unlock()
	}
	a.requestReadModelRefresh()
}

func (a *Agent) StopReadModels() {
	g := &a.summaryReads
	g.init.Lock()
	g.closed.Store(true)
	if runtime := g.runtime.Load(); runtime != nil {
		runtime.cancel()
		if runtime.parentStop != nil {
			runtime.parentStop()
		}
	}
	g.init.Unlock()
	a.StopGroupReadModels()
}

func (a *Agent) WaitReadModels(ctx context.Context) error {
	if runtime := a.summaryReads.runtime.Load(); runtime != nil {
		select {
		case <-runtime.done:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return a.WaitGroupReadModels(ctx)
}

func (a *Agent) ensureSummaryRuntime(parent context.Context) *summaryRuntime {
	g := &a.summaryReads
	if runtime := g.runtime.Load(); runtime != nil {
		return runtime
	}
	if g.closed.Load() {
		return nil
	}
	// Do not nest summary and group lifecycle locks.
	a.StartGroupReadModels(parent)
	g.init.Lock()
	defer g.init.Unlock()
	if runtime := g.runtime.Load(); runtime != nil {
		return runtime
	}
	if g.closed.Load() {
		return nil
	}
	ctx, cancel := context.WithCancel(parent)
	runtime := &summaryRuntime{ctx: ctx, cancel: cancel, wake: make(chan struct{}, 1), done: make(chan struct{})}
	g.changed.Store(&summaryNotification{done: make(chan struct{})})
	g.runtime.Store(runtime)
	go a.runSummaryReader(runtime)
	return runtime
}

// Safe while a.mu is held: neither takes a lock nor waits for a builder.
// A dirty bit alone is not freshness: readers compare the captured generation.
func (a *Agent) requestReadModelRefresh() {
	a.summaryReads.dirty.Store(true)
	if runtime := a.summaryReads.runtime.Load(); runtime != nil {
		select {
		case runtime.wake <- struct{}{}:
		default:
		}
	}
}

// Read traffic alone must not keep the expensive builder permanently busy.
// Writes always signal directly; a quiet read rechecks at its display-age or
// actual business-time boundary. In-flight work already owns that refresh.
func (a *Agent) shouldRefreshSummary(now time.Time) bool {
	g := &a.summaryReads
	if state := g.progress.Load(); state != nil {
		if state.state == "running" {
			return false
		}
		if state.state == "failed" {
			if state.inputFailure {
				return state.failedGeneration != a.ReadModelGeneration() ||
					(!state.validUntil.IsZero() && !now.Before(state.validUntil))
			}
			return !now.Before(state.next)
		}
	}
	value := g.snapshot.Load()
	if value == nil || value.generation != a.ReadModelGeneration() ||
		(!value.validUntil.IsZero() && !now.Before(value.validUntil)) {
		return true
	}
	// An old display remains explicitly stale, but age alone must not keep a
	// slow host computing at a 50% duty cycle. Real writes/expiry bypass this.
	return !now.Before(value.captured.Add(summaryMaxDisplayAge)) && !now.Before(summaryAgeRetryAt(value))
}

func summaryAgeRetryAt(value *completeSummary) time.Time {
	return value.completed.Add(max(summaryMaxDisplayAge, 2*max(0, value.completed.Sub(value.captured))))
}

func (a *Agent) notifySummaryReaders() {
	old := a.summaryReads.changed.Swap(&summaryNotification{done: make(chan struct{})})
	if old != nil {
		close(old.done)
	}
}

func (a *Agent) runSummaryReader(runtime *summaryRuntime) {
	g := &a.summaryReads
	defer close(runtime.done)
	defer func() {
		g.progress.Store(&summaryRefreshState{state: "failed", lastError: "后台汇总已停止，当前状态需要重新核对", lastFailure: time.Now().UTC()})
		a.notifySummaryReaders()
	}()
	failures := 0
	for {
		// Time-dependent facts can expire without a write. Schedule the next
		// captured boundary once, while respecting the same resource cooldown.
		var expiry <-chan time.Time
		var timer *time.Timer
		var next time.Time
		if snapshot := g.snapshot.Load(); snapshot != nil && snapshot.validUntil.After(snapshot.captured) {
			next = snapshot.validUntil
		}
		if state := g.progress.Load(); state != nil {
			if state.inputFailure {
				next = state.validUntil
			}
			if !next.IsZero() && state.next.After(next) {
				next = state.next
			}
		}
		if !next.IsZero() {
			timer = time.NewTimer(max(0, time.Until(next)))
			expiry = timer.C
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
		case <-expiry:
			g.dirty.Store(true)
		}
		if !g.dirty.Load() {
			continue
		}
		if state := g.progress.Load(); state != nil && time.Now().Before(state.next) {
			timer := time.NewTimer(time.Until(state.next))
			select {
			case <-runtime.ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
		}
		// Clear before capturing, never after publishing: a concurrent writer's
		// wake-up must survive this build, even when it arrives just as we finish.
		g.dirty.Store(false)
		// Initial group publication can wake us while that very generation is
		// already being captured. Coalesce such notices before another expensive
		// build. Clear first, then compare: a later writer retains its own wake.
		if !a.shouldRefreshSummary(time.Now()) {
			continue
		}
		started := time.Now()
		g.progress.Store(&summaryRefreshState{state: "running"})
		value, err := a.buildCompleteSummary(runtime.ctx)
		if runtime.ctx.Err() != nil {
			return
		}
		now := time.Now().UTC()
		cooldown := max(summaryRefreshFloor, min(time.Since(started), time.Minute))
		if err != nil {
			a.recordSummaryFailure(err)
			failures = min(failures+1, 5)
			cooldown = max(cooldown, min(time.Duration(1<<uint(failures-1))*summaryRefreshFloor, time.Minute))
			state := &summaryRefreshState{state: "failed", next: now.Add(cooldown), lastError: summaryReadFailure(err), lastFailure: now}
			var structural *summaryInputError
			if errors.As(err, &structural) {
				state.inputFailure, state.failedGeneration, state.validUntil = true, structural.generation, structural.validUntil
				if a.ReadModelGeneration() != structural.generation {
					g.dirty.Store(true)
				}
			} else {
				// One pending transient retry is retained; reads cannot hasten it.
				g.dirty.Store(true)
			}
			g.progress.Store(state)
		} else {
			failures = 0
			g.snapshot.Store(value)
			a.recoverSummaryFailure(now)
			g.progress.Store(&summaryRefreshState{state: "idle", next: now.Add(cooldown)})
			if a.ReadModelGeneration() != value.generation {
				g.dirty.Store(true)
			}
		}
		a.notifySummaryReaders()
		if g.dirty.Load() {
			a.requestReadModelRefresh()
		}
	}
}

var errSummarySize = errors.New("summary exceeds response budget")
var errSummaryShape = errors.New("summary response is incomplete")
var errSummaryValidity = errors.New("summary validity boundary is invalid")
var errSummaryEncoding = errors.New("summary response cannot be encoded")

type summaryInputError struct {
	cause      error
	generation uint64
	validUntil time.Time
}

func (e *summaryInputError) Error() string { return e.cause.Error() }
func (e *summaryInputError) Unwrap() error { return e.cause }

func summaryReadFailure(err error) string {
	if errors.Is(err, ErrHostBusy) {
		return "主机状态暂时繁忙，后台汇总将在退避后重试"
	}
	if errors.Is(err, errSummarySize) {
		return "总览超过响应预算，请通过告警或漏洞页面分页查看；相关状态变化后将重新整理"
	}
	var structural *summaryInputError
	if errors.As(err, &structural) {
		return "当前数据未能生成完整总览；相关状态变化后将重试，已有完整快照保留"
	}
	return "后台汇总未完成，将稍后重试；已有快照保留，当前状态尚待核对"
}

func (a *Agent) buildCompleteSummary(ctx context.Context) (value *completeSummary, err error) {
	g := &a.summaryReads
	attemptStarted, attemptGeneration := time.Now(), a.ReadModelGeneration()
	if err = waitForLock(ctx, 2*time.Second, g.lock.TryLock); err != nil {
		return nil, wrapSummaryFailure(err, "summary_gate_wait", attemptStarted, attemptGeneration, a.ReadModelGeneration())
	}
	started := time.Now()
	g.since.Store(started.UnixNano())
	g.phase.Store(&summaryPhase{name: "starting", since: started, worker: started.UnixNano()})
	defer func() { g.phase.Store(nil); g.since.Store(0); g.lock.Unlock() }()
	defer func() {
		if err != nil {
			phase := "unknown"
			if current := g.phase.Load(); current != nil {
				phase = current.name
			}
			err = wrapSummaryFailure(err, phase, attemptStarted, attemptGeneration, a.ReadModelGeneration())
		}
	}()
	defer func() {
		if problem := recover(); problem != nil {
			g.logDiagnostic("donghuang-summary recovered_worker_panic type=%T", problem)
			value, err = nil, errSummaryPanic
		}
	}()
	trace := newSummaryTiming()
	trace.gate = g
	defer trace.finish()
	view, captured, validUntil, generation, err := a.summarySnapshotMode(ctx, trace, backgroundReadCapture)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	inputError := func(cause error) error {
		boundary := validUntil
		if !boundary.After(captured) {
			boundary = time.Time{}
		}
		return &summaryInputError{cause: cause, generation: generation, validUntil: boundary}
	}
	if !completeSummaryShape(view) {
		return nil, inputError(errSummaryShape)
	}
	trace.phase("encoding")
	body, err := json.Marshal(view)
	trace.mark("marshal")
	if err != nil {
		return nil, inputError(errSummaryEncoding)
	}
	if len(body) > (4<<20)-(16<<10) {
		return nil, inputError(errSummarySize)
	}
	if len(body) < 2 || body[0] != '{' || body[len(body)-1] != '}' || captured.IsZero() {
		return nil, inputError(errSummaryShape)
	}
	if !validUntil.After(captured) {
		return nil, inputError(errSummaryValidity)
	}
	return &completeSummary{body: body, captured: captured, validUntil: validUntil, completed: time.Now().UTC(), generation: generation}, nil
}

func minSummaryDeadline(a, b time.Time) time.Time {
	if a.IsZero() || b.Before(a) {
		return b
	}
	return a
}

func (a *Agent) summaryMetadata(value *completeSummary) summaryReadMetadata {
	return a.summaryMetadataAt(value, time.Now().UTC())
}

func (a *Agent) summaryMetadataAt(value *completeSummary, now time.Time) summaryReadMetadata {
	g := &a.summaryReads
	meta := summaryReadMetadata{ServedAt: now, RefreshState: "running", RetryAfter: int(summaryRefreshFloor / time.Second), StaleReasons: []string{}}
	output := g.diagnosticOutput()
	meta.DiagnosticLogScope = "process"
	meta.DiagnosticLogDropped, meta.DiagnosticLogTruncated = output.dropped.Load(), output.truncated.Load()
	meta.CurrentGeneration = a.ReadModelGeneration()
	meta.BootEpoch = a.ReadModelEpoch()
	if diagnostic := g.diagnostics.Load(); diagnostic != nil {
		meta.FailureCount = diagnostic.count
		record := diagnostic.last
		meta.LastRefreshFailure = &record
	}
	if state := g.progress.Load(); state != nil {
		meta.RefreshState, meta.LastError = state.state, state.lastError
		if !state.lastFailure.IsZero() {
			meta.LastFailure = &state.lastFailure
		}
		meta.RetryAfter = max(meta.RetryAfter, int(math.Ceil(state.next.Sub(now).Seconds())))
		if state.inputFailure && state.failedGeneration == meta.CurrentGeneration && state.validUntil.After(now) {
			meta.RefreshTrigger, meta.NextTimeTrigger = "input_change_or_deadline", &state.validUntil
		} else if state.inputFailure && state.failedGeneration == meta.CurrentGeneration {
			meta.RefreshTrigger = "input_change"
		}
	}
	if value != nil {
		meta.Cached, meta.CapturedAt, meta.CompletedAt = true, &value.captured, &value.completed
		meta.SnapshotGeneration = value.generation
		if !value.validUntil.IsZero() {
			meta.ValidUntil = &value.validUntil
		}
		meta.AgeSeconds = max(0, now.Sub(value.captured).Seconds())
		meta.Stale = value.generation != meta.CurrentGeneration || !now.Before(minSummaryDeadline(value.validUntil, value.captured.Add(summaryMaxDisplayAge))) || meta.RefreshState == "failed"
		if value.generation == meta.CurrentGeneration && now.Before(value.validUntil) && meta.RefreshState != "failed" && meta.AgeSeconds >= summaryMaxDisplayAge.Seconds() {
			at := summaryAgeRetryAt(value)
			meta.RefreshTrigger, meta.NextTimeTrigger = "input_change_or_age_delay", &at
		}
	}
	if phase := g.phase.Load(); phase != nil && phase.worker == g.since.Load() {
		meta.Phase, meta.PhaseSince = phase.name, &phase.since
	}
	closed := g.closed.Load()
	if closed {
		meta.RefreshState, meta.LastError, meta.Stale = "failed", "后台汇总已停止，当前状态需要重新核对", value != nil
	}
	// Explain the unchanged stale decision with the same captured clock. Reasons
	// are additive: generation churn must not mask an expired business boundary.
	if value != nil {
		if value.generation != meta.CurrentGeneration {
			meta.StaleReasons = append(meta.StaleReasons, "generation_changed")
		}
		if !value.validUntil.IsZero() && !now.Before(value.validUntil) {
			meta.StaleReasons = append(meta.StaleReasons, "time_boundary_expired")
		}
		if !now.Before(value.captured.Add(summaryMaxDisplayAge)) {
			meta.StaleReasons = append(meta.StaleReasons, "display_age_exceeded")
		}
		if meta.RefreshState == "failed" {
			meta.StaleReasons = append(meta.StaleReasons, "refresh_failed")
		}
		if closed {
			meta.StaleReasons = append(meta.StaleReasons, "reader_stopped")
		}
	}
	// A new write may complete the next snapshot before its previous business
	// boundary. Never tell a client to disappear for an hour waiting for that
	// boundary; rebuild eligibility and polling are separate contracts.
	meta.RetryAfter = min(meta.RetryAfter, int(summaryMaxPollDelay/time.Second))
	return meta
}

func completeSummaryShape(view map[string]any) bool {
	for _, key := range []string{"outcomes", "vulnerabilities", "status", "revision", "risk", "open_alerts", "top_alerts", "event_count", "alert_count", "event_limit", "retained_since", "trend", "active_blocks", "active_port_restrictions", "server_time", "generated_at", "checks", "watermark", "surface", "web_sensor", "web_queue_dropped", "inbox", "maintenance", "stopped_services", "emergency", "protection", "posture", "remedies", "egress_watch"} {
		if _, ok := view[key]; !ok {
			return false
		}
	}
	_, transportMetadata := view["summary_read"]
	return !transportMetadata
}

func (a *Agent) writeCompleteSummary(w http.ResponseWriter, value *completeSummary) {
	meta, _ := json.Marshal(a.summaryMetadata(value))
	// Only allocate the small transport suffix. Concurrent readers borrow the
	// same immutable full body instead of copying up to 4 MiB per request.
	suffix := make([]byte, 0, len(meta)+32)
	suffix = append(suffix, `,"summary_read":`...)
	suffix = append(suffix, meta...)
	suffix = append(suffix, '}')
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Length", strconv.Itoa(len(value.body)-1+len(suffix)))
	if _, err := w.Write(value.body[:len(value.body)-1]); err != nil {
		return
	}
	_, _ = w.Write(suffix)
}

func (a *Agent) writeSummaryPreparing(w http.ResponseWriter) {
	meta := a.summaryMetadata(nil)
	code, message := "preparing", "正在后台生成首次完整总览；其他页面仍可使用"
	if meta.RefreshState == "failed" {
		code, message = "refresh_failed", meta.LastError
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Retry-After", strconv.Itoa(meta.RetryAfter))
	w.WriteHeader(http.StatusServiceUnavailable)
	writeAPI(w, map[string]any{"busy": true, "code": code, "error": message, "phase": meta.Phase, "phase_since": meta.PhaseSince,
		"retry_after_seconds": meta.RetryAfter, "summary_read": meta})
}

package hostagent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"donghuang/internal/inventory"
)

func TestSummaryBackgroundWaitKeepsCachedControlReadsFast(t *testing.T) {
	a, _ := newConfiguredAgent(t)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	initial, err := a.buildCompleteSummary(ctx)
	if err != nil {
		t.Fatal(err)
	}
	a.summaryReads.snapshot.Store(initial)
	token := strings.Repeat("synthetic-summary-", 3)
	handler := hostHandler(a, token, "127.0.0.1:18083", os.DirFS(t.TempDir()), nil)
	a.mu.Lock()
	locked := true
	defer func() {
		if locked {
			a.mu.Unlock()
		}
	}()
	a.touchReadModelLocked()
	a.ensureSummaryRuntime(context.Background())
	for until := time.Now().Add(time.Second); a.summaryReads.since.Load() == 0 && time.Now().Before(until); {
		time.Sleep(time.Millisecond)
	}
	for _, route := range []string{"/api/v1/summary", "/api/v1/attention", "/api/config"} {
		r := httptest.NewRequest("GET", "http://127.0.0.1:18083"+route, nil)
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		start := time.Now()
		handler.ServeHTTP(w, r)
		if w.Code != 200 || time.Since(start) > 250*time.Millisecond {
			t.Fatal("cached control read waited for live lock", route, w.Code, time.Since(start))
		}
	}
	time.Sleep(1200 * time.Millisecond)
	if progress := a.summaryReads.progress.Load(); progress == nil || progress.state == "failed" || a.summaryReads.diagnostics.Load() != nil {
		t.Fatal("background capture inherited the HTTP lock budget")
	}
	a.mu.Unlock()
	locked = false
	for until := time.Now().Add(3 * time.Second); a.summaryReads.snapshot.Load() == initial && time.Now().Before(until); {
		time.Sleep(5 * time.Millisecond)
	}
	if current := a.summaryReads.snapshot.Load(); current == initial || !current.captured.After(initial.captured) || a.summaryMetadata(current).FailureCount != 0 {
		t.Fatal("background did not publish a real fresh result after lock release")
	}
}

func TestSummaryBackgroundWaitCancelsWithoutRecordingFailure(t *testing.T) {
	a, _ := newConfiguredAgent(t)
	a.mu.Lock()
	a.StartReadModels(context.Background())
	a.StopReadModels()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	err := a.WaitReadModels(ctx)
	a.mu.Unlock()
	if err != nil || a.summaryReads.diagnostics.Load() != nil {
		t.Fatal("Stop did not cancel background state wait or recorded a false failure", err)
	}
}

func TestSummaryBackgroundRecapturesChangedInputsAndReleasesAttempts(t *testing.T) {
	a, _ := newConfiguredAgent(t)
	controller := &blockedSummaryController{started: make(chan struct{}), release: make(chan struct{})}
	a.services = controller
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	done := make(chan *completeSummary, 1)
	errorsOut := make(chan error, 1)
	go func() { value, err := a.buildCompleteSummary(ctx); done <- value; errorsOut <- err }()
	select {
	case <-controller.started:
	case <-time.After(time.Second):
		close(controller.release)
		t.Fatal("helper did not block capture")
	}
	root := t.TempDir()
	inv := inventory.Snapshot{CollectedAt: time.Now().UTC(), Status: "ready", Assets: []inventory.Asset{{ID: "new-input", Protocol: "tcp", Port: 8080}}}
	part, err := prepareGroupInventory(inv)
	if err != nil {
		close(controller.release)
		t.Fatal(err)
	}
	a.mu.Lock()
	a.sensorRoot = root
	a.publishInventoryReadLocked(inv, part)
	a.mu.Unlock()
	close(controller.release)
	value := <-done
	if err := <-errorsOut; err != nil {
		t.Fatal(err)
	}
	var response map[string]any
	if value == nil || json.Unmarshal(value.body, &response) != nil || response["surface"].(map[string]any)["assets"] != float64(1) || controller.calls.Load() < 2 {
		t.Fatal("mixed helper/asset input was published")
	}
	if slot := a.groupReads.published.Load().slot; slot.leases.Load() != 0 {
		t.Fatal("retry retained a core lease")
	}
}

func TestSummaryBackgroundDoesNotSwallowGroupBuildFailure(t *testing.T) {
	a := groupTestAgent(t)
	inv := a.inventory
	inv.CollectedAt = inv.CollectedAt.Add(time.Second)
	part, err := prepareGroupInventory(inv)
	if err != nil {
		t.Fatal(err)
	}
	a.mu.Lock()
	a.publishInventoryReadLocked(inv, part)
	a.mu.Unlock()
	a.groupReads.failure.Store(&groupBuildFailure{err: errEvidencePreparing, at: time.Now()})
	a.groupReads.build.Lock()
	defer a.groupReads.build.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	_, err = a.buildCompleteSummary(ctx)
	var failure *summaryBuildFailure
	if !errors.Is(err, errEvidencePreparing) || !errors.As(err, &failure) || failure.record.Code != "evidence_preparing" {
		t.Fatal("actual group failure became an indefinite background wait", err)
	}
}

type changingSummaryController struct {
	a     *Agent
	roots [2]string
	calls atomic.Int64
}

func (c *changingSummaryController) Available() bool {
	n := c.calls.Add(1)
	c.a.mu.Lock()
	c.a.sensorRoot = c.roots[n%2]
	c.a.mu.Unlock()
	return false
}
func (c *changingSummaryController) Can(string) bool                               { return false }
func (c *changingSummaryController) Request(context.Context, string, string) error { return nil }
func (c *changingSummaryController) Submit(context.Context, map[string]any) error  { return nil }

func TestSummaryConsistencyChurnBacksOffAndHTTPBudgetRemainsBounded(t *testing.T) {
	a, _ := newConfiguredAgent(t)
	controller := &changingSummaryController{a: a, roots: [2]string{t.TempDir(), t.TempDir()}}
	a.sensorRoot, a.services = controller.roots[0], controller
	ctx, cancel := context.WithTimeout(context.Background(), 350*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := a.buildCompleteSummary(ctx)
	if !errors.Is(err, context.DeadlineExceeded) || controller.calls.Load() < 2 || controller.calls.Load() > 4 || time.Since(start) < 200*time.Millisecond {
		t.Fatal("consistency retry spun or ignored lifecycle cancellation", controller.calls.Load(), err)
	}
	if view := a.groupReads.published.Load(); view != nil && view.slot.leases.Load() != 0 {
		t.Fatal("churn retained leases across attempts")
	}
	a.mu.Lock()
	request, stop := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer stop()
	start = time.Now()
	_, _, _, _, err = a.captureReadProjection(request, false)
	a.mu.Unlock()
	if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > 250*time.Millisecond {
		t.Fatal("bounded caller was switched to background waiting", err)
	}
}

type summaryFailureController struct{ fail atomic.Bool }

func (c *summaryFailureController) Available() bool {
	if c.fail.Load() {
		panic("SYNTHETIC_PRIVATE_SECRET_/private/path")
	}
	return true
}
func (c *summaryFailureController) Can(string) bool                               { return true }
func (c *summaryFailureController) Request(context.Context, string, string) error { return nil }
func (c *summaryFailureController) Submit(context.Context, map[string]any) error  { return nil }

type synchronizedSummaryLog struct {
	mu sync.Mutex
	bytes.Buffer
}

func (b *synchronizedSummaryLog) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.Buffer.Write(p)
}
func (b *synchronizedSummaryLog) text() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.Buffer.String()
}

func TestSummaryFailureDiagnosticsSurviveRecoveryAndStop(t *testing.T) {
	a, _ := newConfiguredAgent(t)
	controller := &summaryFailureController{}
	controller.fail.Store(true)
	a.services = controller
	var captured synchronizedSummaryLog
	output := attachSummaryTestOutput(t, a, func(line string) { _, _ = captured.Write([]byte(line + "\n")) })
	a.StartReadModels(context.Background())
	for until := time.Now().Add(2 * time.Second); a.summaryReads.diagnostics.Load() == nil && time.Now().Before(until); {
		time.Sleep(5 * time.Millisecond)
	}
	old := a.summaryReads.diagnostics.Load()
	if old == nil || old.count != 1 || old.last.Sequence != 1 || old.last.Code != "helper_failed" || old.last.Phase != "helper_hints" {
		t.Fatal("real helper failure lost bounded cause or phase")
	}
	controller.fail.Store(false)
	for until := time.Now().Add(7 * time.Second); time.Now().Before(until); {
		if current := a.summaryReads.diagnostics.Load(); current != nil && current.last.RecoveredAt != nil {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	value := a.summaryReads.snapshot.Load()
	meta := a.summaryMetadata(value)
	if value == nil || meta.FailureCount != 1 || meta.LastRefreshFailure == nil || meta.LastRefreshFailure.RecoveredAt == nil || meta.RefreshState == "failed" || old.last.RecoveredAt != nil {
		t.Fatal("successful recovery cleared or mutated failure history")
	}
	current := a.summaryReads.diagnostics.Load()
	a.recoverSummaryFailure(time.Now().Add(time.Hour))
	if a.summaryReads.diagnostics.Load() != current {
		t.Fatal("healthy cycles rewrote recovery time")
	}
	a.StopReadModels()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := a.WaitReadModels(ctx); err != nil {
		t.Fatal(err)
	}
	if a.summaryReads.diagnostics.Load() != current {
		t.Fatal("Stop counted a false failure")
	}
	// Diagnostic delivery is intentionally independent of read-model Stop/Wait.
	for until := time.Now().Add(time.Second); !strings.Contains(captured.text(), `refresh_failure=`) && time.Now().Before(until); {
		time.Sleep(time.Millisecond)
	}
	lines := captured.text()
	if output.dropped.Load() != 0 {
		t.Fatal("small test lost a diagnostic")
	}
	if !strings.Contains(lines, `refresh_failure=`) || !strings.Contains(lines, `"code":"helper_failed"`) || strings.Contains(lines, "SYNTHETIC_PRIVATE") || strings.Contains(lines, "/private/path") {
		t.Fatal("failure journal lacks safe diagnostics or leaked original error")
	}
	encoded, _ := json.Marshal(a.summaryMetadata(nil))
	if !bytes.Contains(encoded, []byte(`"failure_count":1`)) {
		t.Fatal("history count omitted")
	}
}

func TestSummaryFailureCodesAndAtomicSequenceAreBounded(t *testing.T) {
	var a Agent
	for _, scenario := range []struct {
		cause       error
		phase, code string
	}{
		{ErrHostBusy, "summary_gate_wait", "summary_gate_busy"}, {ErrHostBusy, "state_lock_wait", "state_lock_busy"},
		{errSummarySize, "encoding", "response_too_large"}, {errSummaryShape, "basic", "incomplete_response"}, {errSummaryEncoding, "encoding", "encoding_failed"}, {errSummaryValidity, "encoding", "invalid_validity"},
		{errSummaryPanic, "inbox", "builder_panic"}, {errors.New("SYNTHETIC_UNTRUSTED"), "SYNTHETIC_UNTRUSTED", "build_failed"},
	} {
		wrapped := wrapSummaryFailure(scenario.cause, scenario.phase, time.Now(), 1, 2)
		if !errors.Is(wrapped, scenario.cause) {
			t.Fatal("failure wrapper lost cause contract")
		}
		a.recordSummaryFailure(wrapped)
		meta := a.summaryMetadata(nil)
		if meta.LastRefreshFailure == nil || meta.LastRefreshFailure.Code != scenario.code || meta.LastRefreshFailure.Sequence != meta.FailureCount || strings.Contains(meta.LastRefreshFailure.Phase, "SYNTHETIC") {
			t.Fatal("diagnostic count/cause/phase inconsistent")
		}
	}
	var empty Agent
	encoded, _ := json.Marshal(empty.summaryMetadata(nil))
	if !bytes.Contains(encoded, []byte(`"failure_count":0`)) {
		t.Fatal("zero failure count must be explicit")
	}
}

func TestSummaryStaleReasonsPreserveOriginalClockAndCombinedConditions(t *testing.T) {
	now := time.Date(2026, 11, 16, 12, 0, 0, 0, time.UTC)
	for _, scenario := range []struct {
		name            string
		age             time.Duration
		deadline        time.Time
		generation      bool
		failed, stopped bool
		want            []string
	}{
		{"fresh", time.Second, now.Add(time.Minute), false, false, false, []string{}},
		{"generation", time.Second, now.Add(time.Minute), true, false, false, []string{"generation_changed"}},
		{"no_earlier_deadline", time.Second, time.Time{}, true, false, false, []string{"generation_changed"}},
		{"boundary_exact", time.Second, now, true, false, false, []string{"generation_changed", "time_boundary_expired"}},
		{"age_before", summaryMaxDisplayAge - time.Nanosecond, now.Add(time.Minute), false, false, false, []string{}},
		{"age_exact", summaryMaxDisplayAge, now.Add(time.Minute), false, false, false, []string{"display_age_exceeded"}},
		{"all", time.Minute, now.Add(-time.Second), true, true, true, []string{"generation_changed", "time_boundary_expired", "display_age_exceeded", "refresh_failed", "reader_stopped"}},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			var a Agent
			if scenario.generation {
				a.readGeneration.Add(1)
			}
			state := "idle"
			if scenario.failed {
				state = "failed"
			}
			a.summaryReads.progress.Store(&summaryRefreshState{state: state})
			a.summaryReads.closed.Store(scenario.stopped)
			value := &completeSummary{captured: now.Add(-scenario.age), validUntil: scenario.deadline}
			meta := a.summaryMetadataAt(value, now)
			if !reflect.DeepEqual(meta.StaleReasons, scenario.want) || meta.Stale != (len(scenario.want) > 0) || !meta.ServedAt.Equal(now) {
				t.Fatalf("stale reason changed semantics: %+v", meta)
			}
		})
	}
}

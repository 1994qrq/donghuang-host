package hostagent

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

func closeSummaryReader(t *testing.T, a *Agent) {
	t.Helper()
	a.StopReadModels()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := a.WaitReadModels(ctx); err != nil {
		t.Errorf("reader did not stop: %v", err)
	}
}

func waitCompleteSummary(t *testing.T, a *Agent) *completeSummary {
	t.Helper()
	deadline := time.After(8 * time.Second)
	for {
		notification := a.summaryReads.changed.Load()
		if snapshot := a.summaryReads.snapshot.Load(); snapshot != nil {
			return snapshot
		}
		select {
		case <-notification.done:
		case <-deadline:
			t.Fatal("complete summary was not published")
		}
	}
}

func TestSummaryRequestTimeoutDoesNotDiscardCompleteBackgroundResult(t *testing.T) {
	a, err := New(DefaultConfig(), t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	defer closeSummaryReader(t, a)
	controller := &blockedSummaryController{started: make(chan struct{}), release: make(chan struct{})}
	defer func() {
		select {
		case <-controller.release:
		default:
			close(controller.release)
		}
	}()
	a.services = controller
	w := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		a.serveSummaryBudget(w, httptest.NewRequest("GET", "/api/v1/summary", nil), 80*time.Millisecond)
		close(done)
	}()
	select {
	case <-controller.started:
	case <-time.After(time.Second):
		t.Fatal("reader did not start")
	}
	<-done
	if w.Code != 503 || bytes.Contains(w.Body.Bytes(), []byte(`"status":`)) {
		t.Fatalf("cold timeout returned a partial success: %d %s", w.Code, w.Body)
	}
	if err := a.mu.LockContext(context.Background(), 250*time.Millisecond); err != nil {
		t.Fatal("slow helper blocked a bounded state read", err)
	}
	a.mu.Unlock()
	close(controller.release)
	snapshot := waitCompleteSummary(t, a)
	var captured map[string]any
	if json.Unmarshal(snapshot.body, &captured) != nil || !completeSummaryShape(captured) {
		t.Fatal("background result is incomplete")
	}
	if controller.calls.Load() != 1 {
		t.Fatal("request timeout restarted the expensive work")
	}
	second := httptest.NewRecorder()
	a.serveSummaryBudget(second, httptest.NewRequest("GET", "/api/v1/summary", nil), time.Millisecond)
	if second.Code != 200 {
		t.Fatal("completed background result was discarded", second.Code)
	}
}

func TestSummaryCachedResponseDoesNotWaitForCurrentStateLock(t *testing.T) {
	a, err := New(DefaultConfig(), t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	defer closeSummaryReader(t, a)
	first := httptest.NewRecorder()
	a.serveSummaryBudget(first, httptest.NewRequest("GET", "/api/v1/summary", nil), 3*time.Second)
	if first.Code != 200 {
		t.Fatal(first.Code, first.Body.String())
	}
	original := a.summaryReads.snapshot.Load()
	before := append([]byte(nil), original.body...)
	a.mu.Lock()
	a.readGeneration.Add(1)
	w := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		a.serveSummaryBudget(w, httptest.NewRequest("GET", "/api/v1/summary", nil), 20*time.Millisecond)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		a.mu.Unlock()
		t.Fatal("historical display waited for the live state mutex")
	}
	a.mu.Unlock()
	var reply map[string]any
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &reply) != nil {
		t.Fatal(w.Code, w.Body.String())
	}
	meta := reply["summary_read"].(map[string]any)
	if meta["cached"] != true || meta["stale"] != true || meta["snapshot_generation"] == meta["current_generation"] {
		t.Fatal("changed live state was presented as current", meta)
	}
	delete(reply, "summary_read")
	var old map[string]any
	_ = json.Unmarshal(before, &old)
	b, _ := json.Marshal(old)
	c, _ := json.Marshal(reply)
	if !bytes.Equal(b, c) || !bytes.Equal(before, original.body) {
		t.Fatal("transport metadata changed captured content or timestamps")
	}
}

func TestSummaryStoppedCaptureHasBoundedLifecycle(t *testing.T) {
	a, err := New(DefaultConfig(), t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	a.mu.Lock()
	a.StartReadModels(context.Background())
	a.StopReadModels()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	err = a.WaitReadModels(ctx)
	a.mu.Unlock()
	if err != nil {
		t.Fatal("shutdown waited indefinitely for live state", err)
	}
	w := httptest.NewRecorder()
	a.serveSummaryBudget(w, httptest.NewRequest("GET", "/api/v1/summary", nil), time.Second)
	var reply map[string]any
	if w.Code != 503 || json.Unmarshal(w.Body.Bytes(), &reply) != nil || reply["code"] != "refresh_failed" {
		t.Fatal("stopped reader advertised that it was still preparing", w.Code, w.Body.String())
	}
}

func TestSummaryMetadataUsesCaptureTimeAndDetectsGenerationImmediately(t *testing.T) {
	a := &Agent{}
	captured := time.Now().UTC().Add(-time.Minute)
	snapshot := &completeSummary{captured: captured, completed: time.Now().UTC(), generation: a.ReadModelGeneration()}
	meta := a.summaryMetadata(snapshot)
	if !meta.Stale || meta.AgeSeconds < 59 || meta.CapturedAt == nil || !meta.CapturedAt.Equal(captured) {
		t.Fatal("completion time made old input look fresh", meta)
	}
	snapshot.captured = time.Now().UTC()
	a.readGeneration.Add(1)
	if !a.summaryMetadata(snapshot).Stale {
		t.Fatal("freshness ignored a newly published generation")
	}
	if completeSummaryShape(map[string]any{"status": Status{}, "generated_at": captured}) {
		t.Fatal("partial response passed the complete snapshot gate")
	}
}

func TestSummaryExplicitAppCancellationAlsoStopsLazyReader(t *testing.T) {
	a, err := New(DefaultConfig(), t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	defer closeSummaryReader(t, a)
	w := httptest.NewRecorder()
	a.serveSummaryBudget(w, httptest.NewRequest("GET", "/api/v1/summary", nil), 3*time.Second)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	app, cancel := context.WithCancel(context.Background())
	a.StartReadModels(app)
	cancel()
	deadline, stop := context.WithTimeout(context.Background(), time.Second)
	defer stop()
	if err := a.WaitReadModels(deadline); err != nil {
		t.Fatal("lazy reader remained detached from application cancellation", err)
	}
}

func TestSummaryPreparingResponseRetainsStallPhase(t *testing.T) {
	a, err := New(DefaultConfig(), t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	since := time.Now().Add(-31 * time.Second)
	a.summaryReads.since.Store(since.UnixNano())
	a.summaryReads.phase.Store(&summaryPhase{name: "helpers", since: since, worker: since.UnixNano()})
	for i := 0; i < 3; i++ {
		w := httptest.NewRecorder()
		a.writeSummaryPreparing(w)
		if w.Code != 503 {
			t.Fatal(w.Code)
		}
		var response struct {
			SummaryRead summaryReadMetadata `json:"summary_read"`
		}
		if json.Unmarshal(w.Body.Bytes(), &response) != nil || response.SummaryRead.Phase != "helpers" || response.SummaryRead.PhaseSince == nil || !response.SummaryRead.PhaseSince.Equal(since) {
			t.Fatal("response lost stalled worker phase", w.Body.String())
		}
	}
}

func TestSummaryRefreshFailureKeepsWholeLastGoodResponse(t *testing.T) {
	a, err := New(DefaultConfig(), t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	defer closeSummaryReader(t, a)
	w := httptest.NewRecorder()
	a.serveSummaryBudget(w, httptest.NewRequest("GET", "/api/v1/summary", nil), 3*time.Second)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	original := a.summaryReads.snapshot.Load()
	before := append([]byte(nil), original.body...)
	a.mu.Lock()
	a.services = &blockedSummaryController{crash: true}
	a.touchReadModelLocked()
	a.mu.Unlock()
	deadline := time.After(8 * time.Second)
	for {
		notification := a.summaryReads.changed.Load()
		if state := a.summaryReads.progress.Load(); state != nil && state.state == "failed" {
			break
		}
		select {
		case <-notification.done:
		case <-deadline:
			t.Fatal("failed refresh was not reported")
		}
	}
	w = httptest.NewRecorder()
	a.serveSummaryBudget(w, httptest.NewRequest("GET", "/api/v1/summary", nil), time.Millisecond)
	var reply map[string]any
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &reply) != nil {
		t.Fatal("last good result was discarded", w.Code, w.Body.String())
	}
	meta := reply["summary_read"].(map[string]any)
	if meta["refresh_state"] != "failed" || meta["stale"] != true || meta["last_error"] == "" {
		t.Fatal("refresh failure was presented as a fresh result", meta)
	}
	delete(reply, "summary_read")
	var expected map[string]any
	_ = json.Unmarshal(before, &expected)
	want, _ := json.Marshal(expected)
	got, _ := json.Marshal(reply)
	if !bytes.Equal(want, got) || !bytes.Equal(before, a.summaryReads.snapshot.Load().body) {
		t.Fatal("failed refresh mixed new partial data into the complete snapshot")
	}
}

func TestSummaryQuietReadersDoNotTriggerContinuousRebuilds(t *testing.T) {
	a, err := New(DefaultConfig(), t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	defer closeSummaryReader(t, a)
	w := httptest.NewRecorder()
	a.serveSummaryBudget(w, httptest.NewRequest("GET", "/api/v1/summary", nil), 3*time.Second)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	original := a.summaryReads.snapshot.Load()
	// Read continuously across the resource cooldown. The cooldown is not a
	// data lifetime and must not cause an otherwise idle host to recompute.
	until := time.Now().Add(summaryRefreshFloor + 250*time.Millisecond)
	for time.Now().Before(until) {
		w = httptest.NewRecorder()
		a.serveSummaryBudget(w, httptest.NewRequest("GET", "/api/v1/summary", nil), time.Millisecond)
		if w.Code != 200 || a.summaryReads.snapshot.Load() != original {
			t.Fatal("read traffic or the cooldown triggered an unnecessary rebuild")
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func TestSummaryBusinessExpiryRefreshesWithoutHTTPRequest(t *testing.T) {
	a, err := New(DefaultConfig(), t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	defer closeSummaryReader(t, a)
	expires := time.Now().UTC().Add(summaryRefreshFloor + time.Second)
	a.state.ManualBlocks = map[string]time.Time{"198.51.100.40": expires}
	w := httptest.NewRecorder()
	a.serveSummaryBudget(w, httptest.NewRequest("GET", "/api/v1/summary", nil), 3*time.Second)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	// The active block must disappear at its real expiry with no more HTTP
	// requests and no new writes to the agent.
	original := a.summaryReads.snapshot.Load()
	var first struct {
		Blocks []ActiveBlock `json:"active_blocks"`
	}
	if err := json.Unmarshal(original.body, &first); err != nil || len(first.Blocks) != 1 {
		t.Fatal("initial snapshot omitted the live block", err)
	}
	deadline := time.After(time.Until(expires) + 3*time.Second)
	for {
		notification := a.summaryReads.changed.Load()
		if value := a.summaryReads.snapshot.Load(); value != original {
			var result struct {
				Blocks []ActiveBlock `json:"active_blocks"`
			}
			if err := json.Unmarshal(value.body, &result); err != nil {
				t.Fatal(err)
			}
			if len(result.Blocks) == 0 {
				if value.captured.Before(expires) {
					t.Fatal("block vanished before its actual expiry")
				}
				return
			}
		}
		select {
		case <-notification.done:
		case <-deadline:
			t.Fatal("time-dependent state expired without a background refresh")
		}
	}
}

func TestSummaryOversizeWaitsForChangedInputThenRecovers(t *testing.T) {
	a, err := New(DefaultConfig(), t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	defer closeSummaryReader(t, a)
	large := strings.Repeat("x", 2<<20)
	a.state.Sensors.Stopped = map[string]StoppedService{
		"one.service":   {Unit: "one.service", Reason: large},
		"two.service":   {Unit: "two.service", Reason: large},
		"three.service": {Unit: "three.service", Reason: large},
	}
	w := httptest.NewRecorder()
	a.serveSummaryBudget(w, httptest.NewRequest("GET", "/api/v1/summary", nil), 3*time.Second)
	state := a.summaryReads.progress.Load()
	if w.Code != 503 || state == nil || !state.inputFailure || a.summaryReads.snapshot.Load() != nil {
		t.Fatal("oversize response was not rejected as an input failure", w.Code)
	}
	if retry, err := strconv.Atoi(w.Header().Get("Retry-After")); err != nil || retry < 5 || retry > int(summaryMaxPollDelay/time.Second) {
		t.Fatal("structural failure hides earlier recovery behind a long polling delay", w.Header(), err)
	}
	a.mu.Lock()
	a.state.Sensors.Stopped = map[string]StoppedService{}
	a.touchReadModelLocked()
	a.mu.Unlock()
	if !a.shouldRefreshSummary(time.Now()) {
		t.Fatal("changed input did not release the structural failure gate")
	}
	if value := waitCompleteSummary(t, a); !json.Valid(value.body) {
		t.Fatal("corrected input did not produce a complete result")
	}
}

func TestSummaryAgeOnlyRefreshRespectsSlowBuildCost(t *testing.T) {
	a := &Agent{}
	now := time.Now().UTC()
	value := &completeSummary{captured: now.Add(-2 * time.Minute), completed: now.Add(-time.Second), validUntil: now.Add(time.Hour)}
	a.summaryReads.snapshot.Store(value)
	a.summaryReads.progress.Store(&summaryRefreshState{state: "idle"})
	if a.shouldRefreshSummary(now) || !a.summaryMetadata(value).Stale {
		t.Fatal("a slow old display must stay marked stale without immediately recomputing unchanged input")
	}
	if meta := a.summaryMetadata(value); meta.RetryAfter > int(summaryMaxPollDelay/time.Second) || meta.NextTimeTrigger == nil {
		t.Fatal("rebuild eligibility was confused with when the client should check again", meta)
	}
	if !a.shouldRefreshSummary(summaryAgeRetryAt(value)) {
		t.Fatal("age-only retry stayed disabled after its cost-based delay")
	}
	a.readGeneration.Add(1)
	if !a.shouldRefreshSummary(now) {
		t.Fatal("cost delay concealed a newly published generation")
	}
	a.readGeneration.Store(0)
	if !a.shouldRefreshSummary(value.validUntil) {
		t.Fatal("cost delay concealed a business expiry")
	}
}

func TestSummaryStructuralFailureEligibilityHasNoWallClockTestGap(t *testing.T) {
	// A fixed clock avoids silently skipping the assertion near an hour boundary
	// in the real oversized-response test above.
	a := &Agent{}
	now := time.Date(2030, 1, 2, 3, 0, 0, 0, time.UTC)
	state := &summaryRefreshState{state: "failed", inputFailure: true, next: now.Add(5 * time.Second), validUntil: now.Add(time.Hour)}
	a.summaryReads.progress.Store(state)
	for _, elapsed := range []time.Duration{6 * time.Second, 70 * time.Second, 59 * time.Minute} {
		if a.shouldRefreshSummary(now.Add(elapsed)) {
			t.Fatalf("unchanged structural failure became eligible after %s", elapsed)
		}
	}
	if !a.shouldRefreshSummary(state.validUntil) {
		t.Fatal("business boundary did not release the failure gate")
	}
	a.readGeneration.Add(1)
	if !a.shouldRefreshSummary(now.Add(time.Second)) {
		t.Fatal("new generation did not release the failure gate")
	}
}

type summaryCountingWriter struct {
	header  http.Header
	written int
}

func (w *summaryCountingWriter) Header() http.Header { return w.header }
func (w *summaryCountingWriter) WriteHeader(int)     {}
func (w *summaryCountingWriter) Write(data []byte) (int, error) {
	w.written += len(data)
	return len(data), nil
}

func TestSummaryCachedTransportDoesNotCopyLargeBodyPerReader(t *testing.T) {
	a := &Agent{}
	a.ReadModelEpoch()
	now := time.Now().UTC()
	value := &completeSummary{body: []byte(`{"large":"` + strings.Repeat("x", 2<<20) + `"}`), captured: now, completed: now, validUntil: now.Add(time.Hour)}
	w := &summaryCountingWriter{header: http.Header{}}
	result := testing.Benchmark(func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			w.written = 0
			a.writeCompleteSummary(w, value)
		}
	})
	if result.AllocedBytesPerOp() > 128<<10 {
		t.Fatalf("cached readers copied the full body: %d allocated bytes per reply", result.AllocedBytesPerOp())
	}
	length, err := strconv.Atoi(w.Header().Get("Content-Length"))
	if err != nil || length != w.written || length <= len(value.body) {
		t.Fatal("streamed immutable body and metadata have an incorrect length", length, w.written, err)
	}
}

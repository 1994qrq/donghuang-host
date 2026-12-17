package hostagent

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"
)

func attachSummaryTestOutput(t *testing.T, a *Agent, write func(string)) *summaryDiagnosticOutput {
	t.Helper()
	if a.summaryReads.runtime.Load() != nil || a.summaryReads.since.Load() != 0 {
		t.Fatal("test sink must be attached before starting a reader")
	}
	output := newSummaryDiagnosticOutput(write)
	a.summaryReads.logOutput = output
	t.Cleanup(func() {
		a.StopReadModels()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := a.WaitReadModels(ctx); err != nil {
			t.Error(err)
			return
		}
		// No producers remain. An unused lazy sink has no worker to drain.
		output.once.Do(func() { close(output.done) })
		close(output.queue)
		select {
		case <-output.done:
		case <-ctx.Done():
			t.Error("private diagnostic worker did not drain")
		}
	})
	return output
}

type blockedSummaryLogWriter struct {
	entered, release chan struct{}
	once             sync.Once
}

func (w *blockedSummaryLogWriter) Write(p []byte) (int, error) {
	w.once.Do(func() { close(w.entered) })
	<-w.release
	return len(p), nil
}

func waitSummaryTest(t *testing.T, description string, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal(description)
	}
}

// Run with the real process outlet and standard logger in a separate process:
// no package-global logger mutation can race unrelated tests or their workers.
func TestSummaryBlockedStandardLoggerDoesNotBlockReadsPublishOrStop(t *testing.T) {
	if os.Getenv("DONGHUANG_SUMMARY_BLOCKED_LOG_CHILD") != "1" {
		exe, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, exe, "-test.run=^TestSummaryBlockedStandardLoggerDoesNotBlockReadsPublishOrStop$", "-test.count=1", "-test.v")
		cmd.Env = append(os.Environ(), "DONGHUANG_SUMMARY_BLOCKED_LOG_CHILD=1")
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("isolated default logger regression: %v\n%s", err, output)
		}
		return
	}
	a, _ := newConfiguredAgent(t)
	initial, err := a.buildCompleteSummary(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	a.summaryReads.snapshot.Store(initial)
	controller := &blockedSummaryController{started: make(chan struct{}), release: make(chan struct{})}
	a.services = controller
	writer := &blockedSummaryLogWriter{entered: make(chan struct{}), release: make(chan struct{})}
	old := log.Writer()
	log.SetOutput(writer)
	defer log.SetOutput(old)
	defer close(writer.release)
	processSummaryDiagnostics.submit("donghuang-summary synthetic blocked writer regression")
	waitSummaryTest(t, "standard logger did not enter controlled Write", writer.entered)
	// Exercise the slow-holder branch used by both summary capture and group
	// publication, without relying on scheduler timing or retaining a large lock.
	a.mu.Lock()
	a.touchReadModelLocked()
	a.mu.entered = time.Now().Add(-time.Second)
	unlocked := make(chan struct{})
	go func() { a.mu.Unlock(); close(unlocked) }()
	waitSummaryTest(t, "slow-holder diagnostic delayed state unlock return", unlocked)
	a.StartReadModels(context.Background())
	waitSummaryTest(t, "background helper did not start", controller.started)
	// Simulate an old in-flight worker without a thirty-second test sleep.
	a.summaryReads.since.Store(time.Now().Add(-31 * time.Second).UnixNano())
	token := strings.Repeat("synthetic-summary-", 3)
	handler := hostHandler(a, token, "127.0.0.1:18083", os.DirFS(t.TempDir()), nil)
	for _, path := range []string{"/api/v1/summary", "/api/v1/attention", "/api/config"} {
		done := make(chan struct{})
		w := httptest.NewRecorder()
		go func() {
			r := httptest.NewRequest("GET", "http://127.0.0.1:18083"+path, nil)
			r.Header.Set("Authorization", "Bearer "+token)
			handler.ServeHTTP(w, r)
			close(done)
		}()
		waitSummaryTest(t, path+" waited for diagnostic output", done)
		if w.Code != 200 || !json.Valid(w.Body.Bytes()) {
			t.Fatal(path, w.Code, w.Body.String())
		}
	}
	// Force the real timing diagnostic, while the writer stays blocked throughout
	// the assertions. No replacement output is injected into this Agent.
	time.Sleep(300 * time.Millisecond)
	close(controller.release)
	for until := time.Now().Add(2 * time.Second); a.summaryReads.snapshot.Load() == initial && time.Now().Before(until); {
		time.Sleep(time.Millisecond)
	}
	if current := a.summaryReads.snapshot.Load(); current == initial || !current.captured.After(initial.captured) {
		t.Fatal("timing output delayed snapshot publication")
	}
	summaryGateIdle(t, a)
	a.StopReadModels()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := a.WaitReadModels(ctx); err != nil {
		t.Fatal("Stop/Wait depended on diagnostic flush", err)
	}

	// The real failure path must store its atomic history and stop as well.
	b, _ := newConfiguredAgent(t)
	failure := &summaryFailureController{}
	failure.fail.Store(true)
	b.services = failure
	b.StartReadModels(context.Background())
	for until := time.Now().Add(2 * time.Second); b.summaryReads.diagnostics.Load() == nil && time.Now().Before(until); {
		time.Sleep(time.Millisecond)
	}
	if d := b.summaryReads.diagnostics.Load(); d == nil || d.count != 1 || d.last.Code != "helper_failed" {
		t.Fatal("failure history waited for logger")
	}
	if b.groupReads.published.Load() == nil {
		for until := time.Now().Add(time.Second); b.groupReads.published.Load() == nil && time.Now().Before(until); {
			time.Sleep(time.Millisecond)
		}
		if b.groupReads.published.Load() == nil {
			t.Fatal("group publication waited for blocked diagnostics")
		}
	}
	b.StopReadModels()
	stopCtx, stopCancel := context.WithTimeout(context.Background(), time.Second)
	defer stopCancel()
	if err := b.WaitReadModels(stopCtx); err != nil {
		t.Fatal("failure path Stop/Wait depended on logger", err)
	}
}

func TestSummaryDiagnosticQueueBoundedAndLossVisible(t *testing.T) {
	var a Agent
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	var writes atomic.Int64
	var active atomic.Int64
	var peak atomic.Int64
	var lines synchronizedSummaryLog
	o := attachSummaryTestOutput(t, &a, func(line string) {
		if n := active.Add(1); n > peak.Load() {
			peak.Store(n)
		}
		once.Do(func() { close(entered) })
		<-release
		_, _ = lines.Write([]byte(line + "\n"))
		writes.Add(1)
		active.Add(-1)
	})
	defer close(release)
	o.submit("first")
	waitSummaryTest(t, "private logger not started", entered)
	for i := 0; i < summaryDiagnosticCapacity; i++ {
		// The one-byte prefix puts the cutoff inside a three-byte rune, so
		// removing the UTF-8 boundary rollback would make this test fail.
		o.submit("a" + strings.Repeat("界", summaryDiagnosticMaxBytes))
	}
	for i := 0; i < 25; i++ {
		a.recordSummaryFailure(wrapSummaryFailure(errors.New("PRIVATE_NOT_LOGGED"), "inbox", time.Now(), 1, 1))
	}
	meta := a.summaryMetadata(nil)
	if meta.DiagnosticLogScope != "process" || meta.DiagnosticLogDropped != 25 || meta.DiagnosticLogTruncated != summaryDiagnosticCapacity || meta.FailureCount != 25 || meta.LastRefreshFailure == nil || meta.LastRefreshFailure.Sequence != 25 {
		t.Fatalf("diagnostic loss erased history or was not observable: %+v", meta)
	}
	if len(o.queue) != summaryDiagnosticCapacity || active.Load() != 1 || writes.Load() != 0 {
		t.Fatal("diagnostic work is not bounded behind one worker")
	}
	for _, line := range drainSummaryQueueForTest(o) {
		if len(line) > summaryDiagnosticMaxBytes || !utf8.ValidString(line) || !strings.Contains(line, "[diagnostic truncated]") || strings.Contains(line, "PRIVATE_NOT_LOGGED") {
			t.Fatal("invalid bounded log record")
		}
	}
	if peak.Load() != 1 {
		t.Fatal("more than one diagnostic worker")
	}
}

func drainSummaryQueueForTest(o *summaryDiagnosticOutput) []string {
	var out []string
	for {
		select {
		case line := <-o.queue:
			out = append(out, line)
		default:
			return out
		}
	}
}

type panicSummaryCaptureContext struct {
	context.Context
	calls atomic.Int64
}

func (c *panicSummaryCaptureContext) Err() error {
	if c.calls.Add(1) == 2 {
		panic("SYNTHETIC_SECRET_NOT_FOR_LOG")
	}
	return c.Context.Err()
}

func TestSummaryBuilderPanicDiagnosticDoesNotWaitOrLeak(t *testing.T) {
	a, _ := newConfiguredAgent(t)
	var captured synchronizedSummaryLog
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	o := attachSummaryTestOutput(t, a, func(line string) {
		once.Do(func() { close(entered) })
		<-release
		_, _ = captured.Write([]byte(line + "\n"))
	})
	var released sync.Once
	defer released.Do(func() { close(release) })
	o.submit("occupied")
	waitSummaryTest(t, "private logger not occupied", entered)
	done := make(chan struct{})
	var failure error
	go func() {
		_, failure = a.buildCompleteSummary(&panicSummaryCaptureContext{Context: context.Background()})
		close(done)
	}()
	waitSummaryTest(t, "builder panic waited for diagnostic output", done)
	if !errors.Is(failure, errSummaryPanic) {
		t.Fatal("builder did not contain panic", failure)
	}
	a.recordSummaryFailure(failure)
	if m := a.summaryMetadata(nil); m.FailureCount != 1 || m.LastRefreshFailure.Code != "builder_panic" {
		t.Fatal("panic lost failure history")
	}
	summaryGateIdle(t, a)
	released.Do(func() { close(release) })
	for until := time.Now().Add(time.Second); !strings.Contains(captured.text(), "refresh_failure=") && time.Now().Before(until); {
		time.Sleep(time.Millisecond)
	}
	if text := captured.text(); !strings.Contains(text, "type=string") || strings.Contains(text, "SYNTHETIC_SECRET") {
		t.Fatal("panic type diagnostic missing or exposed original panic", text)
	}
}

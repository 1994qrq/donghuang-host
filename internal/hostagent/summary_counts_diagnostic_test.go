package hostagent

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

func summaryCountDiagnostic(t *testing.T, a *Agent, trace *summaryTiming) <-chan string {
	t.Helper()
	lines := make(chan string, 1)
	attachSummaryTestOutput(t, a, func(line string) { lines <- line })
	trace.gate = &a.summaryReads
	trace.start = time.Now().Add(-time.Second)
	return lines
}

func readSummaryCountDiagnostic(t *testing.T, lines <-chan string) map[string]any {
	t.Helper()
	select {
	case line := <-lines:
		const prefix = "donghuang-summary timing="
		if !strings.HasPrefix(line, prefix) || len(line) > summaryDiagnosticMaxBytes {
			t.Fatalf("invalid or oversized timing diagnostic: %q", line)
		}
		var result map[string]any
		if err := json.Unmarshal([]byte(strings.TrimPrefix(line, prefix)), &result); err != nil {
			t.Fatal(err)
		}
		return result
	case <-time.After(2 * time.Second):
		t.Fatal("timing diagnostic was not delivered")
		return nil
	}
}

// Replace the live roots once the accepted capture has bound its diagnostic
// counts, before summaryLocked derives anything from that immutable projection.
type summaryCountsContext struct {
	context.Context
	a     *Agent
	trace *summaryTiming
	once  sync.Once
	moved bool
}

func (c *summaryCountsContext) Err() error {
	if c.trace.inputCountsAvailable {
		c.once.Do(func() {
			c.a.mu.Lock()
			state := c.a.state
			state.Events = make([]Event, 9)
			state.Alerts = make([]Alert, 6)
			c.a.state = state
			c.a.mu.Unlock()
			c.moved = true
		})
	}
	return c.Context.Err()
}

func TestSummaryInputCountsBindAcceptedProjection(t *testing.T) {
	a, _ := newConfiguredAgent(t)
	a.state.Events = []Event{{ID: "old-event-1"}, {ID: "old-event-2"}}
	a.state.Alerts = []Alert{{ID: "old-alert-1", Kind: "port_scan", Severity: "low"}}
	publishTestReadModels(t, a)
	trace := newSummaryTiming()
	lines := summaryCountDiagnostic(t, a, trace)
	ctx := &summaryCountsContext{Context: context.Background(), a: a, trace: trace}
	view, _, _, _, err := a.summarySnapshot(ctx, trace)
	if err != nil {
		t.Fatal(err)
	}
	if !ctx.moved || view["event_count"] != 2 || view["alert_count"] != 1 {
		t.Fatalf("summary did not retain captured roots: moved=%v events=%v alerts=%v", ctx.moved, view["event_count"], view["alert_count"])
	}
	a.mu.Lock()
	liveEvents, liveAlerts := len(a.state.Events), len(a.state.Alerts)
	a.mu.Unlock()
	if liveEvents != 9 || liveAlerts != 6 || !trace.inputCountsAvailable || trace.events != 2 || trace.alerts != 1 {
		t.Fatalf("counts did not bind the summary projection: live=%d/%d diagnostic=%d/%d available=%v", liveEvents, liveAlerts, trace.events, trace.alerts, trace.inputCountsAvailable)
	}
	trace.finish()
	diagnostic := readSummaryCountDiagnostic(t, lines)
	if diagnostic["input_counts_available"] != true || diagnostic["events"] != float64(2) || diagnostic["alerts"] != float64(1) {
		t.Fatal(diagnostic)
	}
}

func TestSummaryInputCountsEmptyCaptureIsMeasured(t *testing.T) {
	a, _ := newConfiguredAgent(t)
	trace := newSummaryTiming()
	lines := summaryCountDiagnostic(t, a, trace)
	view, _, _, _, err := a.summarySnapshot(context.Background(), trace)
	if err != nil || view["event_count"] != 0 || view["alert_count"] != 0 {
		t.Fatal(view, err)
	}
	trace.finish()
	diagnostic := readSummaryCountDiagnostic(t, lines)
	if diagnostic["input_counts_available"] != true || diagnostic["events"] != float64(0) || diagnostic["alerts"] != float64(0) {
		t.Fatal("a genuinely empty capture must remain distinguishable from unavailable counts", diagnostic)
	}
}

func TestSummaryInputCountsUnavailableBeforeAcceptedCapture(t *testing.T) {
	for _, scenario := range []string{"helper_failed", "groups_stopped", "root_changed"} {
		t.Run(scenario, func(t *testing.T) {
			a, _ := newConfiguredAgent(t)
			a.state.Events = []Event{{ID: "not-captured"}}
			a.state.Alerts = []Alert{{ID: "not-captured"}}
			trace := newSummaryTiming()
			lines := summaryCountDiagnostic(t, a, trace)
			switch scenario {
			case "helper_failed":
				controller := &summaryFailureController{}
				controller.fail.Store(true)
				a.services = controller
			case "groups_stopped":
				a.groupReads.closed.Store(true)
			case "root_changed":
				controller := &changingSummaryController{a: a, roots: [2]string{t.TempDir(), t.TempDir()}}
				a.sensorRoot, a.services = controller.roots[0], controller
			}
			_, _, _, _, err := a.summarySnapshot(context.Background(), trace)
			if err == nil || trace.inputCountsAvailable {
				t.Fatalf("unaccepted capture reported measured input: err=%v trace=%+v", err, trace)
			}
			if scenario == "root_changed" && !errors.Is(err, errEvidencePreparing) {
				t.Fatal("expected inconsistent roots to exhaust bounded capture", err)
			}
			trace.finish()
			diagnostic := readSummaryCountDiagnostic(t, lines)
			_, hasEvents := diagnostic["events"]
			_, hasAlerts := diagnostic["alerts"]
			if diagnostic["input_counts_available"] != false || hasEvents || hasAlerts {
				t.Fatal("unavailable input must not be reported as zero", diagnostic)
			}
		})
	}
}

func TestSummaryInputCountsNilTrace(t *testing.T) {
	a, _ := newConfiguredAgent(t)
	a.state.Events = []Event{{ID: "nil-trace-event"}}
	view, _, _, _, err := a.summarySnapshot(context.Background(), nil)
	if err != nil || view["event_count"] != 1 {
		t.Fatal(view, err)
	}
	var trace *summaryTiming
	trace.finish()
}

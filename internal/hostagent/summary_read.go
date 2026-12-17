package hostagent

import (
	"context"
	"encoding/json"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

const summaryReplyBudget = 6 * time.Second // Leave room before the server's 10s write deadline.

type summaryReadGate struct {
	lock        sync.Mutex
	init        sync.Mutex
	since       atomic.Int64
	phase       atomic.Pointer[summaryPhase]
	runtime     atomic.Pointer[summaryRuntime]
	snapshot    atomic.Pointer[completeSummary]
	progress    atomic.Pointer[summaryRefreshState]
	changed     atomic.Pointer[summaryNotification]
	dirty       atomic.Bool
	closed      atomic.Bool
	diagnostics atomic.Pointer[summaryDiagnostics]
	// Optional private sink is set only by tests before starting any reader.
	// Production always uses the process-lifetime bounded diagnostic outlet.
	logOutput *summaryDiagnosticOutput
}

type summaryPhase struct {
	name   string
	since  time.Time
	worker int64
}

type summaryHints struct {
	names               map[string]string
	available, remedies bool
}

func loadSummaryHints(root string, controller ServiceController) summaryHints {
	hints := summaryHints{names: accountNamesAt(root)}
	if controller != nil {
		hints.available = controller.Available()
		hints.remedies = hints.available && controller.Can("quarantine")
	}
	return hints
}

func (a *Agent) summaryContext(ctx context.Context, trace *summaryTiming) (map[string]any, error) {
	view, _, _, _, err := a.summarySnapshot(ctx, trace)
	return view, err
}

func (a *Agent) serveSummary(w http.ResponseWriter, r *http.Request) {
	a.serveSummaryBudget(w, r, summaryReplyBudget)
}

func (a *Agent) summaryBusy(w http.ResponseWriter, code string) {
	since := a.summaryReads.since.Load()
	value := ""
	if since != 0 {
		at := time.Unix(0, since)
		value = at.UTC().Format(time.RFC3339Nano)
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Retry-After", "3")
	w.WriteHeader(http.StatusServiceUnavailable)
	view := map[string]any{"busy": true, "code": code, "busy_since": value, "retry_after_seconds": 3, "error": "主机繁忙，暂未取得新的总览；保留已有结果，稍后重试"}
	if phase := a.summaryReads.phase.Load(); phase != nil && since != 0 && phase.worker == since {
		view["phase"], view["phase_since"] = phase.name, phase.since.UTC().Format(time.RFC3339Nano)
		if phase.name == "vulnerability_groups" {
			view["error"] = "主机正在整理漏洞汇总，尚未完成；保留已有结果，完成后自动刷新"
		}
	}
	writeAPI(w, view)
}

func (a *Agent) serveSummaryBudget(w http.ResponseWriter, r *http.Request, budget time.Duration) {
	runtime := a.ensureSummaryRuntime(context.Background())
	if runtime == nil {
		a.writeSummaryPreparing(w)
		return
	}
	if a.shouldRefreshSummary(time.Now()) {
		a.requestReadModelRefresh()
	}
	ctx, cancel := context.WithTimeout(r.Context(), budget)
	defer cancel()
	for {
		// Load notification before the cache so a publication cannot be missed.
		// Client timeout never cancels the application-owned builder.
		notification := a.summaryReads.changed.Load()
		if value := a.summaryReads.snapshot.Load(); value != nil {
			if r.Context().Err() == nil {
				a.writeCompleteSummary(w, value)
			}
			return
		}
		if state := a.summaryReads.progress.Load(); state != nil && state.state == "failed" {
			a.writeSummaryPreparing(w)
			return
		}
		select {
		case <-notification.done:
			continue
		case <-runtime.ctx.Done():
			a.writeSummaryPreparing(w)
			return
		case <-ctx.Done():
			if r.Context().Err() == nil {
				a.writeSummaryPreparing(w)
			}
			return
		}
	}
}

type summaryTiming struct {
	start, last                                time.Time
	parts                                      map[string]int64
	vulnerabilityParts                         map[string]int64
	events, alerts                             int
	inputCountsAvailable                       bool
	gate                                       *summaryReadGate
	vulnerabilityMeasured                      bool
	vulnerabilityFindings, vulnerabilityGroups int
	vulnerabilityCacheHit                      bool
}

func (t *summaryTiming) phase(name string) {
	if t != nil && t.gate != nil {
		t.gate.phase.Store(&summaryPhase{name: name, since: time.Now(), worker: t.gate.since.Load()})
	}
}

// Substage durations overlap the enclosing vulnerability duration. They do not
// move last, so the existing whole-stage diagnostics remain comparable.
func (t *summaryTiming) duration(name string, started time.Time) {
	if t != nil {
		t.vulnerabilityParts[name] = time.Since(started).Milliseconds()
	}
}

func newSummaryTiming() *summaryTiming {
	now := time.Now()
	return &summaryTiming{start: now, last: now, parts: map[string]int64{}, vulnerabilityParts: map[string]int64{}}
}

func (t *summaryTiming) mark(name string) {
	if t == nil {
		return
	}
	now := time.Now()
	t.parts[name] = now.Sub(t.last).Milliseconds()
	t.last = now
}

func (t *summaryTiming) finish() {
	if t == nil || time.Since(t.start) < 250*time.Millisecond {
		return
	}
	// Diagnostics must not probe files or synchronize runtime counters on the
	// request path, especially while this worker still owns the only read slot.
	entry := map[string]any{"total_ms": time.Since(t.start).Milliseconds(), "parts_ms": t.parts, "input_counts_available": t.inputCountsAvailable}
	if t.inputCountsAvailable {
		entry["events"], entry["alerts"] = t.events, t.alerts
	}
	if t.vulnerabilityMeasured {
		entry["vulnerability_parts_ms"] = t.vulnerabilityParts
		entry["vulnerability_findings"], entry["vulnerability_groups"] = t.vulnerabilityFindings, t.vulnerabilityGroups
		entry["vulnerability_cache_hit"] = t.vulnerabilityCacheHit
	}
	data, _ := json.Marshal(entry)
	t.gate.logDiagnostic("donghuang-summary timing=%s", data)
}

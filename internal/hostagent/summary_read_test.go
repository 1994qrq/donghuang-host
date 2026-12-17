package hostagent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type blockedSummaryController struct {
	started, release chan struct{}
	once             sync.Once
	calls            atomic.Int32
	crash            bool
}

func (c *blockedSummaryController) Available() bool {
	c.calls.Add(1)
	if c.crash {
		panic("synthetic helper panic")
	}
	c.once.Do(func() { close(c.started) })
	<-c.release
	return false
}
func (*blockedSummaryController) Can(string) bool                               { return false }
func (*blockedSummaryController) Request(context.Context, string, string) error { return nil }
func (*blockedSummaryController) Submit(context.Context, map[string]any) error  { return nil }

func summaryGateIdle(t *testing.T, a *Agent) {
	t.Helper()
	until := time.Now().Add(2 * time.Second)
	for time.Now().Before(until) {
		if a.summaryReads.lock.TryLock() {
			a.summaryReads.lock.Unlock()
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("summary worker did not release its slot")
}

func TestSummarySlowIOIsOutsideStateLockAndOnlyOneWorker(t *testing.T) {
	a, err := New(DefaultConfig(), t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	defer closeSummaryReader(t, a)
	c := &blockedSummaryController{started: make(chan struct{}), release: make(chan struct{})}
	defer func() {
		select {
		case <-c.release:
		default:
			close(c.release)
		}
	}()
	a.services = c
	first := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		a.serveSummaryBudget(first, httptest.NewRequest("GET", "/api/v1/summary", nil), 80*time.Millisecond)
		close(done)
	}()
	select {
	case <-c.started:
	case <-time.After(time.Second):
		t.Fatal("helper probe did not begin")
	}
	if err := a.mu.LockContext(context.Background(), 250*time.Millisecond); err != nil {
		t.Fatal("blocked filesystem probe prevented a bounded state read", err)
	}
	a.mu.Unlock()
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			w := httptest.NewRecorder()
			a.serveSummaryBudget(w, httptest.NewRequest("GET", "/api/v1/summary", nil), 80*time.Millisecond)
			var body map[string]any
			if w.Code != 503 || json.Unmarshal(w.Body.Bytes(), &body) != nil || body["busy"] != true || w.Header().Get("Retry-After") != "5" {
				t.Errorf("missing bounded busy response: %d", w.Code)
			}
		}()
	}
	wg.Wait()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("reply did not respect deadline")
	}
	if first.Code != 503 || c.calls.Load() != 1 {
		t.Fatal("unbounded workers or false success", first.Code, c.calls.Load())
	}
	// A reply timeout leaves the application-owned worker alive. It must finish
	// once, publish the complete result, and remain outside the mutex during I/O.
	close(c.release)
	waitCompleteSummary(t, a)
	summaryGateIdle(t, a)
	a.mu.Lock()
	a.services = nil
	a.readGeneration.Add(1)
	a.mu.Unlock()
	w := httptest.NewRecorder()
	a.serveSummaryBudget(w, httptest.NewRequest("GET", "/api/v1/summary", nil), time.Second)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	summaryGateIdle(t, a)
	closeSummaryReader(t, a)
}

func TestSummaryPanicIsContainedAndGateRecovers(t *testing.T) {
	a, err := New(DefaultConfig(), t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	defer closeSummaryReader(t, a)
	a.services = &blockedSummaryController{crash: true}
	w := httptest.NewRecorder()
	a.serveSummaryBudget(w, httptest.NewRequest("GET", "/api/v1/summary", nil), time.Second)
	if w.Code != 503 || !bytes.Contains(w.Body.Bytes(), []byte(`"refresh_state":"failed"`)) {
		t.Fatal("panic was not reported", w.Code)
	}
	summaryGateIdle(t, a)
	a.mu.Lock()
	a.services = nil
	a.readGeneration.Add(1)
	a.mu.Unlock()
	a.requestReadModelRefresh()
	waitCompleteSummary(t, a)
	w = httptest.NewRecorder()
	a.serveSummaryBudget(w, httptest.NewRequest("GET", "/api/v1/summary", nil), time.Second)
	if w.Code != 200 {
		t.Fatal("gate stayed wedged", w.Code)
	}
	summaryGateIdle(t, a)
}

func TestSummaryLockDeadlineAndCancelledInboxNeverPublishPartialCounts(t *testing.T) {
	a, err := New(DefaultConfig(), t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	defer closeSummaryReader(t, a)
	a.mu.Lock()
	w := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		a.serveSummaryBudget(w, httptest.NewRequest("GET", "/api/v1/summary", nil), 50*time.Millisecond)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("lock wait was unbounded")
	}
	a.mu.Unlock()
	summaryGateIdle(t, a)
	if w.Code != 503 {
		t.Fatal(w.Code)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	a.mu.Lock()
	value, err := a.summaryLocked(ctx, summaryHints{names: map[string]string{"0": "root"}}, nil)
	a.mu.Unlock()
	if err == nil || value != nil {
		t.Fatal("cancelled read supplied a partial summary")
	}
}

func TestSummaryConcurrentStateChangesKeepRevisionAndWatermarkCoherent(t *testing.T) {
	a, err := New(DefaultConfig(), t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	defer closeSummaryReader(t, a)
	a.revision, a.state.EventSequence = 100, 100
	a.state.Alerts = []Alert{{ID: "synthetic", Kind: "port_scan", Source: "198.51.100.20", Severity: "high", Time: time.Now(), RiskEvidence: []RiskEvidence{{Reason: "100"}}}}
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
			}
			a.mu.Lock()
			a.revision++
			a.state.EventSequence = a.revision
			a.state.Reviews = map[string]AlertReview{"synthetic": {Status: "open"}}
			// Match the publication contract: a writer prepares fresh containers
			// rather than mutating a slice still borrowed by a detached reader.
			alerts := append([]Alert(nil), a.state.Alerts...)
			alerts[0].RiskEvidence = append([]RiskEvidence(nil), alerts[0].RiskEvidence...)
			alerts[0].RiskEvidence[0].Reason = fmt.Sprint(a.revision)
			a.state.Alerts = alerts
			a.readGeneration.Add(1)
			a.mu.Unlock()
			time.Sleep(time.Millisecond)
		}
	}()
	defer func() { close(stop); <-done }()
	for i := 0; i < 20; i++ {
		w := httptest.NewRecorder()
		a.serveSummaryBudget(w, httptest.NewRequest("GET", "/api/v1/summary", nil), time.Second)
		if w.Code != 200 {
			t.Fatal(w.Code, w.Body.String())
		}
		var body map[string]any
		if json.Unmarshal(w.Body.Bytes(), &body) != nil || body["revision"] != body["watermark"] || body["generated_at"] == nil {
			t.Fatal("mixed snapshot revision")
		}
		items := body["top_alerts"].([]any)
		risk := items[0].(map[string]any)["risk_evidence"].([]any)[0].(map[string]any)
		if risk["reason"] != fmt.Sprint(body["revision"]) {
			t.Fatal("mutable metadata escaped snapshot lock")
		}
		summaryGateIdle(t, a)
	}
}

func TestSummaryReturnedMetadataDoesNotAliasState(t *testing.T) {
	a, err := New(DefaultConfig(), t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	defer closeSummaryReader(t, a)
	now := time.Now()
	a.state.Alerts = []Alert{{ID: "synthetic", Kind: "port_scan", Source: "198.51.100.20", Severity: "high", Time: now,
		AssetIDs: []string{"asset"}, MemberIDs: []string{"member"}, FindingIDs: []string{"finding"},
		AssetContext: []AssetContext{{ID: "asset"}}, RiskEvidence: []RiskEvidence{{Reason: "original"}}}}
	id := strings.Repeat("a", 32)
	a.state.PortRestrictions = map[string]PortRestriction{id: {ID: id, Protocol: "tcp", Port: 8081, AllowedSources: []string{"10.0.0.0/8"}, Created: now, Expires: now.Add(10 * time.Minute)}}
	a.config.NetworkMonitor = true
	a.state.Sensors.Maintenance = &MaintenanceWindow{Started: now, Until: now.Add(time.Hour), Reason: "original"}
	view := a.Summary()
	before, err := json.Marshal(view)
	if err != nil {
		t.Fatal(err)
	}
	a.mu.Lock()
	a.state.Alerts[0].AssetContext[0].ID = "changed"
	a.state.Alerts[0].RiskEvidence[0].Reason = "changed"
	a.state.Alerts[0].AssetIDs[0] = "changed"
	a.state.Alerts[0].MemberIDs[0] = "changed"
	a.state.Alerts[0].FindingIDs[0] = "changed"
	a.state.PortRestrictions[id].AllowedSources[0] = "192.0.2.1/32"
	a.state.Sensors.Maintenance.Reason = "changed"
	a.mu.Unlock()
	after, err := json.Marshal(view)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("summary contains mutable aliases", err)
	}
}

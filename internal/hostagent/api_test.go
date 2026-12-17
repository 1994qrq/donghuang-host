package hostagent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func actionAgent(t *testing.T) (*Agent, *transactionRunner) {
	t.Helper()
	a, _ := newConfiguredAgent(t)
	runner := &transactionRunner{}
	c, rev := a.ConfigSnapshot()
	c.ManagementAllowlist = []string{"192.0.2.99/32"}
	if err := a.UpdateConfig(context.Background(), c, rev, runner); err != nil {
		t.Fatal(err)
	}
	return a, runner
}
func TestManualActionsObserveAndRestart(t *testing.T) {
	a, runner := actionAgent(t)
	ctx := context.Background()
	c, rev := a.ConfigSnapshot()
	request := ActionRequest{Kind: "block", Source: "198.51.100.20", TTL: 60, Confirmed: true}
	receipt, err := a.PerformAction(ctx, request, rev, runner)
	if err != nil || receipt.Status != "applied" {
		t.Fatalf("%+v %v", receipt, err)
	}
	if a.config.Mode != "observe" || !a.state.ManualBlocks[request.Source].After(time.Now()) {
		t.Fatal("manual enforcement changed auto policy")
	}
	if !strings.Contains(strings.Join(runner.calls, "\n"), "manual_v4") {
		t.Fatal("no manual kernel set")
	}
	b, err := NewWithConfig(c, filepath.Dir(a.path), false, a.configPath)
	if err != nil || len(b.state.ManualBlocks) != 1 {
		t.Fatalf("restart lost manual block %v", err)
	}
	if _, err = a.PerformAction(ctx, ActionRequest{Kind: "release", Source: request.Source, Confirmed: true}, rev, runner); err != ErrHostConfigConflict {
		t.Fatal("stale action accepted", err)
	}
	_, rev = a.ConfigSnapshot()
	if _, err = a.PerformAction(ctx, ActionRequest{Kind: "allowlist", Source: request.Source, Confirmed: true}, rev, runner); err != nil {
		t.Fatal(err)
	}
	if len(a.state.ManualBlocks) != 0 || len(a.config.ManagementAllowlist) != 2 {
		t.Fatal("allowlist did not revoke")
	}
	if p := a.PreviewAction(request); p.Allowed {
		t.Fatal("protected address may be blocked")
	}
}
func TestManualReleaseAndReviewDurability(t *testing.T) {
	a, runner := actionAgent(t)
	ctx := context.Background()
	_, rev := a.ConfigSnapshot()
	if _, err := a.PerformAction(ctx, ActionRequest{Kind: "block", Source: "198.51.100.20", TTL: 60, Confirmed: true}, rev, runner); err != nil {
		t.Fatal(err)
	}
	_, rev = a.ConfigSnapshot()
	if _, err := a.PerformAction(ctx, ActionRequest{Kind: "release", Source: "198.51.100.20", Confirmed: true}, rev, runner); err != nil {
		t.Fatal(err)
	}
	if len(a.state.ManualBlocks) != 0 {
		t.Fatal("not released")
	}
	a.state.Alerts = append(a.state.Alerts, Alert{ID: "a1", Source: "local", Severity: "high", Time: time.Now()})
	_, rev = a.ConfigSnapshot()
	if _, err := a.PerformAction(ctx, ActionRequest{Kind: "false_positive", AlertID: "a1", Confirmed: true}, rev, runner); err != nil {
		t.Fatal(err)
	}
	b, err := NewWithConfig(a.config, filepath.Dir(a.path), false, a.configPath)
	if err != nil || b.state.Reviews["a1"].Status != "false_positive" || len(b.state.Alerts) != 1 {
		t.Fatal("review not durable", err)
	}
}
func TestManualActionFailureRecovery(t *testing.T) {
	a, r := actionAgent(t)
	_, rev := a.ConfigSnapshot()
	r.failAt = map[int]bool{r.applies + 1: true}
	receipt, err := a.PerformAction(context.Background(), ActionRequest{Kind: "block", Source: "198.51.100.20", TTL: 60, Confirmed: true}, rev, r)
	if err == nil || receipt.Status != "failed" || len(a.state.ManualBlocks) != 0 {
		t.Fatalf("%+v %v", receipt, err)
	}
	_, rev = a.ConfigSnapshot()
	a.path = filepath.Join(t.TempDir(), "missing", "state")
	before := r.applies
	if _, err = a.PerformAction(context.Background(), ActionRequest{Kind: "block", Source: "198.51.100.20", TTL: 60, Confirmed: true}, rev, r); err == nil || r.applies != before {
		t.Fatal("kernel changed without pending evidence")
	}
}
func TestEventPaginationWatermarkAndBounds(t *testing.T) {
	a, _ := newConfiguredAgent(t)
	for i := 1; i <= 10000; i++ {
		a.state.Events = append(a.state.Events, Event{ID: fmt.Sprint(i), Sequence: uint64(i), Source: "198.51.100.1", Kind: "network_probe"})
	}
	a.state.EventSequence = 10000
	p, err := a.listEvents(httptest.NewRequest("GET", "http://localhost/api/v1/events?limit=25", nil))
	if err != nil || p.Total != 10000 || len(p.Items.([]Event)) != 25 {
		t.Fatal(p, err)
	}
	a.state.Events = append(a.state.Events, Event{Sequence: 10001})
	a.state.EventSequence++
	p, err = a.listEvents(httptest.NewRequest("GET", "http://localhost/api/v1/events?page=2&limit=25&watermark=10000", nil))
	if err != nil || p.Items.([]Event)[0].Sequence != 9975 {
		t.Fatal("shifted page", p, err)
	}
	if _, err = a.listEvents(httptest.NewRequest("GET", "http://localhost/api/v1/events?limit=1000000", nil)); err == nil {
		t.Fatal("unbounded request accepted")
	}
}
func TestV1AuthenticationAndConfirmation(t *testing.T) {
	a, r := actionAgent(t)
	handler := hostHandler(a, strings.Repeat("a", 32), "127.0.0.1:18083", os.DirFS(t.TempDir()), r)
	body := `{"kind":"block","source":"198.51.100.20","ttl_seconds":60,"confirmed":true}`
	for _, tc := range []struct {
		auth, revision string
		want           int
	}{{"", "1", 401}, {"Bearer " + strings.Repeat("a", 32), "", 428}, {"Bearer " + strings.Repeat("a", 32), "1", 409}} {
		req := httptest.NewRequest("POST", "http://127.0.0.1:18083/api/v1/actions", strings.NewReader(body))
		req.Header.Set("Authorization", tc.auth)
		req.Header.Set("If-Match", tc.revision)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != tc.want {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	req := httptest.NewRequest("GET", "http://127.0.0.1:18083/api/v1/summary", nil)
	req.Header.Set("Authorization", "Bearer "+strings.Repeat("a", 32))
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	var summary map[string]any
	if json.Unmarshal(w.Body.Bytes(), &summary) != nil || summary["events"] != nil {
		t.Fatal("summary contains event dump")
	}
}
func BenchmarkEventPage10000(b *testing.B) {
	a := &Agent{state: State{EventSequence: 10000}}
	for i := 1; i <= 10000; i++ {
		a.state.Events = append(a.state.Events, Event{Sequence: uint64(i), Summary: "network probe", Source: "198.51.100.20"})
	}
	request := httptest.NewRequest("GET", "http://localhost/api/v1/events?limit=25", nil)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = a.listEvents(request)
	}
}

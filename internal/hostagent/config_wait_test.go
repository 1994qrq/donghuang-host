package hostagent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func TestCancelledConfigQueueNeverAppliesLater(t *testing.T) {
	for _, lock := range []string{"transaction", "state"} {
		t.Run(lock, func(t *testing.T) {
			a, runner := actionAgent(t)
			next, revision := a.ConfigSnapshot()
			next.BlockSeconds += 30
			before, _ := os.ReadFile(a.configPath)
			calls := len(runner.calls)
			unlock := func() {}
			if lock == "transaction" {
				a.processMu.Lock()
				unlock = a.processMu.Unlock
			} else {
				a.mu.Lock()
				unlock = a.mu.Unlock
			}
			ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- a.UpdateConfig(ctx, next, revision, runner) }()
			select {
			case err := <-done:
				unlock()
				if !errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("cancelled queue: %v", err)
				}
			case <-time.After(time.Second):
				unlock()
				<-done
				t.Fatal("configuration request ignored cancellation while queueing")
			}
			if !a.processMu.TryLock() {
				t.Fatal("transaction lock leaked")
			}
			a.processMu.Unlock()
			after, _ := os.ReadFile(a.configPath)
			_, current := a.ConfigSnapshot()
			if !bytes.Equal(before, after) || current != revision || len(runner.calls) != calls {
				t.Fatal("cancelled request changed configuration or firewall")
			}
		})
	}
}

func TestBusyConfigurationReadsAndPreviewAreExplicitlyUnapplied(t *testing.T) {
	a, runner := actionAgent(t)
	config, _ := a.ConfigSnapshot()
	body, _ := json.Marshal(config)
	token := strings.Repeat("x", 32)
	handler := hostHandler(a, token, "127.0.0.1:18083", os.DirFS(t.TempDir()), runner)
	for _, route := range []string{"/api/config", "/api/v1/config/preview", "/api/v1/sensors"} {
		t.Run(route, func(t *testing.T) {
			method := http.MethodGet
			if strings.HasSuffix(route, "preview") {
				method = http.MethodPost
			}
			ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
			defer cancel()
			r := httptest.NewRequest(method, "http://127.0.0.1:18083"+route, bytes.NewReader(body)).WithContext(ctx)
			r.Header.Set("Authorization", "Bearer "+token)
			w := httptest.NewRecorder()
			a.mu.Lock()
			done := make(chan struct{})
			go func() { defer close(done); handler.ServeHTTP(w, r) }()
			select {
			case <-done:
				a.mu.Unlock()
			case <-time.After(time.Second):
				a.mu.Unlock()
				<-done
				t.Fatal("read waited indefinitely for global state")
			}
			var result map[string]any
			if route == "/api/config" {
				if json.Unmarshal(w.Body.Bytes(), &result) != nil || w.Code != 200 || result["config"] == nil || result["revision"] == nil {
					t.Fatalf("published config queued behind the live state lock: %d %s", w.Code, w.Body.String())
				}
				return
			}
			if json.Unmarshal(w.Body.Bytes(), &result) != nil || w.Code != 503 || result["code"] != "host_busy" || result["applied"] != false || w.Header().Get("Retry-After") == "" {
				t.Fatalf("missing unapplied busy result: %d %s", w.Code, w.Body.String())
			}
		})
	}
}

func TestLockBudgetWithoutCallerDeadline(t *testing.T) {
	a, _ := actionAgent(t)
	a.processMu.Lock()
	start := time.Now()
	err := waitForLock(context.Background(), 30*time.Millisecond, a.processMu.TryLock)
	a.processMu.Unlock()
	if !errors.Is(err, ErrHostBusy) || time.Since(start) > time.Second {
		t.Fatalf("unbounded queue: %v", err)
	}
}

func TestConfigurationQueueHasBudgetWithoutHTTPDeadline(t *testing.T) {
	a, runner := actionAgent(t)
	next, revision := a.ConfigSnapshot()
	next.BlockSeconds += 30
	a.processMu.Lock()
	done := make(chan error, 1)
	go func() { done <- a.UpdateConfig(context.Background(), next, revision, runner) }()
	select {
	case err := <-done:
		a.processMu.Unlock()
		if !errors.Is(err, ErrHostBusy) {
			t.Fatalf("queue result: %v", err)
		}
	case <-time.After(4 * time.Second):
		a.processMu.Unlock()
		<-done
		t.Fatal("save has no independent queue budget")
	}
	_, current := a.ConfigSnapshot()
	if current != revision {
		t.Fatal("queued request applied after rejection")
	}
}

func TestAppliedOperationErrorCannotBeReportedAsUnappliedBusy(t *testing.T) {
	w := httptest.NewRecorder()
	apiError(w, &ConfigOperationError{Message: "需要核对实际结果", Cause: ErrHostBusy, Applied: true})
	var body map[string]any
	if json.Unmarshal(w.Body.Bytes(), &body) != nil || body["applied"] != true || body["code"] == "host_busy" {
		t.Fatalf("lost applied outcome: %s", w.Body.String())
	}
}

func TestUnrelatedCancellationDoesNotClaimUnapplied(t *testing.T) {
	w := httptest.NewRecorder()
	apiError(w, context.Canceled)
	var body map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &body)
	if body["code"] == "host_busy" || body["applied"] == false {
		t.Fatal("generic cancellation cannot prove no side effect")
	}
}

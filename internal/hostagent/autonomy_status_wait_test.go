package hostagent

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func TestAutonomyHTTPWaitIsBoundedAndRecovers(t *testing.T) {
	a := retestAgent(t)
	a.autonomyMu.Lock()
	locked := true
	defer func() {
		if locked {
			a.autonomyMu.Unlock()
		}
	}()
	w := httptest.NewRecorder()
	start := time.Now()
	a.serveAutonomy(w, httptest.NewRequest("GET", "/api/v1/autonomy", nil), "autonomy")
	if w.Code != 503 || w.Header().Get("Retry-After") == "" || time.Since(start) > 2*time.Second || !strings.Contains(w.Body.String(), `"applied":false`) {
		t.Fatalf("blocked autonomy read: status=%d elapsed=%s body=%s", w.Code, time.Since(start), w.Body.String())
	}
	a.autonomyMu.Unlock()
	locked = false
	w = httptest.NewRecorder()
	a.serveAutonomy(w, httptest.NewRequest("GET", "/api/v1/autonomy", nil), "autonomy")
	if w.Code != 200 || !json.Valid(w.Body.Bytes()) {
		t.Fatalf("read did not recover: %d %s", w.Code, w.Body.String())
	}
}

func TestCancelledAutonomyHTTPNeverChangesControlLater(t *testing.T) {
	a := retestAgent(t)
	a.autonomyMu.Lock()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r := httptest.NewRequest("POST", "/api/v1/autonomy", strings.NewReader(`{"enabled":false,"confirmed":true}`)).WithContext(ctx)
	w := httptest.NewRecorder()
	a.serveAutonomy(w, r, "autonomy")
	a.autonomyMu.Unlock()
	if w.Code != 503 {
		t.Fatal(w.Code, w.Body.String())
	}
	if _, err := os.Stat(a.autonomyFile("control")); !os.IsNotExist(err) {
		t.Fatal("cancelled mutation wrote control state", err)
	}
	if !a.autonomyMu.TryLock() {
		t.Fatal("cancelled handler retained autonomy lock")
	}
	a.autonomyMu.Unlock()
	if !a.autonomyGate.TryLock() {
		t.Fatal("cancelled handler retained authority gate")
	}
	a.autonomyGate.Unlock()
}

func TestAutonomyMutationGateWaitIsCancellable(t *testing.T) {
	a := retestAgent(t)
	a.autonomyGate.RLock()
	defer a.autonomyGate.RUnlock()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	r := httptest.NewRequest("POST", "/api/v1/autonomy", strings.NewReader(`{"enabled":false,"confirmed":true}`)).WithContext(ctx)
	w := httptest.NewRecorder()
	start := time.Now()
	a.serveAutonomy(w, r, "autonomy")
	if w.Code != 503 || time.Since(start) > time.Second {
		t.Fatal(w.Code, time.Since(start))
	}
	if _, err := os.Stat(a.autonomyFile("control")); !os.IsNotExist(err) {
		t.Fatal("gate wait wrote control state", err)
	}
}

func TestAutonomySecondLockTimeoutReleasesMutationGate(t *testing.T) {
	a := retestAgent(t)
	a.autonomyMu.Lock()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	r := httptest.NewRequest("POST", "/api/v1/autonomy", strings.NewReader(`{"enabled":false,"confirmed":true}`)).WithContext(ctx)
	w := httptest.NewRecorder()
	a.serveAutonomy(w, r, "autonomy")
	a.autonomyMu.Unlock()
	if w.Code != 503 {
		t.Fatal(w.Code, w.Body.String())
	}
	if !a.autonomyGate.TryLock() {
		t.Fatal("second lock timeout leaked the first lock")
	}
	a.autonomyGate.Unlock()
	if _, err := os.Stat(a.autonomyFile("control")); !os.IsNotExist(err) {
		t.Fatal("timed-out request wrote control", err)
	}
}

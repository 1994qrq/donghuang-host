package hostagent

import (
	"bufio"
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"
)

func TestResourceEndpointIndependentOfStateLock(t *testing.T) {
	a, _ := New(DefaultConfig(), t.TempDir(), true)
	a.mu.Lock()
	defer a.mu.Unlock()
	done := make(chan struct{})
	go func() {
		defer close(done)
		w := httptest.NewRecorder()
		a.serveV1(w, httptest.NewRequest("GET", "/api/v1/resources", nil), nil)
		if w.Code != 200 {
			t.Errorf("status %d", w.Code)
		}
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("resource read blocked behind state lock")
	}
}
func TestSSEIdleHeartbeatSurvivesWriteDeadline(t *testing.T) {
	if testing.Short() {
		t.Skip("real 20-second idle connection")
	}
	a, _ := New(DefaultConfig(), t.TempDir(), true)
	server := httptest.NewUnstartedServer(http.HandlerFunc(a.stream))
	server.Config.WriteTimeout = time.Second
	server.Start()
	defer server.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 28*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", server.URL, nil)
	response, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	scanner := bufio.NewScanner(response.Body)
	for scanner.Scan() {
		if scanner.Text() == "event: heartbeat" {
			return
		}
	}
	t.Fatal("idle SSE disconnected before heartbeat", scanner.Err())
}
func TestBulkProbeBatchCrashReplayAndImmediateSecurity(t *testing.T) {
	a, _ := New(DefaultConfig(), t.TempDir(), false)
	now := time.Now()
	a.lastCursorPersist = now
	row := func(i int) []byte {
		return journalLine(i, now, "DH-PROBE IN=eth0 SRC=203.0.113.4 DST=192.0.2.2 PROTO=TCP SPT=12345 DPT=80", map[string]string{"_TRANSPORT": "kernel"})
	}
	before := a.persistence.writes.Load()
	for i := 1; i <= 200; i++ {
		if err := a.Process(context.Background(), row(i), now); err != nil {
			t.Fatal(err)
		}
	}
	if a.persistence.writes.Load() != before {
		t.Fatal("bulk telemetry written per event")
	}
	if a.pendingState == nil || len(a.pendingState.Events) != 200 {
		t.Fatal("missing buffered probes")
	}
	// Simulate process loss: only the old durable cursor survives. Replaying the
	// same source journal reconstructs exactly the buffered evidence.
	b, err := New(a.config, filepath.Dir(a.path), false)
	if err != nil {
		t.Fatal(err)
	}
	if b.Cursor() != "" {
		t.Fatal("uncommitted cursor survived")
	}
	for i := 1; i <= 200; i++ {
		if err = b.Process(context.Background(), row(i), now); err != nil {
			t.Fatal(err)
		}
	}
	if err = b.FlushCursor(now, true); err != nil {
		t.Fatal(err)
	}
	if len(b.state.Events) != 200 || b.Cursor() != "cursor-200" {
		t.Fatal("replay lost evidence")
	}
}

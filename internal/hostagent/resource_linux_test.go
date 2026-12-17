package hostagent

import (
	"context"
	"donghuang/internal/workload"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

// Requires an explicitly bounded, isolated systemd test service. No kernel
// rules, host configuration, package installation or model calls are made.
func TestNativeLowResourceConsoleAndTelemetry(t *testing.T) {
	if os.Getenv("DONGHUANG_RESOURCE_CGROUP") != "isolated" {
		t.Skip("isolated cgroup acceptance only")
	}
	s := workload.ReadSample("/")
	if !s.Known || s.MemoryLimit > 256*workload.MiB || s.CPUs > 1 {
		t.Fatalf("test is not resource bounded: %+v", s)
	}
	a, err := New(DefaultConfig(), t.TempDir(), true)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	for i := 0; i < maxHostEvents; i++ {
		a.state.Events = append(a.state.Events, Event{ID: fmt.Sprint("seed-", i), Kind: "network_probe", Time: now, Summary: strings.Repeat("x", 300)})
	}
	if err = a.commitEvidence(a.state, now); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	go a.MonitorResources(ctx, "/")
	finished := make(chan error, 1)
	before := a.persistence.bytes.Load()
	go func() {
		for i := 1; ctx.Err() == nil; i++ {
			n := time.Now()
			line := journalLine(i, n, "DH-PROBE IN=eth0 SRC=203.0.113.4 PROTO=TCP DPT=80", map[string]string{"_TRANSPORT": "kernel"})
			if err := a.Process(ctx, line, n); err != nil {
				finished <- err
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		finished <- nil
	}()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/resources" {
			writeAPI(w, a.resourceStatus())
			return
		}
		writeAPI(w, a.Summary())
	}))
	defer server.Close()
	client := &http.Client{Timeout: 2 * time.Second}
	worst := time.Duration(0)
	requests := 0
	for ctx.Err() == nil {
		started := time.Now()
		response, e := client.Get(server.URL + "/summary")
		if e != nil {
			t.Fatal(e)
		}
		_, e = io.Copy(io.Discard, response.Body)
		response.Body.Close()
		if e != nil || response.StatusCode != 200 {
			t.Fatalf("status=%d error=%v", response.StatusCode, e)
		}
		worst = max(worst, time.Since(started))
		requests++
		time.Sleep(50 * time.Millisecond)
	}
	cancel()
	e := <-finished
	if e != nil && e != context.Canceled && e != context.DeadlineExceeded {
		t.Fatal(e)
	}
	written := a.persistence.bytes.Load() - before
	if written > 30<<20 {
		t.Fatalf("bulk write amplification: %d bytes", written)
	}
	metrics, _ := json.Marshal(map[string]any{"scope": "isolated real Linux cgroup with synthetic telemetry", "sample": s, "requests": requests, "worst_ms": worst.Milliseconds(), "state_bytes_written": written, "duration_seconds": 25, "retained_events": len(a.state.Events)})
	t.Log(string(metrics))
}

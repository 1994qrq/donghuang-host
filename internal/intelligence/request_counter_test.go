package intelligence

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestRequestCounterCountsHTTPAttemptsNotAdmissionFailures(t *testing.T) {
	var observed, calls atomic.Uint64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if calls.Load() == 1 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_, _ = w.Write([]byte(`{}`))
	}))
	defer server.Close()
	p := Provider{Endpoint: server.URL, TimeoutMS: 1000}
	ctx := WithRequestCounter(context.Background(), func() { observed.Add(1) })
	var out map[string]any
	if err := Post(ctx, server.Client(), p, map[string]string{}, &out); err == nil {
		t.Fatal("failed HTTP accepted")
	}
	if err := Post(ctx, server.Client(), p, map[string]string{}, &out); err != nil {
		t.Fatal(err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	_ = Post(cancelled, server.Client(), p, map[string]string{}, &out)
	_ = Post(ctx, nil, p, map[string]string{}, &out)
	if observed.Load() != 2 || calls.Load() != 2 {
		t.Fatalf("observed=%d actual=%d", observed.Load(), calls.Load())
	}
}

package hostagent

import (
	"donghuang/internal/vuln"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

type stalledWriter struct {
	header  http.Header
	entered chan struct{}
	release chan struct{}
}

func (w *stalledWriter) Header() http.Header { return w.header }
func (w *stalledWriter) WriteHeader(int)     {}
func (w *stalledWriter) Write(p []byte) (int, error) {
	select {
	case w.entered <- struct{}{}:
	default:
	}
	<-w.release
	return len(p), nil
}

func TestSlowHTTPReadersCannotHoldAgentMutex(t *testing.T) {
	for _, route := range []string{"vulnerabilities/f", "sensors", "assets/evaluation"} {
		t.Run(route, func(t *testing.T) {
			a, _ := actionAgent(t)
			a.vulnState.Findings = []vuln.Finding{{ID: "f", Vulnerability: "CVE-2024-1234", Component: "php", Status: "suspected"}}
			w := &stalledWriter{header: http.Header{}, entered: make(chan struct{}, 1), release: make(chan struct{})}
			done := make(chan struct{})
			go func() { defer close(done); a.serveV1(w, httptest.NewRequest("GET", "/api/v1/"+route, nil), nil) }()
			select {
			case <-w.entered:
			case <-time.After(time.Second):
				close(w.release)
				t.Fatal("request never reached response writer")
			}
			read := make(chan struct{})
			go func() { a.Summary(); close(read) }()
			select {
			case <-read:
			case <-time.After(500 * time.Millisecond):
				close(w.release)
				<-done
				t.Fatal("slow client blocked global API mutex")
			}
			close(w.release)
			<-done
		})
	}
}

func TestAssessmentPersistenceDoesNotBlockSummary(t *testing.T) {
	a, _ := actionAgent(t)
	a.assessMu.Lock()
	a.assess.Last = &Assessment{State: "partial", Error: "awaiting verification", Findings: []AssessFinding{{ID: "prior", Title: "prior evidence"}}}
	a.publishAssessmentLocked()
	done := make(chan struct{})
	go func() { a.Summary(); close(done) }()
	select {
	case <-done:
	case <-time.After(500 * time.Millisecond):
		a.assessMu.Unlock()
		t.Fatal("assessment persistence blocked summary")
	}
	a.assessMu.Unlock()
}

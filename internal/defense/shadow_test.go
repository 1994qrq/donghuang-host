package defense

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func shadowEngine(t *testing.T) (*Engine, *atomic.Int64) {
	t.Helper()
	count := &atomic.Int64{}
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count.Add(1)
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		fmt.Fprint(w, "normal-business")
	}))
	t.Cleanup(origin.Close)
	c := DefaultConfig()
	c.Upstream = origin.URL
	c.Strategies[9] = true
	c.Shadow.DistinctPaths = 3
	e, err := NewEngine(c, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(e.Close)
	return e, count
}
func shadowFindings(e *Engine) []ShadowFinding {
	return e.ShadowSnapshot()["findings"].([]ShadowFinding)
}
func TestShadowActualOriginResponsesAndImpact(t *testing.T) {
	e, count := shadowEngine(t)
	for i := 0; i < 3; i++ {
		if w := request(e, fmt.Sprintf("/missing-secret-%d", i), "192.0.2.1"); w.Code != 404 {
			t.Fatal(w.Code)
		}
	}
	ff := shadowFindings(e)
	if len(ff) != 1 || len(ff[0].Evidence) != 3 || ff[0].WouldAffect != 0 {
		t.Fatal(ff)
	}
	for _, ev := range ff[0].Evidence {
		if strings.Contains(ev.Path, "secret") || ev.PathRef == "" || ev.RequestID == "" || !ev.OriginReached {
			t.Fatal(ev)
		}
	}
	if w := request(e, "/", "192.0.2.1"); w.Code != 200 || w.Body.String() != "normal-business" {
		t.Fatal("shadow changed response")
	}
	// Different signed session, same network source: do not count as candidate impact.
	r := httptest.NewRequest("GET", "http://shop.test/", nil)
	r.RemoteAddr = "192.0.2.1:55"
	r.Header.Set("User-Agent", "Mozilla/5.0")
	r.AddCookie(visitorCookie(e, "different-session"))
	e.ServeHTTP(httptest.NewRecorder(), r)
	ff = shadowFindings(e)
	if ff[0].WouldAffect != 1 || ff[0].SuccessAffected != 1 || count.Load() != 5 {
		t.Fatal(ff[0], count.Load())
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, s := range e.actors {
		if s.Hits != 0 || s.Override != "" {
			t.Fatal("shadow installed a dynamic action")
		}
	}
}
func TestShadowDuplicateQueriesExcludedAndOffResets(t *testing.T) {
	e, _ := shadowEngine(t)
	for i := 0; i < 8; i++ {
		request(e, fmt.Sprintf("/missing?x=%d", i), "192.0.2.1")
	}
	if len(shadowFindings(e)) != 0 {
		t.Fatal("query variants counted as paths")
	}
	c := e.Config()
	c.Strategies[9] = false
	if err := e.Update(c, ""); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 4; i++ {
		request(e, fmt.Sprintf("/off-%d", i), "192.0.2.1")
	}
	c.Strategies[9] = true
	e.Update(c, "")
	request(e, "/new-1", "192.0.2.1")
	request(e, "/new-2", "192.0.2.1")
	if len(shadowFindings(e)) != 0 {
		t.Fatal("old evidence revived")
	}
}
func TestShadowDoesNotUseWAFOrDecoy404(t *testing.T) {
	e, _ := shadowEngine(t)
	c := e.Config()
	c.Strategies[32] = true
	e.Update(c, "")
	for _, path := range []string{"/.env", "/.git/config", "/backup.sql"} {
		request(e, path, "192.0.2.1")
	}
	if len(shadowFindings(e)) != 0 {
		t.Fatal("gateway 404 misread as origin observation")
	}
}
func shadowEvent(i int, at time.Time) Event {
	return Event{Kind: "request", RequestID: fmt.Sprint(i), Revision: 1, Time: at, Scope: "gateway_session", Actor: "actor", SessionRef: "session", SourceRef: "source", PathRef: fmt.Sprint(i), Method: "GET", Status: 404, Action: "allow", OriginReached: true}
}
func TestShadowWindowExpiryCandidateExpiryAndCaps(t *testing.T) {
	e, _ := shadowEngine(t)
	for i := 0; i < 2; i++ {
		e.trackShadow(shadowEvent(i, time.Now().Add(-time.Hour)))
	}
	if f := e.trackShadow(shadowEvent(2, time.Now())); f != nil {
		t.Fatal("expired evidence used")
	}
	e.trackShadow(shadowEvent(3, time.Now()))
	if f := e.trackShadow(shadowEvent(4, time.Now())); f == nil {
		t.Fatal("missing candidate")
	}
	e.mu.Lock()
	e.shadowReports[0].Until = time.Now().Add(-time.Second)
	e.mu.Unlock()
	next := shadowEvent(5, time.Now())
	next.Status = 200
	e.trackShadow(next)
	if shadowFindings(e)[0].WouldAffect != 0 {
		t.Fatal("expired candidate still counted")
	}
	for i := 0; i < 1100; i++ {
		ev := shadowEvent(i, time.Now())
		ev.SessionRef = fmt.Sprint(i)
		e.trackShadow(ev)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.shadowWindows) > 1024 || e.shadowMetrics.Evicted == 0 {
		t.Fatal("unbounded window map")
	}
}
func TestShadowAnonymousSourceIsOnlyReview(t *testing.T) {
	e, _ := shadowEngine(t)
	for i := 0; i < 3; i++ {
		ev := shadowEvent(i, time.Now())
		ev.Scope = "request"
		ev.SessionRef = ""
		e.trackShadow(ev)
	}
	ff := shadowFindings(e)
	if len(ff) != 1 || !strings.Contains(ff[0].Candidate, "无可靠会话") {
		t.Fatal(ff)
	}
	ev := shadowEvent(9, time.Now())
	ev.Scope = "request"
	ev.SessionRef = ""
	ev.Status = 200
	e.trackShadow(ev)
	if shadowFindings(e)[0].WouldAffect != 0 {
		t.Fatal("shared source treated as one session")
	}
}
func TestShadowLLMIsReadOnlyAndDropsStaleResults(t *testing.T) {
	for _, action := range []string{"observe", "block", "stale"} {
		t.Run(action, func(t *testing.T) {
			e, _ := shadowEngine(t)
			arrived, release := make(chan struct{}), make(chan struct{})
			var once sync.Once
			provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var payload map[string]any
				json.NewDecoder(r.Body).Decode(&payload)
				b, _ := json.Marshal(payload)
				if !strings.Contains(string(b), "allowed_actions") || !strings.Contains(string(b), "evidence") {
					t.Error("missing evidence envelope")
				}
				once.Do(func() { close(arrived) })
				<-release
				decision := action
				if action == "stale" {
					decision = "observe"
				}
				content, _ := json.Marshal(modelDecision{Action: decision, Reason: "多个缺失路径，仍需排除正常巡检"})
				json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{"message": map[string]string{"content": string(content)}}}})
			}))
			defer provider.Close()
			c := e.Config()
			c.Shadow.LLMReview = true
			c.SampleEvery = 0
			c.AnalyzeIntervalSeconds = 0
			c.LLM = Provider{Enabled: true, Endpoint: provider.URL, Model: "test", TimeoutMS: 1000, PerMinute: 10}
			if err := e.Update(c, ""); err != nil {
				t.Fatal(err)
			}
			for i := 0; i < 3; i++ {
				request(e, fmt.Sprintf("/missing-%d", i), "192.0.2.1")
			}
			select {
			case <-arrived:
			case <-time.After(2 * time.Second):
				close(release)
				t.Fatal("review not queued")
			}
			if action == "stale" {
				c.Strategies[9] = false
				e.Update(c, "")
			}
			close(release)
			want := "reviewed"
			if action == "block" {
				want = "rejected"
			}
			if action == "stale" {
				want = "cancelled"
			}
			deadline := time.Now().Add(2 * time.Second)
			for shadowFindings(e)[0].ReviewStatus != want && time.Now().Before(deadline) {
				time.Sleep(time.Millisecond)
			}
			if shadowFindings(e)[0].ReviewStatus != want {
				t.Fatal(shadowFindings(e))
			}
			if w := request(e, "/", "192.0.2.1"); w.Code != 200 {
				t.Fatal("model changed shadow routing")
			}
		})
	}
}

package defense

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

func enablePlaybook(c *Config) {
	for _, id := range []int{2, 10, 16, 25, 33, 35} {
		c.Strategies[id] = true
	}
	c.Strategies[32] = false
}
func flowCall(e *Engine, method, path string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "http://shop.test"+path, nil)
	r.RemoteAddr = "192.0.2.100:5050"
	r.Header.Set("User-Agent", "Donghuang-Playbook-Test")
	r.Header.Set("Accept", "application/json")
	w := httptest.NewRecorder()
	e.ServeHTTP(w, r)
	return w
}
func responseJSON(t *testing.T, w *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("status %d: %s", w.Code, w.Body.String())
	}
	return out
}
func startFlow(t *testing.T, e *Engine) (string, string) {
	t.Helper()
	w := flowCall(e, "GET", "/.env")
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	v := responseJSON(t, w)
	link, ok := v["next"].(string)
	if !ok || !strings.Contains(link, flowPrefix) {
		t.Fatal("not a playbook response", v)
	}
	id := strings.Split(strings.TrimPrefix(strings.Split(link, "?")[0], flowPrefix), "/")[0]
	return id, link
}
func TestPlaybookCompleteIsolationAndIndependentData(t *testing.T) {
	e, n := testEngine(t, enablePlaybook)
	id, login := startFlow(t, e)
	logged := responseJSON(t, flowCall(e, "POST", login))
	queried := responseJSON(t, flowCall(e, "GET", logged["next"].(string)))
	exported := responseJSON(t, flowCall(e, "GET", queried["next"].(string)))
	if !reflect.DeepEqual(queried["records"], exported["records"]) || exported["complete"] != true || logged["tenant"] != queried["tenant"] {
		t.Fatal("inconsistent synthetic state")
	}
	if n.Load() != 0 {
		t.Fatal("playbook reached origin")
	}
	s := e.PlaybookSnapshot()["scenarios"].([]Scenario)[0]
	if s.ID != id || s.Status != "completed" || len(s.Steps) != 4 || s.Requests != 3 {
		t.Fatalf("bad scenario: %+v", s)
	}
	for i := 1; i < len(s.Steps); i++ {
		if s.Steps[i].InputTicketRef != s.Steps[i-1].OutputTicketRef {
			t.Fatal("ticket evidence chain missing")
		}
	}
	_, other := startFlow(t, e)
	login2 := responseJSON(t, flowCall(e, "POST", other))
	query2 := responseJSON(t, flowCall(e, "GET", login2["next"].(string)))
	if reflect.DeepEqual(queried["records"], query2["records"]) {
		t.Fatal("different scenarios share data identifiers")
	}
	if w := flowCall(e, "GET", queried["next"].(string)); w.Code != 410 {
		t.Fatal("completed ticket replay accepted")
	}
}
func TestPlaybookOrderMethodAndTicketValidation(t *testing.T) {
	e, n := testEngine(t, enablePlaybook)
	_, link := startFlow(t, e)
	if w := flowCall(e, "GET", link); w.Code != 405 {
		t.Fatal("GET advances fake login")
	}
	if w := flowCall(e, "GET", strings.Replace(link, "/login?", "/export?", 1)); w.Code != 409 {
		t.Fatal("step skip accepted")
	}
	if w := flowCall(e, "POST", strings.Split(link, "?")[0]+"?ticket="+strings.Repeat("0", 48)); w.Code != 403 {
		t.Fatal("forged ticket accepted")
	}
	good := flowCall(e, "POST", link)
	if good.Code != 200 {
		t.Fatal("valid ticket lost after invalid attempts")
	}
	if w := flowCall(e, "POST", link); w.Code != 409 {
		t.Fatal("replayed login accepted")
	}
	if n.Load() != 0 {
		t.Fatal("invalid flow reached origin")
	}
}
func TestPlaybookConcurrentConsumeExactlyOnce(t *testing.T) {
	e, _ := testEngine(t, enablePlaybook)
	_, link := startFlow(t, e)
	var wg sync.WaitGroup
	codes := make(chan int, 6)
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); codes <- flowCall(e, "POST", link).Code }()
	}
	wg.Wait()
	close(codes)
	success := 0
	for code := range codes {
		if code == 200 {
			success++
		} else if code != 409 {
			t.Fatal(code)
		}
	}
	if success != 1 {
		t.Fatal("ticket used multiple times", success)
	}
}
func TestPlaybookBudgetsAndExpiry(t *testing.T) {
	t.Run("requests", func(t *testing.T) {
		e, _ := testEngine(t, func(c *Config) { enablePlaybook(c); c.DecoyMaxRequests = 3 })
		id, link := startFlow(t, e)
		for i := 0; i < 3; i++ {
			flowCall(e, "GET", link)
		}
		if w := flowCall(e, "POST", link); w.Code != 429 {
			t.Fatal("request budget not enforced")
		}
		if e.PlaybookSnapshot()["scenarios"].([]Scenario)[0].Status != "budget_exhausted" {
			t.Fatal(id)
		}
	})
	t.Run("bytes", func(t *testing.T) {
		e, _ := testEngine(t, func(c *Config) { enablePlaybook(c); c.DecoyMaxBytes = 1024 })
		_, link := startFlow(t, e)
		method := "POST"
		limited := false
		for i := 0; i < 3; i++ {
			w := flowCall(e, method, link)
			if w.Code == 429 {
				limited = true
				break
			}
			v := responseJSON(t, w)
			link, _ = v["next"].(string)
			method = "GET"
		}
		if !limited {
			t.Fatal("byte budget was not reached by fixture")
		}
		s := e.PlaybookSnapshot()["scenarios"].([]Scenario)[0]
		if s.ResponseBytes > s.MaxBytes {
			t.Fatal("response exceeded budget")
		}
	})
	t.Run("expiry", func(t *testing.T) {
		e, _ := testEngine(t, enablePlaybook)
		id, link := startFlow(t, e)
		e.mu.Lock()
		s := e.scenarios[id]
		s.Expires = time.Now().Add(-time.Second)
		e.scenarios[id] = s
		e.mu.Unlock()
		if w := flowCall(e, "POST", link); w.Code != 410 {
			t.Fatal("expired scenario accepted")
		}
	})
}
func TestPlaybookExpiryCreditsOnlyEnabledBudgetStrategy(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		e, _ := testEngine(t, func(c *Config) { enablePlaybook(c); c.Strategies[16] = enabled })
		id, link := startFlow(t, e)
		e.mu.Lock()
		s := e.scenarios[id]
		s.Expires = time.Now().Add(-time.Second)
		e.scenarios[id] = s
		e.mu.Unlock()
		if w := flowCall(e, "POST", link); w.Code != 410 {
			t.Fatal("expired scenario accepted")
		}
		e.mu.Lock()
		s = e.scenarios[id]
		e.mu.Unlock()
		credited := false
		for _, strategy := range s.Steps[len(s.Steps)-1].Strategies {
			credited = credited || strategy == 16
		}
		if credited != enabled {
			t.Fatalf("budget strategy enabled=%v, credited=%v", enabled, credited)
		}
	}
}

func TestPlaybookRevocationDependenciesAndConflict(t *testing.T) {
	e, n := testEngine(t, enablePlaybook)
	id, link := startFlow(t, e)
	if err := e.CancelScenario(id); err != nil {
		t.Fatal(err)
	}
	if w := flowCall(e, "POST", link); w.Code != 410 {
		t.Fatal("cancel ignored")
	}
	_, link = startFlow(t, e)
	c := e.Config()
	c.Strategies[25] = false
	if err := e.Update(c, ""); err != nil {
		t.Fatal(err)
	}
	if StrategyStatus(c)[34].Ready {
		t.Fatal("missing dependency not visible")
	}
	c.Strategies[25] = true
	e.Update(c, "")
	if w := flowCall(e, "POST", link); w.Code != 410 {
		t.Fatal("revoked scenario resurrected")
	}
	c.Strategies[32] = true
	e.Update(c, "")
	w := flowCall(e, "GET", "/.env")
	if w.Code != 404 || strings.Contains(w.Body.String(), "ticket") {
		t.Fatal("empty city did not win")
	}
	if e.PlaybookSnapshot()["ready"] != false {
		t.Fatal("conflicting ready state")
	}
	if n.Load() != 0 {
		t.Fatal("origin accessed")
	}
}
func TestPlaybookRestartRetainsStageAndConsumedTickets(t *testing.T) {
	dir := t.TempDir()
	c := DefaultConfig()
	enablePlaybook(&c)
	e, err := NewEngine(c, dir)
	if err != nil {
		t.Fatal(err)
	}
	id, link := startFlow(t, e)
	v := responseJSON(t, flowCall(e, "POST", link))
	next := v["next"].(string)
	e.Close()
	b, err := os.ReadFile(filepath.Join(dir, "scenarios.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), strings.Split(link, "ticket=")[1]) || strings.Contains(string(b), strings.Split(next, "ticket=")[1]) {
		t.Fatal("raw tickets persisted")
	}
	e, err = NewEngine(c, dir)
	if err != nil {
		t.Fatal(err)
	}
	if w := flowCall(e, "POST", link); w.Code != 409 {
		t.Fatal("consumed step reset after restart")
	}
	if w := flowCall(e, "GET", next); w.Code != 200 {
		t.Fatal("current ticket lost after restart", w.Code, w.Body.String())
	}
	e.Close()
	c.Strategies[25] = false
	e, err = NewEngine(c, dir)
	if err != nil {
		t.Fatal(err)
	}
	if e.scenarios[id].Status != "revoked" {
		t.Fatal("changed config not revoked")
	}
	e.Close()
	c.Strategies[25] = true
	e, err = NewEngine(c, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	if e.scenarios[id].Status != "revoked" {
		t.Fatal("off/on reboot resurrected old state")
	}
}
func TestPlaybookStoreFailureNeverFallsThrough(t *testing.T) {
	e, n := testEngine(t, enablePlaybook)
	_, link := startFlow(t, e)
	e.scenarioPath = filepath.Join(t.TempDir(), "missing", "scenarios.json")
	if w := flowCall(e, "POST", link); w.Code != 503 {
		t.Fatal("failed persistence reported success", w.Code)
	}
	if w := flowCall(e, "GET", "/.env"); w.Code != 503 {
		t.Fatal("new scenario not stopped on store failure")
	}
	if n.Load() != 0 {
		t.Fatal("store failure fell through to origin")
	}
}
func TestPlaybookSyntheticErrorAndNoCredentialRetention(t *testing.T) {
	e, _ := testEngine(t, func(c *Config) { enablePlaybook(c); c.Strategies[34] = true })
	w := flowCall(e, "GET", "/.env")
	if !strings.Contains(w.Body.String(), "ARCHIVE_LOGIN=") || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/plain") {
		t.Fatal("no synthetic configuration", w.Body.String())
	}
	var link string
	for _, line := range strings.Split(w.Body.String(), "\n") {
		if strings.HasPrefix(line, "ARCHIVE_LOGIN=") {
			link = strings.TrimPrefix(line, "ARCHIVE_LOGIN=")
		}
	}
	r := httptest.NewRequest("POST", "http://shop.test"+link, strings.NewReader(`{"password":"SYNTHETIC_SECRET_INPUT"}`))
	r.RemoteAddr = "192.0.2.50:12"
	rw := httptest.NewRecorder()
	e.ServeHTTP(rw, r)
	if rw.Code != 200 {
		t.Fatal(rw.Code)
	}
	b, _ := json.Marshal(e.PlaybookSnapshot())
	trace, _ := json.Marshal(e.TraceSnapshot())
	if strings.Contains(string(b)+string(trace), "SYNTHETIC_SECRET_INPUT") {
		t.Fatal("request credentials retained")
	}
}

type brokenWriter struct{ header http.Header }

func (w *brokenWriter) Header() http.Header       { return w.header }
func (w *brokenWriter) WriteHeader(int)           {}
func (w *brokenWriter) Write([]byte) (int, error) { return 0, errors.New("write failed") }
func TestPlaybookWriteFailureIsRecorded(t *testing.T) {
	e, _ := testEngine(t, enablePlaybook)
	r := httptest.NewRequest("GET", "http://shop.test/.env", nil)
	r.RemoteAddr = "192.0.2.90:1"
	w := &brokenWriter{header: make(http.Header)}
	e.ServeHTTP(w, r)
	trace := e.TraceSnapshot()["records"].([]Trace)
	if len(trace) != 1 || !trace[0].ResponseWriteFailed {
		t.Fatal("response failure not recorded")
	}
}
func TestPlaybookReservedRoutesBoundedBeforeDispatch(t *testing.T) {
	e, n := testEngine(t, enablePlaybook)
	_, link := startFlow(t, e)
	r := httptest.NewRequest("POST", "http://shop.test"+link, io.NopCloser(strings.NewReader(strings.Repeat("x", MaxBody+1))))
	r.RemoteAddr = "192.0.2.90:1"
	w := httptest.NewRecorder()
	e.ServeHTTP(w, r)
	if w.Code != 413 {
		t.Fatal("oversized body accepted")
	}
	r = httptest.NewRequest("POST", "http://shop.test"+link, nil)
	r.Header.Set("Content-Encoding", "gzip")
	w = httptest.NewRecorder()
	e.ServeHTTP(w, r)
	if w.Code != 415 {
		t.Fatal("encoded body accepted")
	}
	if n.Load() != 0 {
		t.Fatal("reserved path hit origin")
	}
}

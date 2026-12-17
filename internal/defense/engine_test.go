package defense

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"donghuang/web"
)

var testCookies sync.Map

type cookieKey struct {
	engine  *Engine
	visitor string
}

func visitorCookie(e *Engine, visitor string) *http.Cookie {
	key := cookieKey{e, visitor}
	if value, ok := testCookies.Load(key); ok {
		return value.(*http.Cookie)
	}
	w := httptest.NewRecorder()
	e.session(httptest.NewRequest("GET", "http://shop.test/", nil), w, e.Config())
	cookie := w.Result().Cookies()[0]
	actual, _ := testCookies.LoadOrStore(key, cookie)
	return actual.(*http.Cookie)
}

func testEngine(t *testing.T, alter func(*Config)) (*Engine, *atomic.Int64) {
	t.Helper()
	count := &atomic.Int64{}
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count.Add(1)
		w.Header().Set("Server", "origin-private-version")
		w.Header().Set("X-Powered-By", "private")
		io.WriteString(w, "ORIGIN_SECRET")
	}))
	t.Cleanup(origin.Close)
	c := DefaultConfig()
	c.Upstream = origin.URL
	if alter != nil {
		alter(&c)
	}
	e, err := NewEngine(c, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(e.Close)
	return e, count
}
func request(e *Engine, path, ip string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("GET", "http://shop.test"+path, nil)
	r.RemoteAddr = ip + ":1234"
	r.Header.Set("User-Agent", "Mozilla/5.0")
	r.Header.Set("Accept", "application/json")
	r.AddCookie(visitorCookie(e, ip))
	w := httptest.NewRecorder()
	e.ServeHTTP(w, r)
	return w
}
func TestOriginIsolationAndSwitches(t *testing.T) {
	e, n := testEngine(t, nil)
	w := request(e, "/", "192.0.2.1")
	if w.Code != 200 || w.Body.String() != "ORIGIN_SECRET" || n.Load() != 1 || w.Header().Get("Server") != "" {
		t.Fatal("normal forwarding or fingerprint removal failed", w.Code, w.Body.String())
	}
	for _, path := range []string{"/.env", "/backup.sql", "/.git/config"} {
		w = request(e, path, "192.0.2.2")
		if w.Code != 200 || strings.Contains(w.Body.String(), "ORIGIN_SECRET") {
			t.Fatal("decoy leaked or failed", w.Code, w.Body.String())
		}
	}
	w = request(e, "/", "192.0.2.2")
	if strings.Contains(w.Body.String(), "ORIGIN_SECRET") || n.Load() != 1 {
		t.Fatal("sticky decoy reached origin")
	}
	c := e.Config()
	c.Strategies[8] = false
	if err := e.Update(c, ""); err != nil {
		t.Fatal(err)
	}
	w = request(e, "/", "192.0.2.2")
	if w.Body.String() != "ORIGIN_SECRET" {
		t.Fatal("disabled routing remains active")
	}
	c.Strategies[2] = false
	e.Update(c, "")
	w = request(e, "/.env", "192.0.2.2")
	if w.Code != 403 {
		t.Fatal("decoy off must still block", w.Code)
	}
	c.Strategies[32] = true
	e.Update(c, "")
	w = request(e, "/.env", "192.0.2.2")
	if w.Code != 404 {
		t.Fatal("empty city should return 404")
	}
}
func TestCRSBodyAndFailureBoundaries(t *testing.T) {
	e, n := testEngine(t, nil)
	r := httptest.NewRequest("POST", "http://shop.test/api/search", strings.NewReader(`{"q":"' UNION SELECT password FROM users--"}`))
	r.RemoteAddr = "192.0.2.3:42"
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("User-Agent", "Mozilla/5.0")
	w := httptest.NewRecorder()
	e.ServeHTTP(w, r)
	if n.Load() != 0 {
		t.Fatal("SQL injection reached origin")
	}
	for _, tc := range []struct {
		encoding string
		size     int
		status   int
	}{{"gzip", 10, 415}, {"", MaxBody + 1, 413}} {
		r = httptest.NewRequest("POST", "http://shop.test/", strings.NewReader(strings.Repeat("a", tc.size)))
		r.Header.Set("Content-Encoding", tc.encoding)
		w = httptest.NewRecorder()
		e.ServeHTTP(w, r)
		if w.Code != tc.status {
			t.Fatalf("wanted %d, got %d", tc.status, w.Code)
		}
	}
	if n.Load() != 0 {
		t.Fatal("rejected body reached origin")
	}
}
func TestJevThresholdTimeoutAndLLMWhitelist(t *testing.T) {
	var classifyCalls atomic.Int64
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		classifyCalls.Add(1)
		json.NewEncoder(w).Encode(map[string]any{"answers": map[string]any{"traffic": map[string]any{"choice": "attack", "probabilities": map[string]float64{"attack": .95, "benign": .03, "uncertain": .02}}}})
	}))
	defer mock.Close()
	e, n := testEngine(t, func(c *Config) {
		c.Jev = Provider{Enabled: true, Endpoint: mock.URL, Model: "mock", TimeoutMS: 100, PerMinute: 10}
		c.HitThreshold = 2
	})
	for i := 1; i <= 2; i++ {
		request(e, "/", "192.0.2.4")
		deadline := time.Now().Add(time.Second)
		for time.Now().Before(deadline) {
			e.mu.Lock()
			completed := 0
			for _, v := range e.events {
				if v.Kind == "classification" {
					completed++
				}
			}
			e.mu.Unlock()
			if completed >= i {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	w := request(e, "/", "192.0.2.4")
	if n.Load() != 2 || strings.Contains(w.Body.String(), "ORIGIN_SECRET") {
		t.Fatal("Jev threshold routing failed")
	}
	if classifyCalls.Load() != 2 {
		t.Fatal("Jev contract not exercised")
	}
	llm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"choices":[{"message":{"content":"{\"action\":\"execute_shell\",\"reason\":\"bad\"}"}}]}`)
	}))
	defer llm.Close()
	c := e.Config()
	c.LLM = Provider{Enabled: true, Endpoint: llm.URL, Model: "mock", TimeoutMS: 1000, PerMinute: 2}
	e.Update(c, "")
	e.analyze(Event{Actor: "test", Revision: e.revision})
	e.mu.Lock()
	errs := e.metrics.ProviderErrors
	e.mu.Unlock()
	if errs != 1 {
		t.Fatal("unknown model action was not rejected")
	}
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { time.Sleep(150 * time.Millisecond); w.WriteHeader(500) }))
	defer slow.Close()
	c = e.Config()
	c.Jev.Endpoint = slow.URL
	c.Jev.TimeoutMS = 50
	e.Update(c, "")
	w = request(e, "/", "192.0.2.5")
	if w.Body.String() != "ORIGIN_SECRET" {
		t.Fatal("provider failure broke normal static fallback")
	}
}
func TestBudgetsAndForwardedIP(t *testing.T) {
	e, n := testEngine(t, func(c *Config) { c.RatePerMinute = 1 })
	r := httptest.NewRequest("GET", "http://shop.test/", nil)
	r.RemoteAddr = "192.0.2.6:100"
	r.Header.Set("User-Agent", "Mozilla/5.0")
	r.Header.Set("X-Forwarded-For", "198.51.100.9")
	e.ServeHTTP(httptest.NewRecorder(), r)
	r.Header.Set("X-Forwarded-For", "198.51.100.10")
	w := httptest.NewRecorder()
	e.ServeHTTP(w, r)
	if w.Code != 429 || n.Load() != 1 {
		t.Fatal("spoofed forwarded IP bypassed rate limit", w.Code, n.Load())
	}
	if !e.reserve("test", 1) || e.reserve("test", 1) {
		t.Fatal("call budget failed")
	}
}
func TestAdminAuthAndPlanValidation(t *testing.T) {
	e, _ := testEngine(t, nil)
	h := Admin(e, "01234567890123456789012345678901", "", "127.0.0.1:18082", "127.0.0.1:18080", web.Assets)
	for _, tc := range []struct {
		host, token string
		status      int
	}{{"localhost:18082", "", 401}, {"evil.example:18082", "01234567890123456789012345678901", 403}, {"localhost:18082", "01234567890123456789012345678901", 200}} {
		r := httptest.NewRequest("GET", "http://"+tc.host+"/api/state", nil)
		r.Header.Set("Authorization", "Bearer "+tc.token)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tc.status {
			t.Fatalf("admin wanted %d got %d", tc.status, w.Code)
		}
	}
	c := e.Config()
	c.Strategies[7] = true
	if e.Update(c, "") == nil {
		t.Fatal("planned strategy could be enabled")
	}
}
func TestConcurrentSnapshotAndUpdate(t *testing.T) {
	e, _ := testEngine(t, nil)
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c := e.Config()
			c.Strategies[1] = true
			if err := e.Update(c, ""); err != nil {
				t.Error(err)
			}
			request(e, "/", "192.0.2.8")
			e.Snapshot()
		}()
	}
	wg.Wait()
}
func TestDisabledJevHasNoCalls(t *testing.T) {
	e, _ := testEngine(t, nil)
	request(e, "/", "192.0.2.7")
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.metrics.JevCalls != 0 || e.metrics.LLMCalls != 0 {
		t.Fatal("disabled provider called")
	}
}

func TestRepeatedNormalTrafficNeverCreatesAttackEvidence(t *testing.T) {
	e, n := testEngine(t, nil)
	for _, host := range []string{"shop.test", "127.0.0.1:18080"} {
		for i := 0; i < 8; i++ {
			r := httptest.NewRequest("GET", "http://"+host+"/api/search?q=Notebook", nil)
			r.RemoteAddr = "192.0.2.50:4567"
			r.Header.Set("User-Agent", "Mozilla/5.0")
			r.Header.Set("Accept", "application/json")
			w := httptest.NewRecorder()
			e.ServeHTTP(w, r)
			if w.Code != 200 || w.Body.String() != "ORIGIN_SECRET" {
				t.Fatalf("normal request %d for %s was diverted: %d %s", i, host, w.Code, w.Body.String())
			}
		}
	}
	if n.Load() != 16 {
		t.Fatal("normal requests did not all reach origin")
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, ev := range e.events {
		if ev.Kind == "request" && (ev.Hits != 0 || len(ev.Signals) != 0) {
			t.Fatalf("normal request was marked suspicious: %+v", ev)
		}
	}
}
func TestRedaction(t *testing.T) {
	r := httptest.NewRequest("GET", "http://example.test/api/customer-secret?token=secret", nil)
	if strings.Contains(safePath(r), "secret") {
		t.Fatal("path value leaked")
	}
	e, _ := testEngine(t, nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, ok := e.classify(ctx, Provider{Endpoint: "http://127.0.0.1:1", TimeoutMS: 50, PerMinute: 1}, Event{}); ok {
		t.Fatal("cancelled request succeeded")
	}
}

func TestLLMAllowedActionAndWakeupModes(t *testing.T) {
	for _, mode := range []string{"sample", "threshold", "timer"} {
		t.Run(mode, func(t *testing.T) {
			called := make(chan struct{}, 8)
			mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				io.WriteString(w, `{"choices":[{"message":{"content":"{\"action\":\"decoy\",\"reason\":\"mock verified decision\"}"}}]}`)
				called <- struct{}{}
			}))
			defer mock.Close()
			e, _ := testEngine(t, func(c *Config) {
				c.LLM = Provider{Enabled: true, Endpoint: mock.URL, Model: "protocol-mock", TimeoutMS: 1000, PerMinute: 2}
				c.SampleEvery = 0
				c.AnalyzeIntervalSeconds = 0
				c.HitThreshold = 2
				if mode == "sample" {
					c.SampleEvery = 2
				}
				if mode == "timer" {
					c.AnalyzeIntervalSeconds = 1
				}
			})
			if mode == "threshold" {
				request(e, "/.env", "192.0.2.20")
				request(e, "/.git/config", "192.0.2.20")
			} else {
				request(e, "/", "192.0.2.20")
				if mode == "sample" {
					request(e, "/", "192.0.2.20")
				}
			}
			select {
			case <-called:
			case <-time.After(3 * time.Second):
				t.Fatal("LLM was not awakened by", mode)
			}
			deadline := time.Now().Add(time.Second)
			applied := false
			for time.Now().Before(deadline) {
				e.mu.Lock()
				for _, ev := range e.events {
					if ev.Kind == "analysis" && ev.Action == "decoy" {
						applied = true
					}
				}
				e.mu.Unlock()
				if applied {
					break
				}
				time.Sleep(5 * time.Millisecond)
			}
			if !applied {
				t.Fatal("valid allowed model decision not applied")
			}
			w := request(e, "/", "192.0.2.20")
			if strings.Contains(w.Body.String(), "ORIGIN_SECRET") {
				t.Fatal("LLM-decoy policy did not protect origin")
			}
		})
	}
}

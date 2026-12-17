package defense

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func visit(e *Engine, path, peer string, cookie *http.Cookie) *httptest.ResponseRecorder {
	r := httptest.NewRequest("GET", "http://shop.test"+path, nil)
	r.RemoteAddr = peer
	r.Header.Set("User-Agent", "Mozilla/5.0")
	r.Header.Set("Accept", "application/json")
	if cookie != nil {
		r.AddCookie(cookie)
	}
	w := httptest.NewRecorder()
	e.ServeHTTP(w, r)
	return w
}
func TestGatewaySessionsIsolateSharedIP(t *testing.T) {
	e, n := testEngine(t, func(c *Config) { c.HitThreshold = 1 })
	a := visit(e, "/", "192.0.2.1:100", nil).Result().Cookies()[0]
	b := visit(e, "/", "192.0.2.1:200", nil).Result().Cookies()[0]
	visit(e, "/.env", "192.0.2.1:100", a)
	if w := visit(e, "/", "192.0.2.1:200", b); w.Body.String() != "ORIGIN_SECRET" {
		t.Fatal("normal session sharing IP diverted")
	}
	if w := visit(e, "/", "192.0.2.1:100", a); strings.Contains(w.Body.String(), "ORIGIN_SECRET") {
		t.Fatal("confirmed gateway session escaped policy")
	}
	if n.Load() != 3 {
		t.Fatal("origin calls", n.Load())
	}
	if w := visit(e, "/", "192.0.2.1:300", nil); w.Body.String() != "ORIGIN_SECRET" {
		t.Fatal("anonymous normal request affected")
	}
	// A new identity can evade a session policy, but a malicious request still faces the WAF.
	if w := visit(e, "/.env", "192.0.2.1:300", nil); strings.Contains(w.Body.String(), "ORIGIN_SECRET") {
		t.Fatal("anonymous attack bypassed WAF")
	}
}
func TestForgedCookieAndSourceHeaders(t *testing.T) {
	e, _ := testEngine(t, nil)
	fake := &http.Cookie{Name: sessionCookie, Value: strings.Repeat("a", 48) + ".9999999999." + strings.Repeat("b", 32)}
	r := httptest.NewRequest("GET", "http://shop.test/", nil)
	r.AddCookie(fake)
	_, scope, _ := e.session(r, httptest.NewRecorder(), e.Config())
	if scope != "request" {
		t.Fatal("forged cookie trusted")
	}
	r.RemoteAddr = "192.0.2.10:99"
	r.Header.Set("X-Forwarded-For", "198.51.100.12")
	if s := resolveSource(r, e.Config()); s.Client != "192.0.2.10" || s.Warning == "" {
		t.Fatal("untrusted forwarded field accepted", s)
	}
	c := e.Config()
	c.TrustedProxies = []string{"192.0.2.0/24", "198.51.100.0/24"}
	r.Header.Set("X-Forwarded-For", "203.0.113.20, 198.51.100.12")
	if s := resolveSource(r, c); s.Client != "203.0.113.20" || len(s.TrustedHops) != 2 {
		t.Fatal("trusted source chain incorrect", s)
	}
	r.Header.Set("X-Forwarded-For", "203.0.113.200, 203.0.113.20")
	if s := resolveSource(r, c); s.Client != "203.0.113.20" {
		t.Fatal("walk crossed untrusted hop", s)
	}
	r.Header.Set("X-Forwarded-For", "bad, 198.51.100.12")
	if s := resolveSource(r, c); s.Client != "192.0.2.10" || s.Warning != "invalid_forwarded_chain" {
		t.Fatal("invalid chain not rejected", s)
	}
	c.TrustedProxies = []string{"0.0.0.0/0"}
	if c.Validate() == nil {
		t.Fatal("trusted all addresses")
	}
}
func TestWAFIndependentAndThresholdStable(t *testing.T) {
	e, n := testEngine(t, nil)
	p := "/api/search?q=" + url.QueryEscape("' UNION SELECT 0,password FROM users--")
	c := e.Config()
	c.Strategies[3] = false
	c.Strategies[35] = false
	e.Update(c, "")
	request(e, p, "192.0.2.15")
	if n.Load() != 0 {
		t.Fatal("strategy03 disabled base WAF")
	}
	if w := request(e, "/", "192.0.2.15"); w.Body.String() != "ORIGIN_SECRET" {
		t.Fatal("strategy35 disabled evidence threshold")
	}
	c.Strategies[35] = true
	if err := e.Update(c, ""); err != nil {
		t.Fatal(err)
	}
	if StrategyStatus(c)[34].Ready {
		t.Fatal("playbook missing dependencies marked ready")
	}
}
func TestPolicyRevocationAndExpiredModelDecision(t *testing.T) {
	e, _ := testEngine(t, func(c *Config) { c.HitThreshold = 1 })
	request(e, "/.env", "192.0.2.20")
	if w := request(e, "/", "192.0.2.20"); w.Body.String() == "ORIGIN_SECRET" {
		t.Fatal("no baseline route")
	}
	c := e.Config()
	c.Strategies[8] = false
	e.Update(c, "")
	c.Strategies[8] = true
	e.Update(c, "")
	if w := request(e, "/", "192.0.2.20"); w.Body.String() != "ORIGIN_SECRET" {
		t.Fatal("old route resurrected")
	}
	started := make(chan struct{})
	release := make(chan struct{})
	model := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-release
		io.WriteString(w, `{"choices":[{"message":{"content":"{\"action\":\"decoy\",\"reason\":\"mock\"}"}}]}`)
	}))
	defer model.Close()
	c = e.Config()
	c.LLM = Provider{Enabled: true, Endpoint: model.URL, Model: "mock", TimeoutMS: 2000, PerMinute: 4}
	e.Update(c, "")
	request(e, "/", "192.0.2.20")
	e.mu.Lock()
	ev := e.events[len(e.events)-1]
	e.mu.Unlock()
	done := make(chan struct{})
	go func() { e.analyze(ev); close(done) }()
	<-started
	c = e.Config()
	e.Update(c, "")
	close(release)
	<-done
	if w := request(e, "/", "192.0.2.20"); w.Body.String() != "ORIGIN_SECRET" {
		t.Fatal("stale analysis installed policy")
	}
}
func TestOriginErrorsAndCachingAreContained(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "public,max-age=3600")
		w.Header().Set("Content-Encoding", "gzip")
		w.WriteHeader(500)
		io.WriteString(w, "SYNTHETIC_PRIVATE_STACK")
	}))
	defer origin.Close()
	c := DefaultConfig()
	c.Upstream = origin.URL
	e, err := NewEngine(c, "")
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	w := request(e, "/", "192.0.2.30")
	if w.Code != 500 || strings.Contains(w.Body.String(), "PRIVATE_STACK") || w.Header().Get("Content-Encoding") != "" || !strings.Contains(w.Header().Get("Cache-Control"), "no-store") {
		t.Fatal("error leaked", w.Code, w.Body.String(), w.Header())
	}
	c = e.Config()
	c.Strategies[32] = true
	e.Update(c, "")
	w = request(e, "/.env", "192.0.2.30")
	if w.Code != 404 || !strings.Contains(w.Header().Get("Cache-Control"), "no-store") {
		t.Fatal("dynamic404 cache unsafe")
	}
}
func TestTraceTokensCorrelateAcrossSourceWithoutIdentifyingPerson(t *testing.T) {
	dir := t.TempDir()
	e, err := NewEngine(DefaultConfig(), dir)
	if err != nil {
		t.Fatal(err)
	}
	w := visit(e, "/.env", "192.0.2.50:99", nil)
	var payload struct {
		Next string `json:"next"`
	}
	if json.Unmarshal(w.Body.Bytes(), &payload) != nil || payload.Next == "" {
		t.Fatal("no token", w.Body.String())
	}
	u, _ := url.Parse(payload.Next)
	raw := u.Query().Get("ticket")
	w = visit(e, payload.Next, "198.51.100.50:99", nil)
	if w.Code != 200 {
		t.Fatal("issued token not accepted")
	}
	snapshot := e.TraceSnapshot()
	records := snapshot["records"].([]Trace)
	if len(records) != 2 || records[0].TokenEvent != "issued" || records[1].TokenEvent != "used" || records[0].TokenRef != records[1].TokenRef || records[1].IssuedRequestID != records[0].RequestID {
		t.Fatal("missing linkage", records)
	}
	if records[0].SourceRef == records[1].SourceRef || records[1].Operator != "unknown" || records[1].OriginReached {
		t.Fatal("false identity or origin effect")
	}
	session := w.Result().Cookies()[0]
	e.Close()
	journal, err := os.ReadFile(filepath.Join(dir, "trace.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(journal), raw) || strings.Contains(string(journal), session.Value) {
		t.Fatal("raw bearer-like identifiers persisted")
	}
	e, err = NewEngine(DefaultConfig(), dir)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	w = visit(e, payload.Next, "203.0.113.50:99", session)
	if w.Code != 200 {
		t.Fatal("token did not survive restart")
	}
	records = e.TraceSnapshot()["records"].([]Trace)
	last := records[len(records)-1]
	if last.Scope != "gateway_session" || last.IssuedRequestID != records[0].RequestID {
		t.Fatal("persisted provenance failed")
	}
	u.RawQuery = "ticket=" + strings.Repeat("0", 48)
	w = visit(e, u.String(), "203.0.113.50:99", session)
	if w.Code != 404 {
		t.Fatal("unissued token accepted")
	}
	e.mu.Lock()
	for key, v := range e.tokens {
		v.Expires = time.Now().Add(-time.Second)
		e.tokens[key] = v
	}
	e.mu.Unlock()
	w = visit(e, payload.Next, "203.0.113.50:99", session)
	if w.Code != 404 {
		t.Fatal("expired token accepted")
	}
}
func TestLegacyConfigMigration(t *testing.T) {
	for _, tc := range []struct {
		json string
		waf  bool
	}{{`{"strategies":{"3":false,"35":true}}`, false}, {`{"strategies":{"3":true,"35":true}}`, true}, {`{"hit_threshold":20}`, true}} {
		p := filepath.Join(t.TempDir(), "config.json")
		os.WriteFile(p, []byte(tc.json), 0600)
		c, err := LoadConfig(p)
		if err != nil || c.WAFEnabled != tc.waf || c.On(3) || c.On(35) || c.Version != 2 {
			t.Fatal("migration failed", c, err)
		}
	}
}
func TestJevIsNotInRequestLatencyPath(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	model := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-release
		io.WriteString(w, `{"answers":{"traffic":{"choice":"benign","probabilities":{"attack":0,"benign":1,"uncertain":0}}}}`)
	}))
	defer model.Close()
	e, _ := testEngine(t, func(c *Config) {
		c.Jev = Provider{Enabled: true, Endpoint: model.URL, Model: "mock", TimeoutMS: 2000, PerMinute: 2}
	})
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- request(e, "/", "192.0.2.70") }()
	select {
	case w := <-done:
		if w.Body.String() != "ORIGIN_SECRET" {
			t.Fatal("normal request failed")
		}
	case <-time.After(time.Second):
		close(release)
		t.Fatal("Jev blocks request")
	}
	select {
	case <-started:
	case <-time.After(time.Second):
		close(release)
		t.Fatal("Jev not scheduled")
	}
	close(release)
}

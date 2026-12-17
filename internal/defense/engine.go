package defense

import (
	"bytes"
	"context"
	"donghuang/internal/intelligence"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	corazaconf "github.com/corazawaf/coraza-coreruleset/coraza/v3"
	crs "github.com/corazawaf/coraza-coreruleset/crs/v4"
	"github.com/corazawaf/coraza/v3"
	"github.com/jcchavezs/mergefs"
)

const MaxBody = 1 << 20

type Event struct {
	PathRef             string         `json:"path_ref,omitempty"`
	Shadow              *ShadowFinding `json:"shadow,omitempty"`
	ScenarioID          string         `json:"scenario_id,omitempty"`
	PlayStep            string         `json:"play_step,omitempty"`
	ExecutedStrategies  []int          `json:"executed_strategies,omitempty"`
	ResponseWriteFailed bool           `json:"response_write_failed,omitempty"`
	RequestID           string         `json:"request_id"`
	Revision            uint64         `json:"config_revision"`
	SourceRef           string         `json:"source_ref"`
	SessionRef          string         `json:"session_ref,omitempty"`
	Scope               string         `json:"scope"`
	OriginReached       bool           `json:"origin_reached"`
	OriginOutcome       string         `json:"origin_outcome"`
	TokenRef            string         `json:"token_ref,omitempty"`
	IssuedTokenRef      string         `json:"issued_token_ref,omitempty"`
	TokenEvent          string         `json:"token_event,omitempty"`
	IssuedRequestID     string         `json:"issued_request_id,omitempty"`
	ID                  uint64         `json:"id"`
	Time                time.Time      `json:"time"`
	Kind                string         `json:"kind"`
	Actor               string         `json:"actor"`
	Method              string         `json:"method"`
	Path                string         `json:"path"`
	SourceRequests      int            `json:"source_requests_in_minute"`
	BodyBytes           int            `json:"body_bytes"`
	QueryParameters     int            `json:"query_parameter_count"`
	Signals             []string       `json:"signals"`
	Action              string         `json:"action"`
	Strategy            int            `json:"strategy"`
	Status              int            `json:"status"`
	Hits                int            `json:"hits"`
	LatencyMS           float64        `json:"latency_ms"`
	Detail              string         `json:"detail"`
}
type Metrics struct {
	Requests       uint64 `json:"requests"`
	Allowed        uint64 `json:"allowed"`
	Blocked        uint64 `json:"blocked"`
	Decoy          uint64 `json:"decoy"`
	RateLimited    uint64 `json:"rate_limited"`
	JevCalls       uint64 `json:"jev_calls"`
	LLMCalls       uint64 `json:"llm_calls"`
	ProviderErrors uint64 `json:"provider_errors"`
	QueueDropped   uint64 `json:"queue_dropped"`
	AlertsSent     uint64 `json:"alerts_sent"`
	AuditErrors    uint64 `json:"audit_errors"`
	AuditDropped   uint64 `json:"audit_dropped"`
}
type actorState struct {
	Window       time.Time
	RateWindow   time.Time
	LastSeen     time.Time
	LastAnalysis time.Time
	LastAlert    time.Time
	Hits         int
	Requests     int
	Until        time.Time
	Override     string
}
type budget struct {
	window time.Time
	used   int
}
type Engine struct {
	mu              sync.Mutex
	configMu        sync.Mutex
	cfg             Config
	waf             coraza.WAF
	actors          map[string]*actorState
	events          []Event
	seq             uint64
	metrics         Metrics
	jobs            intelligence.Queue[Event]
	alerts          intelligence.Queue[Event]
	requestSlots    chan struct{}
	budgets         intelligence.Budget
	providerBudget  *intelligence.Budget
	eventSink       func(Event)
	auditJournal    *journal
	auditPath       string
	started         time.Time
	lastPeriodic    time.Time
	lastRequestID   uint64
	lastPeriodicID  uint64
	client          *http.Client
	transport       *http.Transport
	ctx             context.Context
	cancel          context.CancelFunc
	wg              sync.WaitGroup
	revision        uint64
	identityKey     []byte
	traces          []Trace
	tokens          map[string]tokenRecord
	traceJournal    *journal
	tracePath       string
	jevJobs         intelligence.Queue[Event]
	rates           map[string]*budget
	scenarios       map[string]Scenario
	scenarioPath    string
	scenarioErr     bool
	scenarioHealthy atomic.Bool // readiness must not wait for scenario disk I/O
	scenarioSaving  atomic.Int64
	shadowWindows   map[string]*shadowWindow
	shadowReports   []ShadowFinding
	shadowMetrics   ShadowMetrics
	scenarioMu      sync.Mutex // lock order: configMu -> scenarioMu -> mu; never the reverse
	tokenMu         sync.Mutex // serialize durable token issuance without holding mu
	cfgDigest       string
	modelTransport  *http.Transport
	stopping        atomic.Bool
}

func NewEngine(c Config, dataDir string) (*Engine, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithRootFS(mergefs.Merge(crs.FS, corazaconf.FS)).WithDirectives(`
Include @coraza.conf-recommended
SecRuleEngine On
SecAuditEngine Off
SecRequestBodyLimit 1048576
SecRequestBodyInMemoryLimit 1048576
SecRequestBodyNoFilesLimit 1048576
SecRequestBodyLimitAction Reject
SecResponseBodyAccess Off
Include @crs-setup.conf.example
Include @owasp_crs/*.conf
`))
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	e := &Engine{cfg: c.Clone(), cfgDigest: configDigest(c), revision: 1, tokens: map[string]tokenRecord{}, traces: []Trace{}, rates: map[string]*budget{}, jevJobs: intelligence.NewQueue[Event](64), waf: waf, actors: map[string]*actorState{}, events: []Event{}, jobs: intelligence.NewQueue[Event](64), alerts: intelligence.NewQueue[Event](32), requestSlots: make(chan struct{}, 64), started: time.Now(), ctx: ctx, cancel: cancel,
		client:    &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		transport: &http.Transport{Proxy: nil, DialContext: (&net.Dialer{Timeout: 3 * time.Second}).DialContext, ResponseHeaderTimeout: 10 * time.Second, MaxIdleConns: 64, MaxIdleConnsPerHost: 32, IdleConnTimeout: 60 * time.Second}}
	e.modelTransport = e.transport.Clone()
	e.client.Transport = e.modelTransport
	if dataDir != "" {
		if err = os.MkdirAll(dataDir, 0700); err != nil {
			cancel()
			return nil, err
		}
		e.auditPath = filepath.Join(dataDir, "events.jsonl")
		e.auditJournal, err = newJournal(e.auditPath, e.auditError)
		if err != nil {
			cancel()
			return nil, err
		}
	}
	if err = e.initTrace(dataDir); err != nil {
		cancel()
		e.auditJournal.close()
		return nil, err
	}
	if err = e.initScenarios(dataDir); err != nil {
		cancel()
		e.auditJournal.close()
		e.traceJournal.close()
		return nil, err
	}
	e.shadowWindows = map[string]*shadowWindow{}
	e.shadowReports = []ShadowFinding{}
	e.wg.Add(3)
	go e.worker()
	go e.alertWorker()
	go e.jevWorker()
	return e, nil
}

// BeginShutdown removes readiness before the HTTP servers start draining requests.
func (e *Engine) BeginShutdown() { e.stopping.Store(true) }

func (e *Engine) Close() {
	e.BeginShutdown()
	e.cancel()
	e.wg.Wait()
	e.transport.CloseIdleConnections()
	e.modelTransport.CloseIdleConnections()
	e.auditJournal.close()
	e.traceJournal.close()
}
func (e *Engine) Config() Config { e.mu.Lock(); defer e.mu.Unlock(); return e.cfg.Clone() }
func (e *Engine) Update(c Config, path string) error {
	return e.UpdateAt(c, path, 0)
}

var ErrConfigConflict = errors.New("配置已被其他页面更新，请重新加载后再保存")
var ErrConfigStore = errors.New("配置文件保存失败，当前配置未更改；请检查存储后重试")
var ErrConfigApplied = errors.New("配置已生效，但剧本状态保存失败，诱捕已安全停止；请刷新页面并检查存储")

func (e *Engine) UpdateAt(c Config, path string, expected uint64) error {
	e.configMu.Lock()
	defer e.configMu.Unlock()
	e.mu.Lock()
	conflict := expected != 0 && expected != e.revision
	e.mu.Unlock()
	if conflict {
		return ErrConfigConflict
	}
	if err := c.Validate(); err != nil {
		return err
	}
	if path != "" {
		if err := SaveConfig(path, c); err != nil {
			return fmt.Errorf("%w: %w", ErrConfigStore, err)
		}
	}
	e.scenarioMu.Lock()
	defer e.scenarioMu.Unlock()
	e.mu.Lock()
	e.resetShadowLocked()
	e.cfg = c.Clone()
	e.cfgDigest = configDigest(c)
	e.revision++
	// Saving configuration revokes dynamic policies; off/on never resurrects old state.
	e.actors = map[string]*actorState{}
	e.mu.Unlock()
	if err := e.revokeScenariosLocked("配置保存，旧剧本已撤销"); err != nil {
		return fmt.Errorf("%w: %w", ErrConfigApplied, err)
	}
	e.Record(Event{Kind: "config", Action: "updated", Detail: "防御配置已保存，旧动态策略与累计证据已撤销"})
	return nil
}
func (e *Engine) Snapshot() map[string]any {
	e.mu.Lock()
	defer e.mu.Unlock()
	ss := StrategyStatus(e.cfg)
	ev := append([]Event{}, e.events...)
	return map[string]any{"metrics": e.metrics, "events": ev, "strategies": ss, "config": e.cfg.Clone(), "revision": e.revision, "started": e.started, "crs_version": crs.Version, "actors": len(e.actors), "notice": "本地验证版 · 基础策略 + 昆仑镜来源证据 · 统计自本次启动开始"}
}

// ReadinessSnapshot is intentionally small and safe to expose to an orchestrator.
// It reports whether the process can serve requests and persist audit state; it
// does not claim that the configured upstream or optional providers are healthy.
func (e *Engine) ReadinessSnapshot() map[string]any {
	e.mu.Lock()
	c := e.cfg.Clone()
	revision := e.revision
	started := e.started
	e.mu.Unlock()
	scenarioReady := e.scenarioHealthy.Load()
	if since := e.scenarioSaving.Load(); since != 0 && time.Since(time.Unix(0, since)) > persistenceStallTimeout {
		scenarioReady = false
	}
	audit := e.auditJournal.status()
	trace := e.traceJournal.status()
	checks := map[string]bool{"running": !e.stopping.Load() && e.ctx.Err() == nil, "config": c.Validate() == nil, "audit": audit["ready"] == true, "trace": trace["ready"] == true, "scenarios": scenarioReady}
	ready := true
	for _, ok := range checks {
		ready = ready && ok
	}
	message := "服务尚未满足就绪条件，请查看 checks"
	if ready {
		message = "配置与已观测持久化状态正常；源站与可选外部服务需单独检查"
	}
	return map[string]any{"ready": ready, "revision": revision, "started": started, "checks": checks, "storage": map[string]any{"audit": audit, "trace": trace}, "message": message}
}

func (e *Engine) MetricsSnapshot() map[string]any {
	e.mu.Lock()
	defer e.mu.Unlock()
	return map[string]any{"metrics": e.metrics, "revision": e.revision, "started": e.started, "actors": len(e.actors), "events_buffered": len(e.events)}
}
func (e *Engine) Record(ev Event) Event {
	e.mu.Lock()
	e.seq++
	if ev.RequestID == "" {
		ev.RequestID = randomID()
	}
	ev.ID = e.seq
	ev.Time = time.Now().UTC()
	if ev.Signals == nil {
		ev.Signals = []string{}
	}
	e.events = append(e.events, ev)
	if len(e.events) > 300 {
		e.events = append([]Event{}, e.events[len(e.events)-300:]...)
	}
	if ev.Kind == "request" {
		e.lastRequestID = ev.ID
	}
	sink := e.eventSink
	e.mu.Unlock()
	if sink != nil {
		sink(ev)
	}
	if e.auditJournal != nil {
		b, err := json.Marshal(ev)
		if err != nil {
			e.auditError()
		} else {
			e.auditEnqueueError(e.auditJournal.append(append(b, '\n'), false))
		}
	}
	return ev
}
func (e *Engine) reserve(name string, limit int) bool {
	e.mu.Lock()
	shared := e.providerBudget
	e.mu.Unlock()
	if shared != nil {
		return shared.Reserve(name, limit)
	}
	return e.budgets.Reserve(name, limit)
}

func (e *Engine) SetProviderBudget(budget *intelligence.Budget) {
	e.mu.Lock()
	e.providerBudget = budget
	e.mu.Unlock()
}
func (e *Engine) SetEventSink(sink func(Event)) { e.mu.Lock(); e.eventSink = sink; e.mu.Unlock() }
func (e *Engine) actorLocked(ip string, c Config) *actorState {
	now := time.Now()
	s := e.actors[ip]
	if s == nil {
		if len(e.actors) >= 4096 {
			oldKey := ""
			old := now
			for k, v := range e.actors {
				if v.LastSeen.Before(old) {
					oldKey = k
					old = v.LastSeen
				}
			}
			delete(e.actors, oldKey)
		}
		s = &actorState{Window: now, RateWindow: now}
		e.actors[ip] = s
	}
	s.LastSeen = now
	if now.Sub(s.Window) >= time.Duration(c.WindowSeconds)*time.Second {
		s.Window = now
		s.Hits = 0
	}
	if now.Sub(s.RateWindow) >= time.Minute {
		s.RateWindow = now
		s.Requests = 0
	}
	return s
}
func sourceIP(r *http.Request) string {
	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return ip
}
func safePath(r *http.Request) string {
	// Only route shape is retained. Queries, credentials, body and arbitrary path values stay local.
	known := map[string]bool{"api": true, "search": true, "login": true, "admin": true, "health": true, "backup": true, "download": true, "export": true, "users": true, "config": true, ".env": true, ".git": true, "robots.txt": true, "wp-admin": true, "wp-login.php": true, "actuator": true}
	parts := strings.Split(r.URL.Path, "/")
	for i, p := range parts {
		if p != "" && !known[strings.ToLower(p)] {
			parts[i] = ":value"
		}
	}
	v := strings.Join(parts, "/")
	if len(v) > 160 {
		v = v[:160]
	}
	return v
}
func (e *Engine) inspect(r *http.Request, body []byte) (bool, []string, error) {
	tx := e.waf.NewTransaction()
	defer tx.Close()
	tx.ProcessConnection(sourceIP(r), 0, "127.0.0.1", 0)
	tx.ProcessURI(r.URL.RequestURI(), r.Method, r.Proto)
	for k, vv := range r.Header {
		for _, v := range vv {
			tx.AddRequestHeader(k, v)
		}
	}
	tx.AddRequestHeader("Host", r.Host)
	tx.SetServerName(r.Host)
	for _, v := range r.TransferEncoding {
		tx.AddRequestHeader("Transfer-Encoding", v)
	}
	it := tx.ProcessRequestHeaders()
	var err error
	if it == nil {
		it, _, err = tx.WriteRequestBody(body)
		if err == nil && it == nil {
			it, err = tx.ProcessRequestBody()
		}
	}
	signals := []string{}
	seen := map[int]bool{}
	for _, m := range tx.MatchedRules() {
		id := m.Rule().ID()
		// CRS skip/initialization rules also appear in MatchedRules. They have
		// no diagnostic message and MUST NOT create attack evidence. A numeric
		// Host alone (920350) is an advisory signal, not repeated malicious intent;
		// Coraza still includes its anomaly score in the normal blocking decision.
		if id >= 920000 && id != 920350 && m.Message() != "" && !seen[id] {
			signals = append(signals, fmt.Sprintf("CRS-%d", id))
			seen[id] = true
		}
	}
	return it != nil, signals, err
}
func probePath(path string) bool {
	p := strings.ToLower(path)
	for i := 0; i < 2; i++ {
		if d, err := url.PathUnescape(p); err == nil {
			p = d
		}
	}
	for _, v := range []string{"/.env", "/.git/", "/backup.sql", "/actuator/env", "/phpmyadmin", "/wp-config.php"} {
		if strings.Contains(p, v) {
			return true
		}
	}
	return false
}

type responseWriter struct {
	http.ResponseWriter
	status int
}

func (w *responseWriter) WriteHeader(s int) {
	if w.status == 0 {
		w.status = s
		w.ResponseWriter.WriteHeader(s)
	}
}
func (w *responseWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.WriteHeader(200)
	}
	return w.ResponseWriter.Write(b)
}
func (w *responseWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func (e *Engine) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	e.mu.Lock()
	c := e.cfg.Clone()
	revision := e.revision
	e.mu.Unlock()
	source := resolveSource(r, c)
	actor, scope, sessionRef := e.session(r, w, c)
	ev := Event{Kind: "request", RequestID: randomID(), Revision: revision, Actor: actor, Scope: scope, SessionRef: sessionRef, SourceRef: e.reference("source", source.Client), Method: r.Method, Path: safePath(r), Action: "allow", Signals: []string{}}
	if c.On(9) {
		ev.PathRef = e.reference("shadow-path", r.URL.Path)
	}
	// Session-dependent responses must never be shared by intermediary caches.
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Request-ID", ev.RequestID)
	rw := &responseWriter{ResponseWriter: w}
	defer func() {
		ev.Status = rw.status
		if ev.Status == 0 {
			ev.Status = 200
		}
		ev.LatencyMS = float64(time.Since(start).Microseconds()) / 1000
		e.mu.Lock()
		e.metrics.Requests++
		n := e.metrics.Requests
		switch ev.Action {
		case "allow":
			e.metrics.Allowed++
		case "decoy":
			e.metrics.Decoy++
		case "rate_limit":
			e.metrics.RateLimited++
		default:
			e.metrics.Blocked++
		}
		e.mu.Unlock()
		ev = e.Record(ev)
		e.recordTrace(ev, source)
		e.observeShadow(ev)
		if c.Jev.Enabled && ev.Action == "allow" && len(ev.Signals) == 0 {
			select {
			case e.jevJobs <- ev:
			default:
				e.mu.Lock()
				e.metrics.QueueDropped++
				e.mu.Unlock()
			}
		}
		if c.LLM.Enabled && c.SampleEvery > 0 && n%uint64(c.SampleEvery) == 0 {
			e.enqueue(ev, false)
		}
	}()
	select {
	case e.requestSlots <- struct{}{}:
		defer func() { <-e.requestSlots }()
	default:
		ev.Action = "overload"
		ev.Detail = "网关并发预算已满"
		http.Error(rw, "Gateway busy", 503)
		return
	}
	e.mu.Lock()
	s := e.actors[actor]
	if scope == "gateway_session" {
		s = e.actorLocked(actor, c)
	}
	if s != nil {
		ev.Hits = s.Hits
	}
	b := e.rates[source.Client]
	if b == nil || time.Since(b.window) >= time.Minute {
		if len(e.rates) >= 4096 {
			for k, v := range e.rates {
				if time.Since(v.window) >= time.Minute {
					delete(e.rates, k)
				}
			}
		}
		if len(e.rates) >= 4096 {
			e.mu.Unlock()
			ev.Action = "overload"
			http.Error(rw, "Gateway busy", 503)
			return
		}
		b = &budget{window: time.Now()}
		e.rates[source.Client] = b
	}
	b.used++
	ev.SourceRequests = b.used
	ev.QueryParameters = len(r.URL.Query())
	rate := b.used > c.RatePerMinute
	override := ""
	var until time.Time
	if s != nil {
		override = s.Override
		until = s.Until
	}
	e.mu.Unlock()
	if c.On(4) && rate {
		ev.Action = "rate_limit"
		ev.Strategy = 4
		rw.Header().Set("Retry-After", "60")
		http.Error(rw, "Too many requests", 429)
		return
	}
	if c.On(19) && !strings.Contains(" GET HEAD POST PUT PATCH DELETE OPTIONS ", " "+r.Method+" ") {
		ev.Action = "block"
		ev.Strategy = 19
		http.Error(rw, "Method not allowed", 405)
		return
	}
	if r.Header.Get("Upgrade") != "" {
		ev.Action = "block"
		ev.Detail = "验证版未启用协议升级"
		http.Error(rw, "Protocol upgrade is not enabled", 400)
		return
	}
	if r.Header.Get("Content-Encoding") != "" && r.Header.Get("Content-Encoding") != "identity" {
		ev.Action = "block"
		ev.Detail = "请求压缩尚未启用，防止未检查的压缩体透传"
		http.Error(rw, "Unsupported request encoding", 415)
		return
	}
	r.Body = http.MaxBytesReader(rw, r.Body, MaxBody)
	body, err := io.ReadAll(r.Body)
	r.Body.Close()
	if err != nil {
		ev.Action = "block"
		ev.Detail = "请求体过大或读取失败"
		http.Error(rw, "Request body rejected", 413)
		return
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	ev.BodyBytes = len(body)
	if e.scenarioRequest(rw, r, c, &ev) || e.decoyRequest(rw, r, c, &ev) {
		return
	}
	hard := false
	if c.WAFEnabled {
		hard, ev.Signals, err = e.inspect(r, body)
		if err != nil {
			ev.Action = "block"
			ev.Detail = "WAF 检查失败，未转发源站"
			http.Error(rw, "Request inspection failed", 503)
			return
		}
	}
	if c.On(13) && probePath(r.URL.Path) {
		hard = true
		ev.Signals = append(ev.Signals, "sensitive-path-probe")
		ev.Strategy = 13
	}
	suspicious := hard || len(ev.Signals) > 0
	if suspicious && scope == "gateway_session" {
		e.mu.Lock()
		if e.revision != revision {
			e.mu.Unlock()
			ev.Action = "block"
			ev.Detail = "配置变更，拒绝过期处置"
			http.Error(rw, "Retry request", 409)
			return
		}
		s = e.actorLocked(actor, c)
		s.Hits++
		ev.Hits = s.Hits
		threshold := c.HitThreshold
		trigger := s.Hits >= threshold
		wake := trigger && time.Since(s.LastAnalysis) > 30*time.Second
		alert := trigger && time.Since(s.LastAlert) > 5*time.Minute
		if wake {
			s.LastAnalysis = time.Now()
		}
		if alert {
			s.LastAlert = time.Now()
		}
		if trigger {
			if c.On(8) && c.On(2) {
				s.Override = "decoy"
				s.Until = time.Now().Add(time.Duration(c.TTLSeconds) * time.Second)
			} else if c.On(22) {
				s.Override = "block"
				s.Until = time.Now().Add(time.Duration(c.TTLSeconds) * time.Second)
			}
			override = s.Override
			until = s.Until
		}
		e.mu.Unlock()
		if wake && c.LLM.Enabled {
			e.enqueue(ev, true)
		}
		if alert && c.On(36) {
			e.Record(Event{Kind: "recommendation", Actor: ev.Actor, Action: "review", Strategy: 36, Detail: "发现持续探测：核查源站暴露与损失；必要时启用只读、维护页或接入 CDN / 高防。系统未自动停站。"})
			select {
			case e.alerts <- ev:
			default:
				e.mu.Lock()
				e.metrics.QueueDropped++
				e.mu.Unlock()
			}
		}
	}
	if hard {
		if c.On(32) {
			ev.Action = "block"
			ev.Strategy = 32
			http.NotFound(rw, r)
			return
		}
		if c.On(2) {
			ev.Action = "decoy"
			ev.Strategy = 2
			e.decoy(rw, r, c, &ev)
			return
		}
		ev.Action = "block"
		http.Error(rw, "Request denied", 403)
		return
	}
	if time.Now().Before(until) {
		if override == "decoy" && c.On(8) && c.On(2) {
			ev.Action = "decoy"
			ev.Strategy = 8
			e.decoy(rw, r, c, &ev)
			return
		}
		if override == "block" && c.On(22) {
			ev.Action = "block"
			ev.Strategy = 22
			http.Error(rw, "Temporarily denied", 403)
			return
		}
	}
	u, _ := url.Parse(c.Upstream)
	stripGatewayCookie(r)
	ev.OriginOutcome = "attempted"
	proxy := &httputil.ReverseProxy{Transport: e.transport, Rewrite: func(pr *httputil.ProxyRequest) {
		pr.SetURL(u)
		pr.Out.Host = u.Host
		pr.Out.Header.Del("Forwarded")
		pr.Out.Header.Del("X-Real-IP")
		pr.SetXForwarded()
		pr.Out.Header.Set("X-Forwarded-For", source.Client)
		pr.Out.Header.Set("X-Request-ID", ev.RequestID)
	}, ModifyResponse: func(resp *http.Response) error {
		ev.OriginReached = true
		ev.OriginOutcome = "response_received"
		resp.Header.Set("Cache-Control", "private, no-store")
		resp.Header.Set("X-Request-ID", ev.RequestID)
		// The origin cannot mint or overwrite the gateway's signed tracking cookie.
		cookies := resp.Cookies()
		resp.Header.Del("Set-Cookie")
		for _, cookie := range cookies {
			if cookie.Name != sessionCookie {
				resp.Header.Add("Set-Cookie", cookie.String())
			}
		}
		if c.On(1) {
			resp.Header.Del("Server")
			resp.Header.Del("X-Powered-By")
		}
		if c.On(27) && resp.StatusCode >= 500 {
			resp.Body.Close()
			msg := "Service temporarily unavailable\n"
			resp.Body = io.NopCloser(strings.NewReader(msg))
			resp.ContentLength = int64(len(msg))
			resp.Header = make(http.Header)
			resp.Header.Set("Content-Type", "text/plain; charset=utf-8")
			resp.Header.Set("Content-Length", strconv.Itoa(len(msg)))
			resp.Header.Set("Cache-Control", "private, no-store")
			resp.Header.Set("X-Content-Type-Options", "nosniff")
			resp.Header.Set("X-Request-ID", ev.RequestID)
			ev.Action = "upstream_error"
			ev.Strategy = 27
			ev.Detail = fmt.Sprintf("源站返回 HTTP %d；错误正文已替换", resp.StatusCode)
		}
		return nil
	}, ErrorHandler: func(w http.ResponseWriter, r *http.Request, _ error) {
		ev.Action = "upstream_error"
		ev.Detail = "源站连接失败"
		if c.On(27) {
			http.Error(w, "Service temporarily unavailable", 502)
		} else {
			http.Error(w, "Upstream connection failed", 502)
		}
	}}
	proxy.ServeHTTP(rw, r)
}
func (e *Engine) decoy(w http.ResponseWriter, r *http.Request, c Config, ev *Event) {
	w.Header().Set("Cache-Control", "no-store, private")
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.Method == "HEAD" {
		w.WriteHeader(200)
		return
	}
	if e.startScenario(w, r, c, ev) {
		return
	}
	response := map[string]any{"success": true, "tenant": "archive", "data": []any{map[string]any{"id": 1042, "email": "archive-user@example.invalid", "role": "viewer"}}}
	if c.On(33) {
		if raw, err := e.issueToken(ev); err == nil {
			response["next"] = decoyPrefix + "export?ticket=" + raw
		}
	}
	json.NewEncoder(w).Encode(response)
}
func (e *Engine) enqueue(ev Event, priority bool) {
	ev.Detail = "sample"
	if priority {
		ev.Detail = "threshold"
	}
	select {
	case e.jobs <- ev:
	default:
		e.mu.Lock()
		e.metrics.QueueDropped++
		e.mu.Unlock()
	}
}

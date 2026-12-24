package hostagent

import (
	"context"
	"donghuang/internal/intelligence"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

type aiModelView struct {
	ModelProfile
	KeySource string              `json:"key_source"`
	KeyHint   string              `json:"key_hint,omitempty"`
	Health    intelligence.Health `json:"health"`
	Purposes  []string            `json:"purposes"`
}

type aiPurposeView struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Chain    []string `json:"chain"`
	Active   string   `json:"active,omitempty"`
	Model    string   `json:"model,omitempty"`
	State    string   `json:"state"`
	Fallback bool     `json:"fallback"`
	// Inherited marks a purpose with no chain of its own that borrows another's.
	Inherited bool `json:"inherited,omitempty"`
}

type aiTestRequest struct {
	Profile   string                         `json:"profile"`
	Protocol  string                         `json:"protocol"`
	Endpoint  string                         `json:"endpoint"`
	Model     string                         `json:"model"`
	Reasoning intelligence.ReasoningSettings `json:"reasoning,omitzero"`
	KeyEnv    string                         `json:"key_env"`
	Key       string                         `json:"key"`
	TimeoutMS int                            `json:"timeout_ms"`
	AllowHTTP bool                           `json:"allow_http"`
}

// The test prompt carries no host evidence; only the configured endpoint, model
// and key are exercised, through the same structured-JSON path production uses.
const connectivityPrompt = `Connectivity check from a host security console. Reply with a JSON object that has exactly one field "reply": one short Chinese sentence naming the model you are.`

const maxTestsPerMinute = 12

func (a *Agent) serveAI(w http.ResponseWriter, r *http.Request, path string) bool {
	switch {
	case path == "ai" && r.Method == http.MethodGet:
		writeAPI(w, a.aiOverview())
	case (path == "ai/test" || path == "ai/reasoning/probe") && r.Method == http.MethodPost:
		var req aiTestRequest
		if err := decodeBody(w, r, &req); err != nil {
			apiError(w, err)
			return true
		}
		if !modelTestWriteDeadline(w, modelTestTimeout(req.TimeoutMS)) {
			return true
		}
		if path == "ai/reasoning/probe" {
			writeAPI(w, a.probeReasoning(r.Context(), req))
		} else {
			writeAPI(w, a.testModel(r.Context(), req))
		}
	case path == "ai/catalog" && r.Method == http.MethodPost:
		var req aiTestRequest
		if err := decodeBody(w, r, &req); err != nil {
			apiError(w, err)
			return true
		}
		// Listing is how an operator finds the model name, so it needs none.
		if strings.TrimSpace(req.Model) == "" {
			req.Model = "model-list"
		}
		p, err := a.testProvider(req)
		if err != nil {
			apiError(w, err)
			return true
		}
		if !modelTestWriteDeadline(w, 30000) {
			return true
		}
		if !a.providerBudget.Reserve("llm-test", maxTestsPerMinute) {
			apiError(w, errTestBudget)
			return true
		}
		catalog, err := intelligence.ListModelCatalog(r.Context(), intelligence.NewHTTPClient(), p)
		if err != nil {
			apiError(w, err)
			return true
		}
		writeAPI(w, catalog)
	case strings.HasPrefix(path, "ai/keys/") && (r.Method == http.MethodPut || r.Method == http.MethodDelete):
		id := strings.TrimPrefix(path, "ai/keys/")
		key := ""
		if r.Method == http.MethodPut {
			var body struct {
				Key string `json:"key"`
			}
			if err := decodeBody(w, r, &body); err != nil {
				apiError(w, err)
				return true
			}
			if strings.TrimSpace(body.Key) == "" {
				apiError(w, errEmptyKey)
				return true
			}
			key = body.Key
		}
		if err := a.SetModelKey(id, key); err != nil {
			apiError(w, err)
			return true
		}
		writeAPI(w, map[string]any{"saved": true})
	case path == "ai/reset" && r.Method == http.MethodPost:
		var body struct {
			Profile string `json:"profile"`
		}
		if err := decodeBody(w, r, &body); err != nil {
			apiError(w, err)
			return true
		}
		a.meter.Reset(body.Profile)
		a.mu.Lock()
		a.assetRevision++
		a.touchReadModelLocked()
		a.mu.Unlock()
		writeAPI(w, map[string]any{"reset": true})
	default:
		return false
	}
	return true
}

type aiError string

func (e aiError) Error() string { return string(e) }

const (
	errTestBudget = aiError("测试过于频繁，请一分钟后再试")
	errEmptyKey   = aiError("密钥不能为空；清除密钥请使用删除")
)

func (a *Agent) aiOverview() map[string]any {
	a.mu.Lock()
	defer a.mu.Unlock()
	models, routes, legacy := a.config.AI.effectiveModels()
	views := []aiModelView{}
	for _, m := range models {
		v := aiModelView{ModelProfile: m, KeySource: "missing", Health: a.meter.Health(m.ID), Purposes: []string{}}
		if key := a.modelKeys[m.ID]; key != "" {
			v.KeySource, v.KeyHint = "stored", keyHint(key)
		} else if m.KeyEnv != "" && os.Getenv(m.KeyEnv) != "" {
			v.KeySource = "env"
		}
		for _, purpose := range allPurposes {
			for _, id := range routes.chain(purpose) {
				if id == m.ID {
					v.Purposes = append(v.Purposes, purpose)
				}
			}
		}
		views = append(views, v)
	}
	purposes := []aiPurposeView{}
	for _, purpose := range allPurposes {
		view := aiPurposeView{ID: purpose, Name: purposeNames[purpose], Chain: append([]string{}, routes.chain(purpose)...), State: "ready", Inherited: purpose == purposeAnalysis && len(routes.Analysis) == 0}
		p, reason := a.providerLocked(purpose)
		if reason != "" {
			view.State = reason
		} else {
			view.Active, view.Model = p.Profile, p.Model
			chain := a.chainLocked(purpose)
			view.Fallback = len(chain) > 0 && chain[0].Profile != p.Profile
		}
		if reason == "" && !a.config.AI.AllowEvidenceExport {
			view.State = "awaiting_consent"
		}
		purposes = append(purposes, view)
	}
	usage, recent, since := a.meter.Snapshot()
	if usage == nil {
		usage = []intelligence.Usage{}
	}
	if recent == nil {
		recent = []intelligence.Call{}
	}
	return map[string]any{"legacy": legacy, "allow_evidence_export": a.config.AI.AllowEvidenceExport, "no_investigation": a.config.AI.NoInvestigation, "models": views, "routes": routes, "purposes": purposes, "usage": usage, "recent": recent, "since": since, "revision": a.revision, "replay": a.status.Replay, "asset_status": a.aiStatus}
}

// testProvider builds the provider a test exercises: the form's unsaved
// endpoint and model, with the typed key or, when blank, the saved profile's.
func (a *Agent) testProvider(req aiTestRequest) (intelligence.Provider, error) {
	timeout := modelTestTimeout(req.TimeoutMS)
	id := req.Profile
	if id == "" {
		id = "candidate"
	}
	m := ModelProfile{ID: id, Name: "待测模型", Enabled: true, Protocol: req.Protocol, Endpoint: strings.TrimSpace(req.Endpoint), Model: strings.TrimSpace(req.Model), Reasoning: &req.Reasoning, KeyEnv: strings.TrimSpace(req.KeyEnv), TimeoutMS: timeout, PerMinute: 1, AllowHTTP: req.AllowHTTP}
	if !profileID.MatchString(m.ID) {
		return intelligence.Provider{}, aiError("模型标识无效")
	}
	if err := m.validateEndpoint(); err != nil {
		return intelligence.Provider{}, err
	}
	p := m.provider()
	p.Note = a.answerNote()
	p.Compatibility = a.meter
	p.Retry = &intelligence.RetryBudget{Reserve: func() bool { return a.providerBudget.Reserve("llm-test", maxTestsPerMinute) }}
	p.Secret = strings.TrimSpace(req.Key)
	if p.Secret == "" && req.Profile != "" {
		a.mu.Lock()
		stored := a.modelKeys[req.Profile]
		models, _, _ := a.config.AI.effectiveModels()
		var saved ModelProfile
		for _, model := range models {
			if model.ID == req.Profile {
				saved = model
				break
			}
		}
		a.mu.Unlock()
		// An unsaved address can target a different operator. Never forward a
		// retained credential there as a side effect of catalog/test/probe.
		if (stored != "" || saved.KeyEnv != "" && saved.KeyEnv == req.KeyEnv) && !sameModelOrigin(saved.Endpoint, p.Endpoint) {
			return intelligence.Provider{}, aiError("接口的主机、端口或协议已改变；请为新地址重新填写密钥后再测试。原密钥不会发送。")
		}
		p.Secret = stored
	}
	if !p.HasKey() {
		return intelligence.Provider{}, aiError("没有可用的密钥：请填写密钥，或先为该模型保存密钥")
	}
	return p, nil
}

func sameModelOrigin(a, b string) bool {
	left, err1 := url.Parse(strings.TrimSpace(a))
	right, err2 := url.Parse(strings.TrimSpace(b))
	if err1 != nil || err2 != nil || left.Hostname() == "" || !strings.EqualFold(left.Scheme, right.Scheme) || !strings.EqualFold(left.Hostname(), right.Hostname()) {
		return false
	}
	port := func(u *url.URL) string {
		if v := u.Port(); v != "" {
			return v
		}
		if u.Scheme == "https" {
			return "443"
		}
		return "80"
	}
	return port(left) == port(right)
}

func (a *Agent) probeReasoning(ctx context.Context, req aiTestRequest) intelligence.ReasoningProbe {
	p, err := a.testProvider(req)
	if err != nil {
		return intelligence.ReasoningProbe{State: "unknown", Detail: err.Error()}
	}
	if p.Reasoning == (intelligence.ReasoningSettings{}) {
		return intelligence.ReasoningProbe{State: "unknown", Detail: "服务商默认不发送推理参数，请先选定要探测的设置。"}
	}
	if !a.providerBudget.Reserve("llm-test", maxTestsPerMinute) {
		return intelligence.ReasoningProbe{State: "unknown", Detail: errTestBudget.Error()}
	}
	client := intelligence.NewHTTPClient()
	defer client.CloseIdleConnections()
	return intelligence.ProbeReasoning(ctx, client, p)
}

func (a *Agent) testModel(ctx context.Context, req aiTestRequest) map[string]any {
	p, err := a.testProvider(req)
	if err != nil {
		return map[string]any{"ok": false, "error": err.Error()}
	}
	if !a.providerBudget.Reserve("llm-test", maxTestsPerMinute) {
		return map[string]any{"ok": false, "error": errTestBudget.Error()}
	}
	var out struct {
		Reply string `json:"reply"`
	}
	started := time.Now()
	p.Meter = intelligence.NewMeter()
	err = intelligence.ChatJSON(ctx, intelligence.NewHTTPClient(), p, connectivityPrompt, map[string]string{"check": "connectivity"}, &out, 1024)
	latency := time.Since(started).Milliseconds()
	_, attempts, _ := p.Meter.Snapshot()
	requestCount, usageReported, modelResponded := 0, false, false
	if len(attempts) > 0 {
		requestCount, usageReported = attempts[0].Attempts, attempts[0].UsageReported
		modelResponded = attempts[0].ModelResponded
	}
	// A test of the saved configuration and saved key is evidence about that
	// profile: passing clears its breaker, failing counts toward it. Tests of
	// unsaved form values never touch a saved profile's health.
	saved := false
	if req.Profile != "" && strings.TrimSpace(req.Key) == "" {
		a.mu.Lock()
		models, _, _ := a.config.AI.effectiveModels()
		for _, m := range models {
			storedURL, storedErr := intelligence.ModelEndpoint(m.Endpoint, m.Protocol)
			testURL, testErr := intelligence.ModelEndpoint(p.Endpoint, p.Protocol)
			saved = saved || (storedErr == nil && testErr == nil && m.ID == req.Profile && m.Protocol == p.Protocol && storedURL == testURL && m.Model == p.Model && m.KeyEnv == p.KeyEnv && m.AllowHTTP == p.AllowHTTP && m.reasoning() == p.Reasoning)
		}
		a.mu.Unlock()
	}
	if err != nil {
		kind := intelligence.FailureKind(err)
		if ctx.Err() != nil {
			kind = "cancelled"
		}
		if saved {
			a.meter.Observe(req.Profile, kind, err.Error())
			a.bumpAssets()
		}
		return map[string]any{"ok": false, "error": err.Error(), "kind": kind, "latency_ms": latency, "model": p.Model, "attempts": requestCount, "usage_reported": usageReported, "model_responded": modelResponded}
	}
	reply := strings.TrimSpace(out.Reply)
	if len(reply) > 300 {
		reply = reply[:300]
	}
	if saved {
		a.markHealthy(req.Profile)
		a.bumpAssets()
	}
	return map[string]any{"ok": true, "latency_ms": latency, "model": p.Model, "reply": reply, "attempts": requestCount, "usage_reported": usageReported, "model_responded": modelResponded}
}

func modelTestTimeout(value int) int {
	if value < 1000 || value > 120000 {
		return 30000
	}
	return value
}

// Only these synchronous provider probes extend the console's short write
// deadline. Context cancellation and the provider's total budget remain active.
func modelTestWriteDeadline(w http.ResponseWriter, milliseconds int) bool {
	if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(time.Duration(milliseconds+5000) * time.Millisecond)); err != nil {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusServiceUnavailable)
		writeAPI(w, map[string]string{"error": "当前 HTTP 适配层不支持模型测试所需的响应期限，请检查服务端配置"})
		return false
	}
	return true
}

func (a *Agent) bumpAssets() {
	a.mu.Lock()
	a.assetRevision++
	a.touchReadModelLocked()
	a.mu.Unlock()
}

// markHealthy records a passing test as the profile's last good contact, so
// the card shows "正常" rather than "尚未调用" without counting usage.
func (a *Agent) markHealthy(profile string) { a.meter.MarkOK(profile) }

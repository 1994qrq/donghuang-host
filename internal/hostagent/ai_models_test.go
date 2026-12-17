package hostagent

import (
	"bytes"
	"context"
	"donghuang/internal/intelligence"
	"donghuang/internal/inventory"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func fakeProvider(t *testing.T, status int, reply string) (*httptest.Server, *[]string) {
	t.Helper()
	auth := []string{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth = append(auth, r.Header.Get("Authorization"))
		if status != 200 {
			w.WriteHeader(status)
			return
		}
		if r.URL.Path == "/v1/models" {
			_, _ = w.Write([]byte(`{"data":[{"id":"model-b"},{"id":"model-a"},{"id":"model-a"}]}`))
			return
		}
		content, _ := json.Marshal(map[string]string{"reply": reply})
		_ = json.NewEncoder(w).Encode(map[string]any{"usage": map[string]int{"prompt_tokens": 12, "completion_tokens": 7}, "choices": []map[string]any{{"finish_reason": "stop", "message": map[string]string{"content": string(content)}}}})
	}))
	t.Cleanup(server.Close)
	return server, &auth
}

func modelConfig(endpoint string) Config {
	c := DefaultConfig()
	c.AI = AIConfig{AllowEvidenceExport: true, Models: []ModelProfile{
		{ID: "main", Name: "主模型", Enabled: true, Endpoint: endpoint, Model: "m1", TimeoutMS: 2000, PerMinute: 6},
		{ID: "spare", Name: "备用", Enabled: true, Endpoint: endpoint, Model: "m2", TimeoutMS: 2000, PerMinute: 6},
	}, Routes: AIRoutes{Assets: []string{"main", "spare"}, Vulnerabilities: []string{"spare"}}}
	return c
}

func newModelAgent(t *testing.T, c Config) *Agent {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "host.json")
	if err := SaveConfig(path, c); err != nil {
		t.Fatal(err)
	}
	a, err := NewWithConfig(c, filepath.Join(dir, "state"), false, path)
	if err != nil {
		t.Fatal(err)
	}
	cleanupTestReadModels(t, a)
	return a
}

func TestLegacySingleModelServesBothPurposesUnchanged(t *testing.T) {
	t.Setenv("DONGHUANG_LEGACY_KEY", "legacy-secret")
	c := DefaultConfig()
	c.AI = AIConfig{AllowEvidenceExport: true, LLM: intelligence.Provider{Enabled: true, Endpoint: "https://api.example.com/v1/chat/completions", Model: "legacy", KeyEnv: "DONGHUANG_LEGACY_KEY", TimeoutMS: 2000, PerMinute: 6}}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	a := newModelAgent(t, c)
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, purpose := range []string{purposeAssets, purposeVulnerabilities} {
		p, reason := a.providerLocked(purpose)
		if reason != "" || p.Model != "legacy" || p.Key() != "legacy-secret" {
			t.Fatal("legacy model not honored for", purpose, reason, p.Model)
		}
	}
	if !a.aiOverviewLegacyLocked() {
		t.Fatal("overview must flag the legacy form")
	}
}

func (a *Agent) aiOverviewLegacyLocked() bool {
	_, _, legacy := a.config.AI.effectiveModels()
	return legacy
}

func TestModelListValidation(t *testing.T) {
	base := modelConfig("https://api.example.com/v1/chat/completions")
	cases := map[string]func(*Config){
		"unknown route":     func(c *Config) { c.AI.Routes.Assets = []string{"ghost"} },
		"duplicate id":      func(c *Config) { c.AI.Models[1].ID = "main" },
		"bad id":            func(c *Config) { c.AI.Models[0].ID = "Main Model" },
		"repeated in chain": func(c *Config) { c.AI.Routes.Assets = []string{"main", "main"} },
		"legacy and list":   func(c *Config) { c.AI.LLM.Endpoint = "https://api.example.com/v1/chat/completions" },
		"plain http":        func(c *Config) { c.AI.Models[0].Endpoint = "http://api.example.com/v1/chat/completions" },
		"no consent":        func(c *Config) { c.AI.AllowEvidenceExport = false },
	}
	for name, mutate := range cases {
		c := base.Clone()
		mutate(&c)
		if c.Validate() == nil {
			t.Fatal("accepted invalid model config:", name)
		}
	}
	if err := base.Validate(); err != nil {
		t.Fatal(err)
	}
	unrouted := base.Clone()
	unrouted.AI.Routes = AIRoutes{}
	unrouted.AI.AllowEvidenceExport = false
	if err := unrouted.Validate(); err != nil {
		t.Fatal("models that serve no purpose need no export consent", err)
	}
}

func TestStoredKeyIsPrivateWriteOnlyAndSurvivesRestart(t *testing.T) {
	server, auth := fakeProvider(t, 200, "我是测试模型")
	c := modelConfig(server.URL + "/v1/chat/completions")
	a := newModelAgent(t, c)
	if err := a.SetModelKey("ghost", "k"); err == nil {
		t.Fatal("a key for an unsaved model must be refused")
	}
	if err := a.SetModelKey("main", "sk-test-0123456789abcd"); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "linux" {
		info, err := os.Stat(a.keyFile())
		if err != nil || info.Mode().Perm() != 0600 {
			t.Fatal("key file must be owner-only", err)
		}
	}
	raw, _ := json.Marshal(a.aiOverview())
	if bytes.Contains(raw, []byte("sk-test-0123456789abcd")) || !bytes.Contains(raw, []byte("…abcd")) {
		t.Fatal("overview must show only a hint of the stored key")
	}
	config, _ := os.ReadFile(a.configPath)
	if bytes.Contains(config, []byte("sk-test")) {
		t.Fatal("key leaked into the config file")
	}
	b, err := NewWithConfig(a.config, filepath.Dir(a.path), false, a.configPath)
	if err != nil {
		t.Fatal(err)
	}
	result := b.testModel(context.Background(), aiTestRequest{Profile: "main", Endpoint: c.AI.Models[0].Endpoint, Model: "m1"})
	if result["ok"] != true || (*auth)[len(*auth)-1] != "Bearer sk-test-0123456789abcd" {
		t.Fatal("saved key not used after restart", result)
	}
	if err = b.SetModelKey("main", ""); err != nil {
		t.Fatal(err)
	}
	b.mu.Lock()
	_, reason := b.providerLocked(purposeVulnerabilities)
	b.mu.Unlock()
	if reason != "key_missing" {
		t.Fatal("cleared key still reported usable:", reason)
	}
}

func TestHardFailureFailsOverToBackupModel(t *testing.T) {
	c := modelConfig("https://api.example.com/v1/chat/completions")
	a := newModelAgent(t, c)
	_ = a.SetModelKey("main", "key-main-0000")
	_ = a.SetModelKey("spare", "key-spare-000")
	a.mu.Lock()
	p, _ := a.providerLocked(purposeAssets)
	a.mu.Unlock()
	if p.Profile != "main" {
		t.Fatal("primary should serve first", p.Profile)
	}
	a.meter.Record(intelligence.Call{Profile: "main", Kind: "hard", Error: "provider status 402"})
	a.mu.Lock()
	p, _ = a.providerLocked(purposeAssets)
	view := a.aiOverviewLocked()
	a.mu.Unlock()
	if p.Profile != "spare" || p.BudgetName() != "llm:spare" {
		t.Fatal("did not fail over to the backup", p.Profile)
	}
	if !view.Fallback {
		t.Fatal("overview must say a fallback is serving")
	}
}

func (a *Agent) aiOverviewLocked() aiPurposeView {
	p, _ := a.providerLocked(purposeAssets)
	chain := a.chainLocked(purposeAssets)
	return aiPurposeView{Active: p.Profile, Fallback: len(chain) > 0 && chain[0].Profile != p.Profile}
}

func TestConnectionTestUsesProductionPathAndReportsFailures(t *testing.T) {
	good, _ := fakeProvider(t, 200, "我是 m1")
	a := newModelAgent(t, DefaultConfig())
	result := a.testModel(context.Background(), aiTestRequest{Endpoint: good.URL + "/v1/chat/completions", Model: "m1", Key: "typed-key-000"})
	if result["ok"] != true || result["reply"] != "我是 m1" {
		t.Fatal("test did not return the model's reply", result)
	}
	bad, _ := fakeProvider(t, 401, "")
	result = a.testModel(context.Background(), aiTestRequest{Endpoint: bad.URL + "/v1/chat/completions", Model: "m1", Key: "typed-key-000"})
	if result["ok"] != false || result["kind"] != "hard" || !strings.Contains(fmt.Sprint(result["error"]), "401") {
		t.Fatal("failure not explained", result)
	}
	if r := a.testModel(context.Background(), aiTestRequest{Endpoint: good.URL + "/v1/chat/completions", Model: "m1"}); r["ok"] != false {
		t.Fatal("a test without any key must not be sent", r)
	}
}

func TestCatalogAndKeyEndpointsOverHTTP(t *testing.T) {
	provider, _ := fakeProvider(t, 200, "ok")
	c := modelConfig(provider.URL + "/v1/chat/completions")
	a := newModelAgent(t, c)
	token := strings.Repeat("t", 40)
	h := Handler(a, token, "127.0.0.1:18083", nil)
	call := func(method, path, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Host = "127.0.0.1:18083"
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		h.ServeHTTP(modelProbeRecorder{w}, r)
		return w
	}
	if w := call("PUT", "/api/v1/ai/keys/main", `{"key":"sk-http-0000000"}`); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	w := call("POST", "/api/v1/ai/catalog", fmt.Sprintf(`{"profile":"main","endpoint":%q}`, c.AI.Models[0].Endpoint))
	var list struct {
		Models []string `json:"models"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &list) != nil || strings.Join(list.Models, ",") != "model-a,model-b" {
		t.Fatal("catalog wrong", w.Code, w.Body.String())
	}
	w = call("GET", "/api/v1/ai", "")
	if w.Code != 200 || strings.Contains(w.Body.String(), "sk-http") || !strings.Contains(w.Body.String(), `"key_source":"stored"`) {
		t.Fatal("overview wrong or leaks key", w.Body.String())
	}
	if w = call("DELETE", "/api/v1/ai/keys/main", ""); w.Code != 200 {
		t.Fatal(w.Code)
	}
	if w = call("GET", "/api/v1/ai/export-preview", ""); w.Code != 200 {
		t.Fatal("existing export preview route broken", w.Code)
	}
}

func TestRealProfilingRunTripsPrimaryAndHandsOverToBackup(t *testing.T) {
	broken, _ := fakeProvider(t, 402, "")
	healthy, _ := fakeProvider(t, 200, "unused")
	c := DefaultConfig()
	c.AI = AIConfig{AllowEvidenceExport: true, Models: []ModelProfile{
		{ID: "broke", Name: "欠费", Enabled: true, Endpoint: broken.URL + "/v1/chat/completions", Model: "m1", TimeoutMS: 2000, PerMinute: 6},
		{ID: "good", Name: "备用", Enabled: true, Endpoint: healthy.URL + "/v1/chat/completions", Model: "m2", TimeoutMS: 2000, PerMinute: 6},
	}, Routes: AIRoutes{Assets: []string{"broke", "good"}, Vulnerabilities: []string{}}}
	a := newModelAgent(t, c)
	_ = a.SetModelKey("broke", "key-broke-0000")
	_ = a.SetModelKey("good", "key-good-00000")
	a.inventory.Assets = []inventory.Asset{{ID: "x"}}
	a.profileInventory(context.Background(), broken.Client(), a.inventory)
	if a.meter.Health("broke").State != "cooling" {
		t.Fatal("402 from the primary must open its breaker", a.meter.Health("broke"))
	}
	// The same call is offered to the backup at once; each attempt is recorded
	// against the model that made it.
	usage, recent, _ := a.meter.Snapshot()
	if len(usage) != 2 || usage[0].Purpose != purposeAssets || len(recent) != 2 || recent[1].Profile != "broke" || recent[1].Kind != "hard" || recent[0].Profile != "good" {
		t.Fatal("the failed call must be recorded against its purpose and handed to the backup", usage, recent)
	}
	a.mu.Lock()
	next, reason := a.providerLocked(purposeAssets)
	a.mu.Unlock()
	if reason != "" || next.Profile != "good" {
		t.Fatal("next run must use the backup", next.Profile, reason)
	}
}

func TestSavedConfigTestFeedsHealthButUnsavedFormDoesNot(t *testing.T) {
	broken, _ := fakeProvider(t, 401, "")
	c := modelConfig(broken.URL + "/v1/chat/completions")
	a := newModelAgent(t, c)
	_ = a.SetModelKey("main", "key-main-0000")
	a.testModel(context.Background(), aiTestRequest{Profile: "main", Endpoint: c.AI.Models[0].Endpoint, Model: "m1", Key: "typed-other-key"})
	if a.meter.Health("main").State != "unknown" {
		t.Fatal("a test with a typed key is not evidence about the saved profile")
	}
	a.testModel(context.Background(), aiTestRequest{Profile: "main", Endpoint: c.AI.Models[0].Endpoint, Model: "m1"})
	if a.meter.Health("main").State != "cooling" {
		t.Fatal("a rejected saved key must open the breaker", a.meter.Health("main"))
	}
	if usage, _, _ := a.meter.Snapshot(); len(usage) != 0 {
		t.Fatal("tests must not count as purpose usage", usage)
	}
	good, _ := fakeProvider(t, 200, "ok")
	a.mu.Lock()
	a.config.AI.Models[0].Endpoint = good.URL + "/v1/chat/completions"
	a.mu.Unlock()
	a.testModel(context.Background(), aiTestRequest{Profile: "main", Endpoint: good.URL + "/v1/chat/completions", Model: "m1"})
	if a.meter.Health("main").State != "ok" {
		t.Fatal("a passing saved test must clear the breaker", a.meter.Health("main"))
	}
}

func TestPlainHTTPNeedsExplicitOptInBeyondLoopback(t *testing.T) {
	c := modelConfig("http://192.168.200.10:3000/v1/chat/completions")
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "允许明文 HTTP") {
		t.Fatal("LAN HTTP must ask for the opt-in", err)
	}
	c.AI.Models[0].AllowHTTP = true
	c.AI.Models[1].AllowHTTP = true
	if err := c.Validate(); err != nil {
		t.Fatal("opted-in HTTP must be accepted", err)
	}
	loop := modelConfig("http://127.0.0.1:3000/v1/chat/completions")
	if err := loop.Validate(); err != nil {
		t.Fatal("loopback HTTP needs no opt-in", err)
	}
	a := newModelAgent(t, DefaultConfig())
	r := a.testModel(context.Background(), aiTestRequest{Endpoint: "http://10.0.0.5/v1/chat/completions", Model: "m", Key: "k-000000000"})
	if r["ok"] != false || strings.Contains(fmt.Sprint(r["error"]), "待测模型") {
		t.Fatal("test error must name the problem without an internal label", r)
	}
}

func TestPurposeProviderCarriesTheRestOfItsChain(t *testing.T) {
	c := modelConfig("https://api.example.com/v1/chat/completions")
	c.AI.Models = append(c.AI.Models, ModelProfile{ID: "third", Name: "第三", Enabled: true, Endpoint: c.AI.Models[0].Endpoint, Model: "m3", TimeoutMS: 2000, PerMinute: 6})
	c.AI.Routes.Assets = []string{"main", "spare", "third"}
	a := newModelAgent(t, c)
	for _, id := range []string{"main", "spare", "third"} {
		if err := a.SetModelKey(id, "key-"+id+"-000"); err != nil {
			t.Fatal(err)
		}
	}
	a.mu.Lock()
	p, reason := a.providerLocked(purposeAssets)
	a.mu.Unlock()
	if reason != "" || p.Profile != "main" || p.Fallback == nil || p.Fallback.Profile != "spare" || p.Fallback.Fallback == nil || p.Fallback.Fallback.Profile != "third" || p.Fallback.Fallback.Fallback != nil {
		t.Fatalf("a purpose's model must carry the later chain members in order: %+v", p)
	}
	if p.Fallback.Budget == nil || p.Fallback.Meter == nil || !p.Fallback.HasKey() || p.Fallback.Purpose != purposeAssets {
		t.Fatal("a fallback needs its key, meter, purpose and budget to be usable")
	}
	// While the first model cools down the second serves, followed only by the third.
	a.meter.Observe("main", "hard", "provider status 401")
	a.mu.Lock()
	p, reason = a.providerLocked(purposeAssets)
	a.mu.Unlock()
	if reason != "" || p.Profile != "spare" || p.Fallback == nil || p.Fallback.Profile != "third" || p.Fallback.Fallback != nil {
		t.Fatalf("members before the serving model are not fallbacks: %+v", p)
	}
}

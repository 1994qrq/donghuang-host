package hostagent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"donghuang/internal/intelligence"
)

type modelProbeRecorder struct{ *httptest.ResponseRecorder }

func (w modelProbeRecorder) SetWriteDeadline(time.Time) error { return nil }

func TestProtocolConfigRoundTripKeepsLegacyEndpointAndDigest(t *testing.T) {
	c := modelConfig("https://api.example.com/custom/complete")
	before := hostConfigDigest(c)
	raw, _ := json.Marshal(c)
	if bytes.Contains(raw, []byte(`"protocol"`)) {
		t.Fatal("empty protocol changed stored legacy config")
	}
	var after Config
	if err := json.Unmarshal(raw, &after); err != nil {
		t.Fatal(err)
	}
	if hostConfigDigest(after) != before {
		t.Fatal("legacy digest changed")
	}
	for _, m := range after.AI.Models {
		endpoint, err := intelligence.ModelEndpoint(m.Endpoint, m.Protocol)
		if err != nil || endpoint != m.Endpoint || m.Protocol != "" {
			t.Fatal(endpoint, err)
		}
	}
	for _, protocol := range []string{intelligence.ProtocolChat, intelligence.ProtocolAnthropic, intelligence.ProtocolResponses} {
		next := c.Clone()
		next.AI.Models[0].Protocol = protocol
		next.AI.Models[0].Endpoint = "https://api.example.com/v1"
		if err := next.Validate(); err != nil {
			t.Fatal(protocol, err)
		}
		b, _ := json.Marshal(next)
		var restored Config
		json.Unmarshal(b, &restored)
		if restored.AI.Models[0].Protocol != protocol || hostConfigDigest(restored) == before {
			t.Fatal("protocol missing from persisted identity")
		}
	}
}

func TestProtocolUpdateRejectsStaleClientsBeforeSideEffects(t *testing.T) {
	for _, legacy := range []bool{false, true} {
		t.Run(fmt.Sprint("legacy=", legacy), func(t *testing.T) {
			c := modelConfig("https://api.example.com/v1")
			c.AI.Models[0].Protocol = intelligence.ProtocolAnthropic
			if legacy {
				c.AI = AIConfig{AllowEvidenceExport: true, LLM: c.AI.Models[0].provider()}
				c.AI.LLM.KeyEnv = "DONGHUANG_TEST_KEY"
			}
			a := newModelAgent(t, c)
			before, err := os.ReadFile(a.configPath)
			if err != nil {
				t.Fatal(err)
			}
			next := c.Clone()
			next.AI.Models, next.AI.Routes, _ = next.AI.effectiveModels()
			next.AI.LLM = intelligence.Provider{}
			next.AI.Models[0].Protocol = ""
			runner := &fakeRunner{}
			err = a.UpdateConfig(context.Background(), next, 1, runner)
			if !errors.Is(err, ErrModelProtocolRequired) {
				t.Fatal(err)
			}
			after, readErr := os.ReadFile(a.configPath)
			current, revision := a.ConfigSnapshot()
			if readErr != nil || !bytes.Equal(before, after) || revision != 1 || hostConfigDigest(current) != hostConfigDigest(c) || len(runner.calls) != 0 {
				t.Fatal("rejected stale client changed configuration or firewall")
			}
			w := httptest.NewRecorder()
			apiError(w, err)
			if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "刷新") {
				t.Fatal(w.Code, w.Body.String())
			}
		})
	}
}

func TestProtocolUpdateAllowsSupportedTransitions(t *testing.T) {
	for _, tc := range []struct {
		old, next string
		remove    bool
	}{
		{"", "", false}, {"", intelligence.ProtocolChat, false},
		{intelligence.ProtocolChat, intelligence.ProtocolAnthropic, false},
		{intelligence.ProtocolAnthropic, intelligence.ProtocolResponses, false},
		{intelligence.ProtocolResponses, intelligence.ProtocolResponses, false},
		{intelligence.ProtocolResponses, "", true},
	} {
		c := modelConfig("https://api.example.com/v1")
		c.AI.Models[0].Protocol = tc.old
		next := c.Clone()
		next.AI.Models[0].Protocol = tc.next
		if tc.remove {
			next.AI.Models = next.AI.Models[1:]
			next.AI.Routes = AIRoutes{}
		}
		a := newModelAgent(t, c)
		if err := a.UpdateConfig(context.Background(), next, 1, &fakeRunner{}); err != nil {
			t.Fatal(tc, err)
		}
		if _, revision := a.ConfigSnapshot(); revision != 2 {
			t.Fatal("valid transition was not committed")
		}
	}
}

func TestProtocolChangesDoNotAlterSavedProfileHealth(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(401) }))
	defer server.Close()
	c := modelConfig(server.URL + "/v1")
	c.AI.Models[0].Protocol = intelligence.ProtocolChat
	c.AI.Models[1].Protocol = intelligence.ProtocolChat
	a := newModelAgent(t, c)
	if err := a.SetModelKey("main", "fixture-main-key"); err != nil {
		t.Fatal(err)
	}
	r := aiTestRequest{Profile: "main", Protocol: intelligence.ProtocolResponses, Endpoint: server.URL + "/v1", Model: "m1", TimeoutMS: 2000}
	a.testModel(context.Background(), r)
	if a.meter.Health("main").State != "unknown" {
		t.Fatal("unsaved protocol changed saved health")
	}
	r.Protocol = intelligence.ProtocolChat
	r.Endpoint += "/chat/completions"
	a.testModel(context.Background(), r)
	if a.meter.Health("main").State != "cooling" {
		t.Fatal("equivalent complete URL did not match stored base")
	}
	if usage, _, _ := a.meter.Snapshot(); len(usage) != 0 {
		t.Fatal("connection test counted as production usage")
	}
}

func TestModelTestAccepts120SecondBudgetAndPrimaryRetryBudget(t *testing.T) {
	a := newModelAgent(t, modelConfig("https://api.example.com/v1/chat/completions"))
	p, err := a.testProvider(aiTestRequest{Protocol: intelligence.ProtocolResponses, Endpoint: "https://api.example.com/v1", Model: "m", Key: "fixture-key", TimeoutMS: 120000})
	if err != nil || p.TimeoutMS != 120000 || p.Retry == nil {
		t.Fatal(p.TimeoutMS, err)
	}
	a.SetModelKey("main", "fixture-key")
	a.mu.Lock()
	primary, reason := a.providerLocked(purposeAssets)
	a.mu.Unlock()
	if reason != "" || primary.Budget == nil {
		t.Fatal("primary missing retry budget", reason)
	}
}

func TestModelProbeExtendsOnlyItsHTTPWriteDeadline(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		t.Run(fmt.Sprint("h2=", h2), func(t *testing.T) {
			provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				time.Sleep(250 * time.Millisecond)
				fmt.Fprint(w, `{"choices":[{"finish_reason":"stop","message":{"content":"{\"reply\":\"ready\"}"}}]}`)
			}))
			defer provider.Close()
			a := newModelAgent(t, DefaultConfig())
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/unextended" {
					time.Sleep(250 * time.Millisecond)
					fmt.Fprint(w, `{"ok":true}`)
					return
				}
				a.serveAI(w, r, strings.TrimPrefix(r.URL.Path, "/api/v1/"))
			}))
			server.Config.WriteTimeout = 100 * time.Millisecond
			if h2 {
				server.EnableHTTP2 = true
				server.StartTLS()
			} else {
				server.Start()
			}
			defer server.Close()
			body, _ := json.Marshal(aiTestRequest{Protocol: intelligence.ProtocolChat, Endpoint: provider.URL, Model: "m", Key: "fixture-key", TimeoutMS: 1000})
			response, err := server.Client().Post(server.URL+"/api/v1/ai/test", "application/json", bytes.NewReader(body))
			if err != nil {
				t.Fatal("model probe lost write deadline", err)
			}
			b, _ := io.ReadAll(response.Body)
			response.Body.Close()
			if response.StatusCode != 200 || !bytes.Contains(b, []byte(`"ok":true`)) {
				t.Fatal(response.StatusCode, string(b))
			}
			response, err = server.Client().Get(server.URL + "/unextended")
			if err == nil {
				b, readErr := io.ReadAll(response.Body)
				response.Body.Close()
				if readErr == nil && string(b) == `{"ok":true}` {
					t.Fatal("global deadline accidentally extended")
				}
			}
		})
	}
}

func TestUnsupportedProbeDeadlineIsVisible(t *testing.T) {
	w := httptest.NewRecorder()
	if modelTestWriteDeadline(w, 120000) || w.Code != 503 || !strings.Contains(w.Body.String(), "HTTP") {
		t.Fatal(w.Code, w.Body.String())
	}
	if !strings.HasPrefix(w.Result().Header.Get("Content-Type"), "application/json") {
		t.Fatal("busy response content type missing")
	}
}

func TestDifferentEnvironmentKeyCannotChangeSavedHealth(t *testing.T) {
	t.Setenv("PROTOCOL_KEY_A", "fixture-a")
	t.Setenv("PROTOCOL_KEY_B", "fixture-b")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(401) }))
	defer server.Close()
	c := modelConfig(server.URL + "/v1/chat/completions")
	c.AI.Models[0].KeyEnv = "PROTOCOL_KEY_A"
	a := newModelAgent(t, c)
	a.testModel(context.Background(), aiTestRequest{Profile: "main", Endpoint: c.AI.Models[0].Endpoint, Model: "m1", KeyEnv: "PROTOCOL_KEY_B"})
	if a.meter.Health("main").State != "unknown" {
		t.Fatal("unsaved environment key altered saved health")
	}
}

func TestConnectionDistinguishesInvalidOutputFromTransportFailure(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"choices":[{"finish_reason":"stop","message":{"content":"{\"unexpected\":true}"}}]}`)
	}))
	defer server.Close()
	a := newModelAgent(t, DefaultConfig())
	result := a.testModel(context.Background(), aiTestRequest{Protocol: intelligence.ProtocolChat, Endpoint: server.URL, Model: "fixture", Key: "fixture-model-key"})
	if result["ok"] != false || result["kind"] != "output" || result["model_responded"] != true {
		t.Fatal(result)
	}
}

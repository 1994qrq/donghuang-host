package hostagent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	"donghuang/internal/intelligence"
)

func TestReasoningConfigRoutedAcrossRestartAndFailover(t *testing.T) {
	var main, spare atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var b map[string]any
		json.NewDecoder(r.Body).Decode(&b)
		switch b["model"] {
		case "m1":
			main.Add(1)
			if b["reasoning_effort"] != "high" {
				t.Error("primary effort", b["reasoning_effort"])
			}
			w.WriteHeader(503)
		case "m2":
			spare.Add(1)
			v, _ := b["reasoning"].(map[string]any)
			if v["effort"] != "low" {
				t.Error("backup did not use own setting")
			}
			fmt.Fprint(w, `{"status":"completed","output":[{"type":"message","role":"assistant","content":[{"type":"output_text","text":"{\"reply\":\"ok\"}"}]}]}`)
		default:
			t.Error("unexpected model")
		}
	}))
	defer s.Close()
	c := modelConfig(s.URL)
	c.AI.Models[0].Protocol = intelligence.ProtocolChat
	c.AI.Models[1].Protocol = intelligence.ProtocolResponses
	a := newModelAgent(t, c)
	before := aiDigest(c.AI)
	next := c.Clone()
	next.AI.Models[0].Reasoning = &intelligence.ReasoningSettings{Effort: "high"}
	next.AI.Models[1].Reasoning = &intelligence.ReasoningSettings{Effort: "low"}
	if err := a.UpdateConfig(context.Background(), next, 1, &fakeRunner{}); err != nil {
		t.Fatal(err)
	}
	restored, err := LoadConfig(a.configPath)
	if err != nil || aiDigest(restored.AI) == before {
		t.Fatal("settings did not invalidate asset assessment", err)
	}
	clone := restored.Clone()
	clone.AI.Models[0].Reasoning.Effort = "none"
	if restored.AI.Models[0].Reasoning.Effort != "high" {
		t.Fatal("mutable shared configuration")
	}
	b := newModelAgent(t, restored)
	for _, id := range []string{"main", "spare"} {
		if err := b.SetModelKey(id, "fixture-only"); err != nil {
			t.Fatal(err)
		}
	}
	b.mu.Lock()
	p, reason := b.providerLocked(purposeAssets)
	b.mu.Unlock()
	var out struct {
		Reply string `json:"reply"`
	}
	model, err := intelligence.ChatJSONModel(context.Background(), s.Client(), p, "fixture", struct{}{}, &out, 1024)
	if reason != "" || err != nil || out.Reply != "ok" || model != "m2" || main.Load() != 1 || spare.Load() != 1 {
		t.Fatal(reason, err, out, model, main.Load(), spare.Load())
	}
	stale := next.Clone()
	stale.AI.Models[0].Reasoning = nil
	if err := a.UpdateConfig(context.Background(), stale, 2, &fakeRunner{}); !errors.Is(err, ErrReasoningOmitted) {
		t.Fatal(err)
	}
	stale.AI.Models[0].Reasoning = &intelligence.ReasoningSettings{}
	if err := a.UpdateConfig(context.Background(), stale, 2, &fakeRunner{}); err != nil {
		t.Fatal(err)
	}
	legacy := AIConfig{LLM: next.AI.Models[0].provider()}
	profiles, _, _ := legacy.effectiveModels()
	if profiles[0].reasoning() != legacy.LLM.Reasoning {
		t.Fatal("legacy migration lost effort")
	}
}

func TestReasoningProbeSharesBudgetWithoutChangingProfile(t *testing.T) {
	var calls atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1); w.WriteHeader(401) }))
	defer s.Close()
	c := modelConfig(s.URL)
	c.AI.Models[0].Protocol = intelligence.ProtocolChat
	c.AI.Models[0].Reasoning = &intelligence.ReasoningSettings{Effort: "high"}
	a := newModelAgent(t, c)
	if err := a.SetModelKey("main", "fixture-key"); err != nil {
		t.Fatal(err)
	}
	req := aiTestRequest{Profile: "main", Endpoint: s.URL, Protocol: intelligence.ProtocolChat, Model: "m1", Reasoning: intelligence.ReasoningSettings{Effort: "low"}, TimeoutMS: 2000}
	a.testModel(context.Background(), req) // not the saved effort: do not trip its breaker
	req.Reasoning.Effort = "high"
	before, rev := a.ConfigSnapshot()
	res := a.probeReasoning(context.Background(), req)
	if res.State != "unknown" || res.Requests != 1 {
		t.Fatal(res)
	}
	for i := 2; i < maxTestsPerMinute; i++ {
		if !a.providerBudget.Reserve("llm-test", maxTestsPerMinute) {
			t.Fatal("too early budget rejection")
		}
	}
	res = a.probeReasoning(context.Background(), req)
	if res.Requests != 0 || res.State != "unknown" || !strings.Contains(res.Detail, "频繁") || calls.Load() != 2 {
		t.Fatal(res, calls.Load())
	}
	after, rev2 := a.ConfigSnapshot()
	if !reflect.DeepEqual(before, after) || rev != rev2 || a.meter.Health("main").State != "unknown" {
		t.Fatal("probe changed saved profile/health")
	}
}

func TestReasoningProbeDoesNotSendRetainedKeyToChangedOrigin(t *testing.T) {
	var sent atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sent.Add(1)
		if r.Header.Get("Authorization") != "Bearer new-fixture-key" {
			t.Error("sent incorrect credential")
		}
		fmt.Fprint(w, `{"choices":[{"message":{"content":"{\"ok\":true}"}}]}`)
	}))
	defer s.Close()
	c := modelConfig("https://original.invalid/v1")
	c.AI.Models[0].Protocol = intelligence.ProtocolChat
	a := newModelAgent(t, c)
	if err := a.SetModelKey("main", "stored-fixture-key"); err != nil {
		t.Fatal(err)
	}
	req := aiTestRequest{Profile: "main", Protocol: intelligence.ProtocolChat, Model: "m1", Endpoint: s.URL, Reasoning: intelligence.ReasoningSettings{Effort: "high"}, TimeoutMS: 2000}
	if r := a.probeReasoning(context.Background(), req); r.Requests != 0 || sent.Load() != 0 || !strings.Contains(r.Detail, "重新填写密钥") {
		t.Fatal(r)
	}
	req.Key = "new-fixture-key"
	if r := a.probeReasoning(context.Background(), req); r.State != "accepted" || sent.Load() != 1 {
		t.Fatal(r)
	}
	if !sameModelOrigin("https://EXAMPLE.test:443/v1", "https://example.test/other") || sameModelOrigin("https://example.test/v1", "http://example.test/v1") {
		t.Fatal("origin normalization")
	}
}

func TestReasoningProbeCompatibilityRetryUsesRemainingAdminBudget(t *testing.T) {
	var calls atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		var body map[string]any
		json.NewDecoder(r.Body).Decode(&body)
		if body["reasoning_effort"] != "high" {
			t.Error("reasoning removed on retry")
		}
		if body["max_completion_tokens"] != nil {
			w.WriteHeader(400)
			fmt.Fprint(w, `{"error":{"param":"max_completion_tokens","code":"unsupported_parameter"}}`)
			return
		}
		fmt.Fprint(w, `{"choices":[{"message":{"content":"{\"ok\":true}"}}]}`)
	}))
	defer s.Close()
	for remaining := 1; remaining <= 2; remaining++ {
		a := newModelAgent(t, modelConfig(s.URL))
		for i := 0; i < maxTestsPerMinute-remaining; i++ {
			a.providerBudget.Reserve("llm-test", maxTestsPerMinute)
		}
		req := aiTestRequest{Protocol: intelligence.ProtocolChat, Model: "m1", Key: "fixture-key", Endpoint: s.URL, TimeoutMS: 2000, Reasoning: intelligence.ReasoningSettings{Effort: "high"}}
		before := calls.Load()
		res := a.probeReasoning(context.Background(), req)
		if res.Requests != remaining || int(calls.Load()-before) != remaining || a.providerBudget.Reserve("llm-test", maxTestsPerMinute) {
			t.Fatal("unmetered request", res)
		}
		if (remaining == 1 && (res.State != "unknown" || !strings.Contains(res.Detail, "额度"))) || (remaining == 2 && res.State != "accepted") {
			t.Fatal(res)
		}
	}
}

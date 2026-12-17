package intelligence

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestReasoningOnProductionWire(t *testing.T) {
	for _, tc := range []struct {
		protocol, effort string
		adaptive         bool
		fields           map[string]any
	}{
		{ProtocolChat, "", false, nil}, {ProtocolResponses, "", false, nil}, {ProtocolAnthropic, "", false, nil},
		{ProtocolChat, "none", false, map[string]any{"reasoning_effort": "none"}},
		{ProtocolResponses, "vendor-high", false, map[string]any{"reasoning": map[string]any{"effort": "vendor-high"}}},
		{ProtocolAnthropic, "high", false, map[string]any{"output_config": map[string]any{"effort": "high"}}},
		{ProtocolAnthropic, "max", true, map[string]any{"output_config": map[string]any{"effort": "max"}, "thinking": map[string]any{"type": "adaptive"}}},
		{ProtocolAnthropic, "", true, map[string]any{"thinking": map[string]any{"type": "adaptive"}}},
	} {
		t.Run(fmt.Sprintf("%s/%s/%v", tc.protocol, tc.effort, tc.adaptive), func(t *testing.T) {
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var b map[string]any
				if err := json.NewDecoder(r.Body).Decode(&b); err != nil {
					t.Error(err)
				}
				for _, field := range []string{"reasoning_effort", "reasoning", "output_config", "thinking"} {
					want, expected := tc.fields[field]
					got, present := b[field]
					if present != expected || !reflect.DeepEqual(want, got) {
						t.Errorf("%s = %v, wanted %v (present=%t)", field, got, want, expected)
					}
				}
				if tc.protocol == ProtocolChat && tc.effort != "" && (b["max_completion_tokens"] != float64(500) || b["temperature"] != nil) {
					t.Error("reasoning budget/sampling")
				}
				if tc.protocol == ProtocolAnthropic && b["temperature"] != nil {
					t.Error("Messages sent temperature")
				}
				fmt.Fprint(w, protocolReply(tc.protocol, `{"ok":true}`, true))
			}))
			defer s.Close()
			p := Provider{Endpoint: s.URL, Protocol: tc.protocol, Model: "arbitrary", Profile: "operator", TimeoutMS: 2000, Reasoning: ReasoningSettings{tc.effort, tc.adaptive}, Meter: NewMeter()}
			var out struct {
				OK bool `json:"ok"`
			}
			err := ChatJSON(context.Background(), s.Client(), p, "reply as JSON", struct{}{}, &out, 500)
			_, recent, _ := p.Meter.Snapshot()
			if err != nil || !out.OK || len(recent) != 1 || recent[0].Reasoning != p.Reasoning {
				t.Fatal(err, out, recent)
			}
		})
	}
}

func TestProbeReasoningClassifiesOnlyExplicitEvidence(t *testing.T) {
	for _, tc := range []struct {
		name, protocol, field, body, state, detail string
		status                                     int
	}{
		{"reported zero", ProtocolChat, "level", `{"choices":[{"finish_reason":"stop","message":{"content":"{\"ok\":true}","reasoning_content":"private marker"}}],"usage":{"prompt_tokens":2,"completion_tokens":6,"completion_tokens_details":{"reasoning_tokens":0}}}`, "accepted", "", 200},
		{"reported tokens", ProtocolResponses, "level", `{"status":"completed","output":[{"type":"message","role":"assistant","content":[{"type":"output_text","text":"{\"ok\":true}"}]}],"usage":{"input_tokens":2,"output_tokens":6,"output_tokens_details":{"reasoning_tokens":4}}}`, "accepted", "", 200},
		{"scoped reject", ProtocolChat, "level", `{"error":{"param":"reasoning_effort","code":"unsupported_value","message":"private marker"}}`, "rejected", "reasoning_effort", 400},
		{"native reject", ProtocolAnthropic, "level", `{"error":{"type":"invalid_request_error","message":"output_config.effort: Input should be a supported level; private marker"}}`, "rejected", "output_config.effort", 400},
		{"adaptive reject", ProtocolAnthropic, "adaptive", `{"error":{"type":"invalid_request_error","message":"thinking.type: Extra inputs are not permitted; private marker"}}`, "rejected", "thinking.type", 422},
		{"unsent param", ProtocolResponses, "level", `{"error":{"param":"reasoning_effort","code":"unsupported_value"}}`, "unknown", "400", 400},
		{"unspecified 400", ProtocolChat, "level", `{"error":{"message":"private marker"}}`, "unknown", "400", 400},
		{"rate limit", ProtocolChat, "level", `{}`, "unknown", "限流", 429},
		{"wrong key", ProtocolChat, "level", `{}`, "unknown", "401", 401},
		{"length", ProtocolChat, "level", `{"choices":[{"finish_reason":"length"}]}`, "unknown", "输出额度", 200},
		{"invalid body", ProtocolChat, "level", `{"choices":[]}`, "unknown", "", 200},
		{"empty JSON", ProtocolChat, "level", protocolReply(ProtocolChat, `{}`, false), "unknown", "", 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				w.WriteHeader(tc.status)
				fmt.Fprint(w, tc.body)
			}))
			defer s.Close()
			p := Provider{Protocol: tc.protocol, Endpoint: s.URL, Model: "alias", TimeoutMS: 1500, Meter: NewMeter(), Reasoning: ReasoningSettings{Effort: "custom-level"}}
			if tc.field == "adaptive" {
				p.Reasoning = ReasoningSettings{Adaptive: true}
			}
			p.Fallback = &p // a probe must never use it
			res := ProbeReasoning(context.Background(), s.Client(), p)
			if res.State != tc.state || !strings.Contains(res.Detail, tc.detail) || strings.Contains(res.Detail, "private marker") || res.Requests != 1 || calls.Load() != 1 {
				t.Fatal(res, calls.Load())
			}
			switch tc.name {
			case "reported zero":
				if res.ReasoningTokens == nil || *res.ReasoningTokens != 0 {
					t.Fatal(res)
				}
			case "reported tokens":
				if res.ReasoningTokens == nil || *res.ReasoningTokens != 4 {
					t.Fatal(res)
				}
			default:
				if res.ReasoningTokens != nil {
					t.Fatal(res)
				}
			}
			if _, recent, _ := p.Meter.Snapshot(); len(recent) != 0 {
				t.Fatal("polluted health/usage")
			}
		})
	}
}

func TestReasoningRetryKeepsEffortWithinBudget(t *testing.T) {
	var calls atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		var b map[string]any
		json.NewDecoder(r.Body).Decode(&b)
		if b["reasoning_effort"] != "high" {
			t.Error("dropped requested effort")
		}
		if b["max_completion_tokens"] != nil {
			w.WriteHeader(400)
			fmt.Fprint(w, `{"error":{"param":"max_completion_tokens","code":"unsupported_parameter"}}`)
			return
		}
		fmt.Fprint(w, protocolReply(ProtocolChat, `{"ok":true}`, false))
	}))
	defer s.Close()
	p := Provider{Endpoint: s.URL, Protocol: ProtocolChat, Model: "gateway", TimeoutMS: 1500, Reasoning: ReasoningSettings{Effort: "high"}, Compatibility: NewMeter()}
	reservations := 0
	p.Retry = &RetryBudget{Reserve: func() bool { reservations++; return true }}
	res := ProbeReasoning(context.Background(), s.Client(), p)
	if res.State != "accepted" || res.Requests != 2 || calls.Load() != 2 || reservations != 1 || len(p.Compatibility.options) != 0 {
		t.Fatal(res, calls.Load(), reservations)
	}
	p.Retry = &RetryBudget{Reserve: func() bool { return false }}
	if res := ProbeReasoning(context.Background(), s.Client(), p); res.State != "unknown" || res.Requests != 1 {
		t.Fatal(res)
	}
}

func TestProbeReasoningTimeoutAndInvalidInput(t *testing.T) {
	var calls atomic.Int32
	release := make(chan struct{})
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	defer s.Close()
	defer close(release)
	p := Provider{Protocol: ProtocolChat, Endpoint: s.URL, Model: "fixture", TimeoutMS: 1500, KeyEnv: "TEST_MODEL_KEY", PerMinute: 1}
	for _, settings := range []ReasoningSettings{{Effort: "high\nvalue"}, {Effort: strings.Repeat("v", 33)}, {Adaptive: true}} {
		p.Reasoning = settings
		if p.Validate() == nil {
			t.Fatalf("accepted invalid settings: %q", settings.Effort)
		}
		res := ProbeReasoning(context.Background(), s.Client(), p)
		if res.Requests != 0 || res.State != "unknown" || calls.Load() != 0 {
			t.Fatal(res)
		}
	}
	p.Reasoning = ReasoningSettings{Effort: "medium"}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if res := ProbeReasoning(ctx, s.Client(), p); res.State != "unknown" || !strings.Contains(res.Detail, "超时") {
		t.Fatal(res)
	}
}

func TestModelCatalogReasoningOnlyExplicitLevels(t *testing.T) {
	var mixed catalogModel
	_ = json.Unmarshal([]byte(`{"capabilities":{"effort":"unexpected","thinking":{"types":{"adaptive":{"supported":true}}}}}`), &mixed)
	if cap, ok := mixed.reasoning(ProtocolAnthropic); !ok || cap.Adaptive == nil || !*cap.Adaptive || cap.Supported != nil {
		t.Fatal("malformed effort hid independent adaptive declaration", cap)
	}
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"data":[
		{"id":"name-with-xhigh"},
		{"id":"gateway","supported_reasoning_levels":[{"effort":"vendor-high","description":"not public"},{"effort":"high"},"bad value","high"]},
		{"id":"native","capabilities":{"effort":{"supported":true,"high":{"supported":true},"max":{"supported":false}},"thinking":{"types":{"adaptive":{"supported":false}}}}},
		{"id":"negative","supported_reasoning_efforts":["low"],"capabilities":{"effort":{"supported":false}}},
		{"id":"bad","capabilities":{"effort":{"supported":"not a boolean"}},"supported_reasoning_levels":"bad"}]}`)
	}))
	defer s.Close()
	c, err := ListModelCatalog(context.Background(), s.Client(), Provider{Endpoint: s.URL, Protocol: ProtocolAnthropic, TimeoutMS: 2000})
	if err != nil || len(c.Models) != 5 || c.Requests != 1 {
		t.Fatal(c, err)
	}
	if _, ok := c.Reasoning["bad"]; ok {
		t.Fatal("malformed capability considered known")
	}
	if _, ok := c.Reasoning["name-with-xhigh"]; ok {
		t.Fatal("guessed from ID")
	}
	g, n, no := c.Reasoning["gateway"], c.Reasoning["native"], c.Reasoning["negative"]
	if !reflect.DeepEqual(n.UnsupportedLevels, []string{"max"}) {
		t.Fatal("explicit model-level negative vanished", n)
	}
	if !reflect.DeepEqual(g.Levels, []string{"high", "vendor-high"}) || !reflect.DeepEqual(n.Levels, []string{"high"}) || n.Supported == nil || !*n.Supported || n.Adaptive == nil || *n.Adaptive || no.Supported == nil || *no.Supported || len(no.Levels) > 0 {
		t.Fatal(c.Reasoning)
	}
}

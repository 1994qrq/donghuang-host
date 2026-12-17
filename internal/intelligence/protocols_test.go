package intelligence

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestModelEndpointMatrix(t *testing.T) {
	b, err := os.ReadFile("testdata/model_endpoints.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Protocol, Input, Request, Models string
		Error                            bool
		ListError                        bool `json:"list_error"`
	}
	if err := json.Unmarshal(b, &cases); err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		t.Run(c.Protocol+"/"+c.Input, func(t *testing.T) {
			got, err := ModelEndpoint(c.Input, c.Protocol)
			if c.Error {
				if err == nil {
					t.Fatal("invalid endpoint accepted", got)
				}
				return
			}
			if err != nil || got != c.Request {
				t.Fatal(got, err, c.Request)
			}
			got, err = ModelListEndpoint(c.Input, c.Protocol)
			if c.ListError {
				if err == nil {
					t.Fatal("guessed custom catalog", got)
				}
				return
			}
			if err != nil || got != c.Models {
				t.Fatal(got, err, c.Models)
			}
		})
	}
	if _, err := ModelEndpoint("https://api.example.com/v1", "unknown"); err == nil {
		t.Fatal("unknown protocol")
	}
}

func TestJevNeverSilentlyIgnoresModelProtocol(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1) }))
	defer server.Close()
	for _, protocol := range []string{ProtocolChat, ProtocolResponses, ProtocolAnthropic} {
		_, err := Classify(context.Background(), server.Client(), Provider{Protocol: protocol, Endpoint: server.URL, TimeoutMS: 1000}, nil)
		if err == nil || !strings.Contains(err.Error(), "Jev") {
			t.Fatal("model protocol ignored", err)
		}
	}
	if calls.Load() != 0 {
		t.Fatal("Jev sent a mismatched request")
	}
}

func protocolReply(protocol, text string, includeUsage bool) string {
	var payload map[string]any
	switch protocol {
	case ProtocolAnthropic:
		payload = map[string]any{"type": "message", "role": "assistant", "stop_reason": "end_turn", "content": []map[string]string{{"type": "thinking", "thinking": "private reasoning"}, {"type": "text", "text": text}}}
		if includeUsage {
			payload["usage"] = map[string]int{"input_tokens": 10, "cache_creation_input_tokens": 2, "cache_read_input_tokens": 3, "output_tokens": 4}
		}
	case ProtocolResponses:
		payload = map[string]any{"status": "completed", "output": []map[string]any{{"type": "reasoning", "summary": []string{}}, {"type": "message", "role": "assistant", "status": "completed", "content": []map[string]string{{"type": "output_text", "text": text}}}}}
		if includeUsage {
			payload["usage"] = map[string]int{"input_tokens": 15, "output_tokens": 4}
		}
	default:
		payload = map[string]any{"choices": []map[string]any{{"finish_reason": "stop", "message": map[string]string{"content": text}}}}
		if includeUsage {
			payload["usage"] = map[string]int{"prompt_tokens": 15, "completion_tokens": 4}
		}
	}
	b, _ := json.Marshal(payload)
	return string(b)
}

func TestThreeProtocolRequestsAndUsage(t *testing.T) {
	for _, protocol := range []string{ProtocolChat, ProtocolAnthropic, ProtocolResponses} {
		t.Run(protocol, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/v1"+protocolSuffix(protocol) {
					t.Error("wrong method path", r.URL.Path)
				}
				if protocol == ProtocolAnthropic {
					if r.Header.Get("x-api-key") != "fixture-key" || r.Header.Get("anthropic-version") != "2023-06-01" || r.Header.Get("Authorization") != "" {
						t.Error("wrong Anthropic headers")
					}
				} else if r.Header.Get("Authorization") != "Bearer fixture-key" || r.Header.Get("x-api-key") != "" {
					t.Error("wrong OpenAI headers")
				}
				var body map[string]any
				if json.NewDecoder(r.Body).Decode(&body) != nil {
					t.Error("invalid request")
				}
				if body["model"] != "unrestricted-model-name" || body["temperature"] != nil || body["response_format"] != nil {
					t.Error("nonportable request parameters")
				}
				switch protocol {
				case ProtocolResponses:
					if body["store"] != false || body["max_output_tokens"] != float64(500) || body["instructions"] == nil || body["input"] == nil || body["messages"] != nil {
						t.Error("wrong Responses payload")
					}
				case ProtocolAnthropic:
					if body["max_tokens"] != float64(500) || body["system"] == nil || len(body["messages"].([]any)) != 1 {
						t.Error("wrong Messages payload")
					}
				default:
					if body["max_tokens"] != float64(500) || len(body["messages"].([]any)) != 2 {
						t.Error("wrong Chat payload")
					}
				}
				fmt.Fprint(w, protocolReply(protocol, `{"reply":"ok"}`, true))
			}))
			defer server.Close()
			meter := NewMeter()
			p := Provider{Protocol: protocol, Endpoint: server.URL, Model: "unrestricted-model-name", Secret: "fixture-key", TimeoutMS: 2000, Profile: "test", Meter: meter}
			var out struct {
				Reply string `json:"reply"`
			}
			if err := ChatJSON(context.Background(), server.Client(), p, "Only the requested object", map[string]string{"fact": "fixture"}, &out, 500); err != nil || out.Reply != "ok" {
				t.Fatal(out, err)
			}
			usage, recent, _ := meter.Snapshot()
			if len(recent) != 1 || !recent[0].UsageReported || recent[0].TokensIn != 15 || recent[0].TokensOut != 4 || recent[0].Attempts != 1 || usage[0].Requests != 1 {
				t.Fatal("usage contract", recent, usage)
			}
		})
	}
}

func TestLegacyChatPayloadUnchanged(t *testing.T) {
	const want = `{"max_tokens":120,"messages":[{"content":"Legacy JSON prompt","role":"system"},{"content":"{\"fact\":\"fixture\"}","role":"user"}],"model":"legacy","response_format":{"type":"json_object"},"temperature":0}`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.URL.Path != "/custom/complete" || string(body) != want {
			t.Errorf("legacy request changed: %s %s", r.URL.Path, body)
		}
		fmt.Fprint(w, protocolReply(ProtocolChat, `{"reply":"ok"}`, false))
	}))
	defer server.Close()
	var out struct {
		Reply string `json:"reply"`
	}
	p := Provider{Endpoint: server.URL + "/custom/complete", Model: "legacy", TimeoutMS: 1000}
	if err := ChatJSON(context.Background(), server.Client(), p, "Legacy JSON prompt", map[string]string{"fact": "fixture"}, &out, 120); err != nil {
		t.Fatal(err)
	}
}

func TestLegacyChatReplyAcceptanceUnchanged(t *testing.T) {
	for _, finish := range []string{"stop", "end_turn", "eos", "STOP", "stop_sequence", "vendor_complete"} {
		body, _ := json.Marshal(map[string]any{"error": map[string]any{}, "choices": []map[string]any{{"finish_reason": finish, "message": map[string]string{"content": `{"reply":"ok"}`}}}})
		text, _, err := protocolContent(ProtocolChat, body, true)
		if err != nil || text != `{"reply":"ok"}` {
			t.Fatal("legacy response changed", finish, err)
		}
	}
	for _, finish := range []string{"length", "content_filter"} {
		body, _ := json.Marshal(map[string]any{"choices": []map[string]any{{"finish_reason": finish, "message": map[string]string{"content": `{"reply":"ok"}`}}}})
		if _, _, err := protocolContent(ProtocolChat, body, true); err == nil {
			t.Fatal("legacy refusal/truncation accepted", finish)
		}
	}
}

func TestUsageUnknownOnlyCountsSuccessfulHTTPReplies(t *testing.T) {
	meter := NewMeter()
	for _, status := range []int{401, 429, 200} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(status)
			if status == 200 {
				fmt.Fprint(w, protocolReply(ProtocolChat, `{"reply":"ok"}`, false))
			}
		}))
		p := Provider{Protocol: ProtocolChat, Endpoint: server.URL, Model: "m", Profile: "usage", Meter: meter, TimeoutMS: 1000}
		var output struct {
			Reply string `json:"reply"`
		}
		_ = ChatJSON(context.Background(), server.Client(), p, "JSON", nil, &output, 100)
		server.Close()
	}
	usage, recent, _ := meter.Snapshot()
	if usage[0].UsageUnknown != 1 || usage[0].Requests != 3 || !recent[0].ModelResponded || recent[1].ModelResponded {
		t.Fatal(usage, recent)
	}
}

func TestProtocolFallbackUsesNextProvidersOwnWireFormat(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/chat/completions" {
			w.WriteHeader(401)
			return
		}
		if r.URL.Path != "/v1/messages" || r.Header.Get("x-api-key") != "fallback-key" || r.Header.Get("Authorization") != "" {
			t.Error("fallback leaked primary format/auth")
		}
		fmt.Fprint(w, protocolReply(ProtocolAnthropic, `{"reply":"ok"}`, true))
	}))
	defer server.Close()
	meter, budget := NewMeter(), &Budget{}
	fallback := Provider{Protocol: ProtocolAnthropic, Endpoint: server.URL, Secret: "fallback-key", Model: "secondary-fixture", Profile: "second", TimeoutMS: 1000, PerMinute: 5, Meter: meter, Budget: budget}
	p := Provider{Protocol: ProtocolChat, Endpoint: server.URL, Secret: "first-key", Model: "first-model", Profile: "first", TimeoutMS: 1000, PerMinute: 5, Meter: meter, Budget: budget, Fallback: &fallback}
	var out struct {
		Reply string `json:"reply"`
	}
	model, err := ChatJSONModel(context.Background(), server.Client(), p, "JSON", nil, &out, 100)
	if err != nil || model != "secondary-fixture" || out.Reply != "ok" {
		t.Fatal(model, err)
	}
}

func TestProtocolOutputBoundaries(t *testing.T) {
	for _, c := range []struct{ name, protocol, body, kind string }{
		{"responses limit", ProtocolResponses, `{"status":"incomplete","incomplete_details":{"reason":"max_output_tokens"}}`, "limit"},
		{"responses refusal", ProtocolResponses, `{"status":"completed","output":[{"type":"message","role":"assistant","content":[{"type":"refusal","refusal":"blocked"}]}]}`, "refused"},
		{"responses running", ProtocolResponses, `{"status":"in_progress","output":[]}`, "incomplete"},
		{"responses tool", ProtocolResponses, `{"status":"completed","output":[{"type":"function_call","name":"shell"}]}`, "incomplete"},
		{"anthropic limit", ProtocolAnthropic, `{"stop_reason":"max_tokens","content":[{"type":"text","text":"{}"}]}`, "limit"},
		{"anthropic refusal", ProtocolAnthropic, `{"stop_reason":"refusal","content":[]}`, "refused"},
		{"anthropic pause", ProtocolAnthropic, `{"stop_reason":"pause_turn","content":[]}`, "incomplete"},
		{"anthropic tool", ProtocolAnthropic, `{"stop_reason":"tool_use","content":[{"type":"text","text":"{}"}]}`, "incomplete"},
		{"chat null", ProtocolChat, `{"choices":[{"finish_reason":"stop","message":{"content":null}}]}`, "empty"},
		{"chat blocks", ProtocolChat, `{"choices":[{"finish_reason":"stop","message":{"content":[{"type":"text","text":"{\"reply\":"},{"type":"text","text":"\"ok\"}"}]}}]}`, "ok"},
	} {
		t.Run(c.name, func(t *testing.T) {
			text, usage, err := protocolContent(c.protocol, []byte(c.body))
			if usage.Reported {
				t.Fatal("missing usage claimed as zero")
			}
			switch c.kind {
			case "ok":
				if err != nil || text != `{"reply":"ok"}` {
					t.Fatal(text, err)
				}
			case "limit":
				if !errors.Is(err, ErrOutputTokenLimit) {
					t.Fatal(err)
				}
			case "empty":
				if !errors.Is(err, ErrOutputEmpty) {
					t.Fatal(err)
				}
			case "refused":
				if FailureKind(err) != "refused" {
					t.Fatal(err)
				}
			default:
				if !errors.Is(err, ErrOutputIncomplete) {
					t.Fatal(err)
				}
			}
		})
	}
}

func TestChatParameterAdaptationHasOneBudgetAndCachesSuccess(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		var body map[string]any
		json.NewDecoder(r.Body).Decode(&body)
		parameter := ""
		for _, name := range []string{"max_tokens", "temperature", "response_format"} {
			if body[name] != nil {
				parameter = name
				break
			}
		}
		if parameter != "" {
			w.WriteHeader(400)
			fmt.Fprintf(w, `{"error":{"param":%q,"code":"unsupported_parameter","message":"NEVER-EXPOSE-PROVIDER-CONTENT"}}`, parameter)
			return
		}
		if body["max_completion_tokens"] != float64(200) {
			t.Error("output bound lost")
		}
		fmt.Fprint(w, protocolReply(ProtocolChat, `{"reply":"ok"}`, true))
	}))
	defer server.Close()
	budget, meter := &Budget{}, NewMeter()
	p := Provider{Endpoint: server.URL, Model: "model", Profile: "profile", TimeoutMS: 2000, PerMinute: 8, Budget: budget, Meter: meter}
	var out struct {
		Reply string `json:"reply"`
	}
	for round := 0; round < 2; round++ {
		if !budget.Reserve(p.BudgetName(), p.PerMinute) {
			t.Fatal("budget")
		}
		if err := ChatJSON(context.Background(), server.Client(), p, "JSON", nil, &out, 200); err != nil {
			t.Fatal(err)
		}
	}
	if calls.Load() != 5 {
		t.Fatal("compatibility retried again", calls.Load())
	}
	usage, recent, _ := meter.Snapshot()
	if usage[0].Calls != 2 || usage[0].Requests != 5 || recent[1].Attempts != 4 || recent[0].Attempts != 1 {
		t.Fatal(usage, recent)
	}
	if budget.windows[p.BudgetName()].Used != 5 {
		t.Fatal("extra attempts bypassed budget")
	}
}

func TestProtocolRetryDoesNotReplayOtherFailures(t *testing.T) {
	for _, status := range []int{400, 401, 403, 429, 500} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				w.WriteHeader(status)
				fmt.Fprint(w, `{"error":{"param":"not_allowed","code":"unsupported_parameter","message":"NEVER-EXPOSE"}}`)
			}))
			defer server.Close()
			p := Provider{Protocol: ProtocolChat, Endpoint: server.URL, Model: "m", TimeoutMS: 1000, PerMinute: 10, Budget: &Budget{}}
			_, _, err := modelContent(context.Background(), server.Client(), p, "JSON", nil, 100)
			if err == nil || strings.Contains(err.Error(), "NEVER-EXPOSE") || calls.Load() != 1 {
				t.Fatal(err, calls.Load())
			}
		})
	}
}

func TestRetryBudgetAndCancellation(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(400)
		fmt.Fprint(w, `{"error":{"param":"max_tokens","code":"unsupported_parameter"}}`)
	}))
	defer server.Close()
	p := Provider{Protocol: ProtocolChat, Endpoint: server.URL, Model: "m", TimeoutMS: 1000, PerMinute: 1, Budget: &Budget{}}
	p.Budget.Reserve(p.BudgetName(), 1)
	_, usage, err := modelContent(context.Background(), server.Client(), p, "JSON", nil, 100)
	if err == nil || usage.Attempts != 1 || calls.Load() != 1 || !strings.Contains(err.Error(), "预算不足") {
		t.Fatal(usage, err, calls.Load())
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, _, err = modelContent(ctx, server.Client(), p, "JSON", nil, 100)
	if !errors.Is(err, context.Canceled) || calls.Load() != 1 {
		t.Fatal(err, calls.Load())
	}
}

func TestAnthropicCatalogPagingUsesSameOriginAndReportsPartial(t *testing.T) {
	var seen []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.URL.Path+"?"+r.URL.RawQuery)
		if r.URL.Path != "/proxy/v1/models" || r.Header.Get("Authorization") != "" || r.Header.Get("x-api-key") != "fixture" {
			t.Error("wrong catalog target or headers")
		}
		after := r.URL.Query().Get("after_id")
		if after == "" {
			fmt.Fprint(w, `{"data":[{"id":"model-a"}],"has_more":true,"last_id":"model-a","next":"https://untrusted.invalid/key"}`)
		} else {
			fmt.Fprint(w, `{"data":[{"id":"model-b"}],"has_more":false,"last_id":"model-b"}`)
		}
	}))
	defer server.Close()
	p := Provider{Protocol: ProtocolAnthropic, Endpoint: server.URL + "/proxy", Secret: "fixture", TimeoutMS: 1000}
	got, err := ListModelCatalog(context.Background(), server.Client(), p)
	if err != nil || got.Truncated || got.Requests != 2 || !reflect.DeepEqual(got.Models, []string{"model-a", "model-b"}) || len(seen) != 2 {
		t.Fatal(got, err, seen)
	}
	p.Retry = &RetryBudget{Reserve: func() bool { return false }}
	got, err = ListModelCatalog(context.Background(), server.Client(), p)
	if err != nil || !got.Truncated || got.Requests != 1 {
		t.Fatal(got, err)
	}
}

func TestModelDeadlineIncludesCompatibilityAttempts(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
			return
		case <-time.After(70 * time.Millisecond):
		}
		w.WriteHeader(400)
		fmt.Fprint(w, `{"error":{"param":"max_tokens","code":"unsupported_parameter"}}`)
	}))
	defer server.Close()
	p := Provider{Protocol: ProtocolChat, Endpoint: server.URL, Model: "m", TimeoutMS: 100, PerMinute: 10, Budget: &Budget{}}
	start := time.Now()
	_, _, err := modelContent(context.Background(), server.Client(), p, "JSON", nil, 100)
	if err == nil || time.Since(start) > 400*time.Millisecond {
		t.Fatal("deadline reset between attempts", err, time.Since(start))
	}
}

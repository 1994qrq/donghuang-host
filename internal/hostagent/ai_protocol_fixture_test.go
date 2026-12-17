package hostagent

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"donghuang/hostweb"
)

// An opt-in browser fixture with the real console/config/key APIs. Only the
// upstream model and firewall are simulated; no host sensors or executor run.
func TestModelProtocolBrowserFixture(t *testing.T) {
	meta := os.Getenv("DONGHUANG_PROTOCOL_BROWSER_META")
	if meta == "" {
		t.Skip("browser fixture not requested")
	}
	var lock sync.Mutex
	requests := []string{}
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lock.Lock()
		requests = append(requests, r.Method+" "+r.URL.Path)
		lock.Unlock()
		anthropic := strings.Contains(r.URL.Path, "/anthropic/")
		if anthropic {
			if r.Header.Get("x-api-key") != "fixture-model-key" || r.Header.Get("anthropic-version") != "2023-06-01" || r.Header.Get("Authorization") != "" {
				t.Error("Anthropic headers did not match UI selection")
			}
		} else if r.Header.Get("Authorization") != "Bearer fixture-model-key" {
			t.Error("OpenAI auth header did not match UI selection")
		}
		w.Header().Set("Content-Type", "application/json")
		if r.Method == "GET" && strings.HasSuffix(r.URL.Path, "/models") {
			switch {
			case anthropic:
				fmt.Fprint(w, `{"data":[{"id":"fixture-model","capabilities":{"effort":{"supported":true,"high":{"supported":true}},"thinking":{"types":{"adaptive":{"supported":true}}}}}],"has_more":false}`)
			case strings.Contains(r.URL.Path, "/responses-proxy/"):
				fmt.Fprint(w, `{"data":[{"id":"fixture-model","supported_reasoning_levels":[{"effort":"vendor-plus"}]}]}`)
			default:
				fmt.Fprint(w, `{"data":[{"id":"fixture-model"}],"has_more":false}`)
			}
			return
		}
		var body map[string]any
		if json.NewDecoder(r.Body).Decode(&body) != nil {
			t.Error("invalid model payload")
		}
		data, _ := json.Marshal(body)
		check := strings.Contains(string(data), "Connection check.")
		reply := func(normal string) string {
			if check {
				return `{"ok":true}`
			}
			return `{"reply":"fixture ` + normal + ` ready"}`
		}
		switch {
		case strings.HasSuffix(r.URL.Path, "/messages"):
			if body["system"] == nil || body["messages"] == nil || body["max_tokens"] == nil {
				t.Error("wrong Anthropic payload")
			}
			if check {
				cfg, _ := body["output_config"].(map[string]any)
				thinking, _ := body["thinking"].(map[string]any)
				if cfg["effort"] != "high" || thinking["type"] != "adaptive" {
					t.Error("UI lost Messages settings")
				}
			}
			fmt.Fprintf(w, `{"stop_reason":"end_turn","content":[{"type":"text","text":%q}],"usage":{"input_tokens":5,"output_tokens":5}}`, reply("Anthropic"))
		case strings.HasSuffix(r.URL.Path, "/responses"):
			if body["input"] == nil || body["instructions"] == nil || body["max_output_tokens"] == nil || body["store"] != false {
				t.Error("wrong Responses payload")
			}
			if check {
				cfg, _ := body["reasoning"].(map[string]any)
				if cfg["effort"] != "vendor-plus" {
					t.Error("UI lost declared gateway level")
				}
			}
			fmt.Fprintf(w, `{"status":"completed","output":[{"type":"message","role":"assistant","status":"completed","content":[{"type":"output_text","text":%q}]}],"usage":{"input_tokens":5,"output_tokens":5}}`, reply("Responses"))
		default:
			if body["messages"] == nil || (body["max_tokens"] == nil && body["max_completion_tokens"] == nil) {
				t.Error("wrong Chat payload")
			}
			if check && body["reasoning_effort"] == "unsupported-value" {
				w.WriteHeader(400)
				fmt.Fprint(w, `{"error":{"param":"reasoning_effort","code":"unsupported_value"}}`)
				return
			}
			if check && body["reasoning_effort"] != "custom-high" {
				t.Error("UI lost manually entered Chat level")
			}
			fmt.Fprintf(w, `{"choices":[{"finish_reason":"stop","message":{"content":%q}}],"usage":{"prompt_tokens":5,"completion_tokens":5,"completion_tokens_details":{"reasoning_tokens":2}}}`, reply("Chat"))
		}
	}))
	defer provider.Close()
	c := DefaultConfig()
	c.AI = AIConfig{Models: []ModelProfile{{ID: "legacy", Name: "Legacy fixture", Endpoint: provider.URL + "/custom/complete", Model: "fixture-model", TimeoutMS: 2000, PerMinute: 6}}, Routes: AIRoutes{}}
	a := newModelAgent(t, c)
	runner := &transactionRunner{}
	if err := a.InitNetwork(context.Background(), runner); err != nil {
		t.Fatal(err)
	}
	if err := a.SetModelKey("legacy", "fixture-model-key"); err != nil {
		t.Fatal(err)
	}
	a.status.Collector, a.status.Network, a.status.Behavior = "connected", "active", "active"
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	token := "protocol-browser-fixture-token-not-production"
	server := &http.Server{Handler: hostHandler(a, token, listener.Addr().String(), hostweb.Assets, runner), ReadHeaderTimeout: time.Second, WriteTimeout: 10 * time.Second}
	go server.Serve(listener)
	defer server.Shutdown(context.Background())
	data, _ := json.Marshal(map[string]any{"url": "http://" + listener.Addr().String(), "token": token, "provider": provider.URL, "pid": os.Getpid()})
	if err = os.WriteFile(meta, data, 0600); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(8 * time.Minute)
	for time.Now().Before(deadline) {
		if _, err = os.Stat(meta + ".stop"); err == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	lock.Lock()
	data, _ = json.Marshal(map[string]any{"fixture": true, "provider_requests": requests})
	lock.Unlock()
	if err = os.WriteFile(meta+".requests.json", data, 0600); err != nil {
		t.Fatal(err)
	}
}

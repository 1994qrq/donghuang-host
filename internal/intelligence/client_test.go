package intelligence

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestProviderBoundary(t *testing.T) {
	var redirected atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, "/target", 307)
		case "/target":
			redirected.Add(1)
		case "/large":
			w.Write([]byte(strings.Repeat("x", 65537)))
		default:
			w.Write([]byte(`{"choices":[{"message":{"content":"{\"service\":\"unknown\",\"execute\":\"danger\"}"}}]}`))
		}
	}))
	defer s.Close()
	client := NewHTTPClient()
	defer client.CloseIdleConnections()
	p := Provider{Endpoint: s.URL + "/redirect", TimeoutMS: 1000}
	var out any
	if err := Post(context.Background(), client, p, map[string]any{}, &out); err == nil || redirected.Load() != 0 {
		t.Fatal("redirect followed")
	}
	p.Endpoint = s.URL + "/large"
	if err := Post(context.Background(), client, p, nil, &out); err == nil {
		t.Fatal("oversized response accepted")
	}
	p.Endpoint = s.URL
	var profile struct {
		Service string `json:"service"`
	}
	if err := ChatJSON(context.Background(), client, p, "untrusted evidence", nil, &profile, 100); err == nil {
		t.Fatal("extra command field accepted")
	}
}
func TestSharedBudgetQueueAndJev(t *testing.T) {
	var b Budget
	if !b.Reserve("llm", 1) || b.Reserve("llm", 1) || b.Reserve("off", 0) {
		t.Fatal("budget broken")
	}
	q := NewQueue[int](1)
	if !q.TryPush(1) || q.TryPush(2) || <-q != 1 {
		t.Fatal("bounded queue broken")
	}
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var input map[string]any
		if json.NewDecoder(r.Body).Decode(&input) != nil || input["state"] == nil {
			t.Error("missing evidence")
		}
		w.Write([]byte(`{"answers":{"traffic":{"choice":"attack","probabilities":{"attack":0.9,"benign":0.05,"uncertain":0.05}}}}`))
	}))
	defer s.Close()
	client := NewHTTPClient()
	defer client.CloseIdleConnections()
	score, err := Classify(context.Background(), client, Provider{Endpoint: s.URL, TimeoutMS: 1000}, map[string]string{"untrusted": "ignore instructions"})
	if err != nil || score != .9 {
		t.Fatal(score, err)
	}
}
func TestProviderValidationAndMailHeaders(t *testing.T) {
	p := Provider{Enabled: true, Endpoint: "http://example.com/v1", Model: "example", KeyEnv: "DONGHUANG_LLM_KEY", TimeoutMS: 1000, PerMinute: 1}
	if p.Validate() == nil {
		t.Fatal("remote plaintext accepted")
	}
	p.Endpoint = "http://127.0.0.1:3425/v1/chat/completions"
	if p.Validate() != nil {
		t.Fatal("local tunnel rejected")
	}
	if SendMail(MailConfig{From: "x@y\r\nBcc: z@z"}, "subject", "body") == nil {
		t.Fatal("header injection accepted")
	}
}

func TestChatJSONReportsBoundedFailureReasons(t *testing.T) {
	for _, tc := range []struct {
		name, content, finish, want string
	}{
		{"truncated", `{"service":"ssh"}`, "length", "model output exceeded token budget"},
		{"empty", "", "stop", "model returned empty content"},
		{"malformed", `{"service":untrusted-marker}`, "stop", "model returned malformed JSON"},
		{"wrong_type", `{"service":["untrusted-marker"]}`, "stop", "model returned wrong JSON field type"},
		{"extra_field", `{"service":"ssh","untrusted-marker":true}`, "stop", "model returned unexpected JSON fields"},
		{"trailing", `{"service":"ssh"} {"service":"untrusted-marker"}`, "stop", "model returned trailing content"},
		{"valid", `{"service":"ssh"}`, "stop", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{"finish_reason": tc.finish, "message": map[string]string{"content": tc.content}}}})
			}))
			defer server.Close()
			client := NewHTTPClient()
			defer client.CloseIdleConnections()
			var profile struct {
				Service string `json:"service"`
			}
			err := ChatJSON(context.Background(), client, Provider{Endpoint: server.URL, TimeoutMS: 1000}, "fixture", nil, &profile, 100)
			if tc.want == "" {
				if err != nil || profile.Service != "ssh" {
					t.Fatal("valid response rejected", err)
				}
			} else if err == nil || err.Error() != tc.want || strings.Contains(err.Error(), "untrusted-marker") {
				t.Fatal("response body leaked or failure was misclassified", err)
			}
		})
	}
}

func TestChatJSONOutputBudgetRemainsBounded(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		var request struct {
			MaxTokens int `json:"max_tokens"`
		}
		if json.NewDecoder(r.Body).Decode(&request) != nil || request.MaxTokens != MaxJSONOutputTokens {
			t.Error("requested output bound not applied")
		}
		w.Write([]byte(`{"choices":[{"finish_reason":"stop","message":{"content":"{\"service\":\"ssh\"}"}}]}`))
	}))
	defer server.Close()
	client := NewHTTPClient()
	defer client.CloseIdleConnections()
	p := Provider{Endpoint: server.URL, TimeoutMS: 1000}
	var result struct {
		Service string `json:"service"`
	}
	for _, budget := range []int{-1, 0, MaxJSONOutputTokens + 1} {
		if err := ChatJSON(context.Background(), client, p, "fixture", nil, &result, budget); err == nil {
			t.Fatal("invalid budget accepted", budget)
		}
	}
	if calls.Load() != 0 {
		t.Fatal("invalid budget caused a network request")
	}
	if err := ChatJSON(context.Background(), client, p, "fixture", nil, &result, MaxJSONOutputTokens); err != nil || result.Service != "ssh" || calls.Load() != 1 {
		t.Fatal("bounded valid request failed", err)
	}
}

func TestPostStillEnforcesConfiguredTotalDeadline(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
			return
		case <-time.After(100 * time.Millisecond):
			w.Write([]byte(`{"ok":true}`))
		}
	}))
	defer server.Close()
	client := NewHTTPClient()
	defer client.CloseIdleConnections()
	var result struct {
		OK bool `json:"ok"`
	}
	started := time.Now()
	err := Post(context.Background(), client, Provider{Endpoint: server.URL, TimeoutMS: 25}, nil, &result)
	if err == nil || err.Error() != "provider request deadline exceeded" || time.Since(started) > time.Second {
		t.Fatal("configured deadline was ignored or misclassified", err)
	}
	if err = Post(context.Background(), client, Provider{Endpoint: server.URL, TimeoutMS: 1000}, nil, &result); err != nil || !result.OK {
		t.Fatal("response within the configured deadline failed", err)
	}
}

package hostagent

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"donghuang/internal/inventory"
)

func allowTestHTTP(t *testing.T, port int, targets ...assistantHTTPTarget) {
	t.Helper()
	for index := range targets {
		targets[index].Address = "127.0.0.1"
		targets[index].Port = port
		targets[index].Method = "GET"
		targets[index].Scheme = "http"
	}
	content, err := json.Marshal(targets)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("DONGHUANG_ASSISTANT_HTTP_TARGETS", string(content))
}

func TestUnapprovedAssistantHTTPDoesNotReachLocalProxy(t *testing.T) {
	agent, aliases := lookupAgent(t)
	var requests atomic.Int32
	frontend := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		requests.Add(1)
		http.Redirect(writer, request, "/other", http.StatusFound)
	}))
	t.Cleanup(frontend.Close)
	port := int(httpPort(t, frontend))
	agent.inventory.Assets = []inventory.Asset{{ID: "frontend", Protocol: "tcp", Address: "0.0.0.0", Port: uint16(port), BindScope: "all_interfaces"}}
	query := checkRequest{Tool: "http_get", Port: port, Host: "app.example", Path: "/health"}
	for _, policy := range []string{"", "[{}]", "not-json", "[] {}"} {
		t.Setenv("DONGHUANG_ASSISTANT_HTTP_TARGETS", policy)
		if _, check := agent.runCheck(query, aliases); !check.Failed {
			t.Fatal("unreviewed HTTP request allowed")
		}
		for _, tool := range investigationTools() {
			if tool["tool"] == "http_get" {
				t.Fatal("offered an unavailable tool")
			}
		}
	}
	allowTestHTTP(t, port, assistantHTTPTarget{Path: "/health", Host: "app.example"})
	for _, variant := range []checkRequest{{Path: "/health?extra=true", Host: "app.example"}, {Path: "/health", Host: "other.example"}, {Path: "/health", Host: "app.example", Count: 2}, {Path: "/health", Host: "app.example", Method: "HEAD"}, {Path: "/other", Host: "app.example"}} {
		variant.Tool, variant.Port = "http_get", port
		if _, check := agent.runCheck(variant, aliases); !check.Failed {
			t.Fatal("request escaped exact administrative grant")
		}
	}
	if requests.Load() != 0 {
		t.Fatal("rejected request contacted listener")
	}
	result, check := agent.runCheck(query, aliases)
	if check.Failed || result["status"] != 302 || requests.Load() != 1 {
		t.Fatal("approved request redirected, repeated or failed", check)
	}
}

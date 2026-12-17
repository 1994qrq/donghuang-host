package defense

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"donghuang/web"
)

func TestAdminCredentialFormatAndEmptyCredential(t *testing.T) {
	for _, test := range []struct{ header, want string }{
		{"Bearer admin-secret", "admin"}, {"bearer view-secret", "viewer"},
		{"admin-secret", ""}, {"Basic admin-secret", ""}, {"Bearer admin-secret extra", ""}, {"", ""},
	} {
		r := httptest.NewRequest("GET", "/api/state", nil)
		r.Header.Set("Authorization", test.header)
		if got := adminRole(r, "admin-secret", "view-secret"); got != test.want {
			t.Fatalf("format %q: %s", test.header, got)
		}
	}
	r := httptest.NewRequest("GET", "/api/state", nil)
	if adminRole(r, "", "") != "" {
		t.Fatal("empty credentials authenticated")
	}
	r.Header.Add("Authorization", "Bearer admin-secret")
	r.Header.Add("Authorization", "Bearer view-secret")
	if adminRole(r, "admin-secret", "view-secret") != "" {
		t.Fatal("duplicate credentials authenticated")
	}
}

func TestAdminFailureTableBoundAndSharedSourceRecovery(t *testing.T) {
	var limiter adminAuthLimiter
	now := time.Now()
	for i := 0; i < adminFailureSources+100; i++ {
		limiter.throttled(fmt.Sprint(i), false, now)
	}
	if len(limiter.failures) != adminFailureSources {
		t.Fatal("unbounded failure tracking", len(limiter.failures))
	}
	for i := 0; i < 10; i++ {
		limiter.throttled("0", false, now)
	}
	if !limiter.throttled("0", false, now) {
		t.Fatal("invalid guesses not limited")
	}
	if limiter.throttled("0", true, now) {
		t.Fatal("shared source blocks a correct credential")
	}
	if _, exists := limiter.failures["0"]; exists {
		t.Fatal("successful auth did not reset source")
	}
	if limiter.throttled("new", false, now.Add(time.Minute)) {
		t.Fatal("expired entries prevent recovery")
	}
}

func TestViewerRoutesDenySideEffectsAndFutureEndpoints(t *testing.T) {
	e, originCalls := testEngine(t, nil)
	h := AdminWithRoles(e, "admin-secret", "view-secret", "", "127.0.0.1:7777", "127.0.0.1:7778", web.Assets, false)
	call := func(path, method, credential string, body []byte) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "http://127.0.0.1:7777"+path, bytes.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+credential)
		r.Header.Set("If-Match", "1")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	for _, path := range []string{"state", "product", "metrics", "shadow", "playbooks", "trace"} {
		if w := call("/api/"+path, "GET", "view-secret", nil); w.Code != 200 {
			t.Fatalf("%s returned %d", path, w.Code)
		}
	}
	before := e.Snapshot()
	for _, tc := range []struct{ path, method string }{
		{"/api/config", "PUT"}, {"/api/upstream/check", "POST"}, {"/api/deployment/check", "POST"},
		{"/api/playbooks/" + strings.Repeat("a", 48) + "/cancel", "POST"}, {"/api/trace/export", "GET"},
		{"/api/future-admin-action", "GET"}, {"/api/state", "DELETE"},
	} {
		if w := call(tc.path, tc.method, "view-secret", []byte(`{}`)); w.Code != 403 {
			t.Fatalf("%s %s not denied: %d", tc.method, tc.path, w.Code)
		}
	}
	after := e.Snapshot()
	if after["revision"] != before["revision"] || len(after["events"].([]Event)) != len(before["events"].([]Event)) || originCalls.Load() != 0 {
		t.Fatal("viewer operation had side effects")
	}
	c := e.Config()
	c.SiteName = "authorized update"
	body, _ := json.Marshal(c)
	if w := call("/api/config", "PUT", "admin-secret", body); w.Code != 200 {
		t.Fatal("admin save failed", w.Body.String())
	}
	if e.Config().SiteName != "authorized update" {
		t.Fatal("admin save missing")
	}
}

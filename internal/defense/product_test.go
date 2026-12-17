package defense

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"

	"donghuang/web"
)

func TestAdminHealthAndReadinessAreSafeProbeEndpoints(t *testing.T) {
	e, _ := testEngine(t, nil)
	h := Admin(e, "private-admin-token", "", "127.0.0.1:7777", "127.0.0.1:7778", web.Assets)
	for _, tc := range []struct {
		path string
		code int
	}{
		{path: "/api/health", code: http.StatusOK},
		{path: "/api/ready", code: http.StatusServiceUnavailable},
	} {
		r := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:7777"+tc.path, nil)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tc.code {
			t.Fatalf("%s: got %d, want %d: %s", tc.path, w.Code, tc.code, w.Body.String())
		}
		if got := w.Header().Get("Content-Type"); got != "application/json; charset=utf-8" {
			t.Fatalf("%s content type %q", tc.path, got)
		}
	}
	public := AdminWithAccess(e, "private-admin-token", "", "0.0.0.0:7777", "127.0.0.1:7778", web.Assets, true)
	r := httptest.NewRequest(http.MethodGet, "https://192.0.2.10:7777/api/health", nil)
	r.TLS = &tls.ConnectionState{}
	w := httptest.NewRecorder()
	public.ServeHTTP(w, r)
	if w.Code != http.StatusOK || w.Header().Get("Strict-Transport-Security") == "" {
		t.Fatalf("public TLS health probe not accepted securely: %d %q", w.Code, w.Header().Get("Strict-Transport-Security"))
	}
}

func TestSaveConfigRetainsLastKnownGoodBackup(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	first := DefaultConfig()
	first.SiteName = "第一版"
	if err := SaveConfig(path, first); err != nil {
		t.Fatal(err)
	}
	second := first.Clone()
	second.SiteName = "第二版"
	if err := SaveConfig(path, second); err != nil {
		t.Fatal(err)
	}
	current, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	backup, err := os.ReadFile(path + ".bak")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(current, []byte("第二版")) || !bytes.Contains(backup, []byte("第一版")) {
		t.Fatalf("current=%s backup=%s", current, backup)
	}
}

func TestAdminAuthenticationFailuresAreRateLimitedPerSource(t *testing.T) {
	e, _ := testEngine(t, nil)
	h := Admin(e, "private-admin-token", "", "127.0.0.1:7777", "127.0.0.1:7778", web.Assets)
	request := func(remote, auth string) int {
		r := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:7777/api/product", nil)
		r.RemoteAddr = remote
		r.Header.Set("Authorization", auth)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	for i := 0; i < 10; i++ {
		if code := request("192.0.2.55:1234", "Bearer wrong-token"); code != http.StatusUnauthorized {
			t.Fatalf("failure %d returned %d", i, code)
		}
	}
	if code := request("192.0.2.55:1234", "Bearer wrong-token"); code != http.StatusTooManyRequests {
		t.Fatalf("expected throttling, got %d", code)
	}
	if code := request("192.0.2.56:1234", "Bearer private-admin-token"); code != http.StatusOK {
		t.Fatalf("a separate source should remain usable, got %d", code)
	}
}

func TestReadOnlyAdminRoleCannotMutateOrExport(t *testing.T) {
	e, _ := testEngine(t, nil)
	adminToken, viewerToken := rand.Text()+rand.Text(), rand.Text()+rand.Text()
	h := AdminWithRoles(e, adminToken, viewerToken, "", "127.0.0.1:7777", "127.0.0.1:7778", web.Assets, false)
	call := func(path, method, auth string, body []byte) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "http://127.0.0.1:7777"+path, bytes.NewReader(body))
		r.RemoteAddr = "192.0.2.70:1234"
		r.Header.Set("Authorization", auth)
		if body != nil {
			r.Header.Set("If-Match", "1")
			r.Header.Set("Content-Type", "application/json")
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	viewer := "Bearer " + viewerToken
	if w := call("/api/state", http.MethodGet, viewer, nil); w.Code != http.StatusOK || w.Header().Get("X-Donghuang-Role") != "viewer" {
		t.Fatalf("viewer read failed: %d %s", w.Code, w.Body.String())
	}
	if w := call("/api/metrics", http.MethodGet, viewer, nil); w.Code != http.StatusOK {
		t.Fatalf("viewer metrics failed: %d", w.Code)
	}
	if w := call("/api/config", http.MethodPut, viewer, []byte(`{}`)); w.Code != http.StatusForbidden {
		t.Fatalf("viewer config mutation was accepted: %d", w.Code)
	}
	if w := call("/api/trace/export", http.MethodGet, viewer, nil); w.Code != http.StatusForbidden {
		t.Fatalf("viewer evidence export was accepted: %d", w.Code)
	}
	if w := call("/api/config", http.MethodPut, "Bearer "+adminToken, nil); w.Code != http.StatusPreconditionRequired {
		t.Fatalf("administrator precondition contract changed: %d", w.Code)
	}
}

func TestConfigRevisionRejectsConcurrentOverwrite(t *testing.T) {
	e, _ := testEngine(t, nil)
	c := e.Config()
	c.RatePerMinute = 777
	var success, conflict atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := e.UpdateAt(c, "", 1)
			if err == nil {
				success.Add(1)
			} else if errors.Is(err, ErrConfigConflict) {
				conflict.Add(1)
			} else {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if success.Load() != 1 || conflict.Load() != 7 {
		t.Fatal(success.Load(), conflict.Load())
	}
	if e.Config().RatePerMinute != 777 {
		t.Fatal("saved configuration missing")
	}
}
func TestProductAPIAuthenticationAndRevision(t *testing.T) {
	e, _ := testEngine(t, nil)
	h := Admin(e, "private-admin-token", "", "127.0.0.1:7777", "127.0.0.1:7778", web.Assets)
	call := func(path, method, auth, match string, body []byte) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "http://127.0.0.1:7777"+path, bytes.NewReader(body))
		r.Header.Set("Authorization", auth)
		r.Header.Set("If-Match", match)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	for _, path := range []string{"/api/product", "/api/upstream/check"} {
		if w := call(path, "POST", "", "", nil); w.Code != 401 {
			t.Fatal("unprotected endpoint", path)
		}
	}
	c := e.Config()
	c.RatePerMinute = 88
	b, _ := json.Marshal(c)
	if w := call("/api/config", "PUT", "Bearer private-admin-token", "1", b); w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	c.RatePerMinute = 99
	b, _ = json.Marshal(c)
	if w := call("/api/config", "PUT", "Bearer private-admin-token", "1", b); w.Code != 409 {
		t.Fatal("stale API write accepted", w.Code)
	}
	if e.Config().RatePerMinute != 88 {
		t.Fatal("stale write changed config")
	}
	if w := call("/api/config", "PUT", "Bearer private-admin-token", "nonsense", b); w.Code != 400 {
		t.Fatal("invalid revision accepted")
	}
	if w := call("/api/product", "GET", "Bearer private-admin-token", "", nil); w.Code != 200 {
		t.Fatal(w.Code)
	}
	if w := call("/api/metrics", "GET", "Bearer private-admin-token", "", nil); w.Code != 200 || !bytes.Contains(w.Body.Bytes(), []byte(`"metrics"`)) {
		t.Fatalf("metrics endpoint failed: %d %s", w.Code, w.Body.String())
	}
	if w := call("/api/deployment/check", "POST", "Bearer private-admin-token", "", nil); w.Code != 200 || !bytes.Contains(w.Body.Bytes(), []byte(`"production_ready":false`)) {
		t.Fatalf("deployment check failed: %d %s", w.Code, w.Body.String())
	}
}
func TestStrategyRequiresSessionAndAllGuidesExist(t *testing.T) {
	c := DefaultConfig()
	c.SessionTracking = false
	c.Strategies[22] = true
	ss := StrategyStatus(c)
	for _, id := range []int{8, 22} {
		if ss[id-1].Ready || ss[id-1].BlockedReason == "" {
			t.Fatal("session requirement missing", id)
		}
	}
	guides := strategyGuides()
	if len(guides) != 36 {
		t.Fatal("incomplete configuration guide")
	}
	for _, g := range guides {
		if g.Boundary == "" || g.Trigger == "" || g.Purpose == "" {
			t.Fatal("missing user-facing guidance")
		}
	}
}
func TestUpstreamCheckIsBoundedHeadAndDoesNotFollowRedirect(t *testing.T) {
	var calls atomic.Int64
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != "HEAD" {
			t.Error("probe is not HEAD")
		}
		w.Header().Set("Location", "http://127.0.0.1:1/never-follow")
		w.WriteHeader(302)
	}))
	defer origin.Close()
	e, _ := testEngine(t, nil)
	c := e.Config()
	c.Upstream = origin.URL
	e.Update(c, "")
	for i := 0; i < 6; i++ {
		result := e.CheckUpstream(t.Context())
		if result["reachable"] != true || result["status"] != 302 {
			t.Fatal(result)
		}
	}
	result := e.CheckUpstream(t.Context())
	if result["reachable"] != false || calls.Load() != 6 {
		t.Fatal("probe limit failed", result, calls.Load())
	}
	if e.Config().Upstream != origin.URL {
		t.Fatal("probe mutated config")
	}
}

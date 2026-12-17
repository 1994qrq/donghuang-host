package hostagent

import (
	"context"
	"donghuang/internal/buildinfo"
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
	"sync/atomic"
	"testing"
	"time"
)

func TestUpdatePausesAutomaticProfilesWithoutWeakeningManualGuard(t *testing.T) {
	h := updateHarness(t)
	entered, release := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			close(entered)
			<-release
		}
		fmt.Fprint(w, `{"choices":[{"message":{"content":"invalid profile"}}]}`)
	}))
	defer server.Close()
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	t.Setenv("DONGHUANG_UPGRADE_PROFILE_TEST", "fixture")
	h.a.config.AI.AllowEvidenceExport = true
	h.a.config.AI.LLM = intelligence.Provider{Enabled: true, Endpoint: server.URL, Model: "fixture", KeyEnv: "DONGHUANG_UPGRADE_PROFILE_TEST", TimeoutMS: 5000, PerMinute: 20}
	for i := 0; i < 17; i++ {
		h.a.inventory.Assets = append(h.a.inventory.Assets, inventory.Asset{ID: fmt.Sprint(i)})
	}
	before, _ := json.Marshal(h.a.config)
	done := make(chan struct{})
	go func() { defer close(done); h.a.profileInventory(context.Background(), server.Client(), h.a.inventory) }()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("profile did not start")
	}
	code, result := h.call("POST", "/api/v1/updates/apply", updateBody())
	close(release)
	if code != 202 {
		t.Fatalf("automatic profile starved upgrade: %d %#v", code, result)
	}
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("profile did not pause before next batch")
	}
	if calls.Load() != 1 || h.a.aiStatus.State != "partial" || !strings.Contains(h.a.aiStatus.Detail, "升级") {
		t.Fatalf("unexpected continuation: calls=%d status=%#v", calls.Load(), h.a.aiStatus)
	}
	h.a.profileInventory(context.Background(), server.Client(), h.a.inventory)
	if calls.Load() != 1 {
		t.Fatal("next automatic round started while upgrading")
	}
	after, _ := json.Marshal(h.a.config)
	if string(before) != string(after) {
		t.Fatal("model configuration changed")
	}
	if err := h.a.beginUpdateWork(); err == nil {
		t.Fatal("manual operation bypassed update guard")
	}
}

func updateHarness(t *testing.T) chatHarness {
	t.Helper()
	a, err := New(DefaultConfig(), t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	a.sensorRoot = t.TempDir()
	if err = os.MkdirAll(a.updateRoot(), 0700); err != nil {
		t.Fatal(err)
	}
	saveUpdateJSON(t, filepath.Join(a.updateRoot(), "ready.json"), map[string]any{"time": time.Now().UTC(), "request_path": a.updateRequestPath()})
	saveUpdateJSON(t, filepath.Join(a.updateRoot(), "channel.json"), map[string]any{"binding": "local", "candidate": map[string]string{"version": "v9.0.0", "sha256": strings.Repeat("a", 64), "repository": "local"}})
	token := strings.Repeat("t", 40)
	return chatHarness{t: t, a: a, h: Handler(a, token, "127.0.0.1:18083", nil), token: token}
}
func saveUpdateJSON(t *testing.T, path string, value any) {
	t.Helper()
	b, _ := json.Marshal(value)
	if err := os.WriteFile(path, b, 0600); err != nil {
		t.Fatal(err)
	}
}
func updateBody() string {
	b, _ := json.Marshal(map[string]any{"current": buildinfo.Version, "version": "v9.0.0", "sha256": strings.Repeat("a", 64), "confirm": true})
	return string(b)
}
func TestUpdateHidesStaleOfferAndRejectsItsConfirmation(t *testing.T) {
	for _, binding := range []string{"", "local", "current/releases"} {
		h := updateHarness(t)
		stale := map[string]any{"candidate": map[string]string{"version": "v9.0.0", "sha256": strings.Repeat("a", 64), "repository": "old/releases"}}
		if binding != "" {
			stale["binding"] = binding
		}
		saveUpdateJSON(t, filepath.Join(h.a.updateRoot(), "channel.json"), stale)
		code, result := h.call("GET", "/api/v1/updates", "")
		channel, _ := result["channel"].(map[string]any)
		if code != 200 || channel["candidate"] != nil || channel["error"] == nil {
			t.Fatalf("stale offer still visible for binding %q", binding)
		}
		if code, _ := h.call("POST", "/api/v1/updates/apply", updateBody()); code != 400 {
			t.Fatalf("stale confirmation returned %d", code)
		}
	}
}

func TestUpdateCurrentVersionIsCompiledAndReadDoesNotWaitOnState(t *testing.T) {
	h := updateHarness(t)
	dir := filepath.Join(h.a.sensorRoot, "usr/local/share/donghuang-host")
	os.MkdirAll(dir, 0700)
	os.WriteFile(filepath.Join(dir, "VERSION"), []byte("v8.0.0"), 0600)
	h.a.mu.Lock()
	defer h.a.mu.Unlock()
	code, result := h.call("GET", "/api/v1/updates", "")
	if code != 200 || result["current"] != buildinfo.Version || result["installed"] != "v8.0.0" {
		t.Fatalf("%d %#v", code, result)
	}
}
func TestUpdateRequiresAuthenticationAndExactConfirmation(t *testing.T) {
	h := updateHarness(t)
	r := httptest.NewRequest("POST", "http://127.0.0.1:18083/api/v1/updates/apply", strings.NewReader(updateBody()))
	w := httptest.NewRecorder()
	h.h.ServeHTTP(w, r)
	if w.Code != 401 {
		t.Fatal(w.Code)
	}
	for _, body := range []string{`{}`, strings.Replace(updateBody(), strings.Repeat("a", 64), strings.Repeat("b", 64), 1), strings.Replace(updateBody(), `"confirm":true`, `"confirm":false`, 1)} {
		if code, result := h.call("POST", "/api/v1/updates/apply", body); code != 400 {
			t.Fatalf("%d %#v", code, result)
		}
	}
	if _, err := os.Stat(h.a.updateRequestPath()); !os.IsNotExist(err) {
		t.Fatal("invalid confirmation wrote a request")
	}
}
func TestConfirmedUpdateQueuesBehindExistingWorkAndBlocksNewAdmissions(t *testing.T) {
	h := updateHarness(t)
	if err := h.a.beginUpdateWork(); err != nil {
		t.Fatal(err)
	}
	h.a.chatRunning = 1
	h.a.assessRun = &Assessment{State: "running"}
	if !h.a.queueVulnerabilityScan(true) {
		t.Fatal("previous scan was not queued")
	}
	code, result := h.call("POST", "/api/v1/updates/apply", updateBody())
	if code != 202 {
		t.Fatalf("%d %#v", code, result)
	}
	if err := h.a.beginUpdateWork(); err == nil {
		t.Fatal("new background AI admitted during upgrade")
	}
	if code, _ = h.call("PUT", "/api/config", `{}`); code != 409 {
		t.Fatal(code)
	}
	if repeatCode, existing := h.call("POST", "/api/v1/updates/apply", updateBody()); repeatCode != 202 || existing["id"] != result["id"] {
		t.Fatal("duplicate did not return the original job")
	}
	_, blocked := h.call("GET", "/api/v1/updates/guard", "")
	if blocked["ready"] != false || len(blocked["blockers"].([]any)) < 3 {
		t.Fatal(blocked)
	}
	h.a.endUpdateWork()
	h.a.chatRunning = 0
	h.a.assessRun = nil
	<-h.a.vulnJobs // between dequeue and completion, reservation must still hold
	_, blocked = h.call("GET", "/api/v1/updates/guard", "")
	if blocked["ready"] != false {
		t.Fatal("false idle during scan handoff")
	}
	h.a.reservedVulnerabilityScans.Add(-1)
	h.a.assessMu.Lock()
	_, blocked = h.call("GET", "/api/v1/updates/guard", "")
	h.a.assessMu.Unlock()
	if blocked["ready"] != false {
		t.Fatal("contended assessment state treated as idle")
	}
	_, guard := h.call("GET", "/api/v1/updates/guard", "")
	if guard["id"] != result["id"] || guard["ready"] != true {
		t.Fatal(guard)
	}
	saveUpdateJSON(t, filepath.Join(h.a.updateRoot(), "status.json"), map[string]any{"id": result["id"], "state": "failed"})
	if err := h.a.beginUpdateWork(); err != nil {
		t.Fatal(err)
	}
	h.a.endUpdateWork()
}

func TestWaitingUpdateRootReceiptSurvivesMissingInboxAndCancellation(t *testing.T) {
	h := updateHarness(t)
	code, result := h.call("POST", "/api/v1/updates/apply", updateBody())
	if code != 202 {
		t.Fatal(result)
	}
	b, err := os.ReadFile(h.a.updateRequestPath())
	if err != nil {
		t.Fatal(err)
	}
	var root map[string]any
	json.Unmarshal(b, &root)
	root["state"] = "waiting"
	root["created"] = time.Now().Add(-time.Hour).UTC()
	saveUpdateJSON(t, filepath.Join(h.a.updateRoot(), "status.json"), root)
	if err = os.Remove(h.a.updateRequestPath()); err != nil {
		t.Fatal(err)
	}
	if e := h.a.beginUpdateWork(); e == nil {
		t.Fatal("lost unprivileged inbox released accepted gate")
	}
	_, s := h.call("GET", "/api/v1/updates", "")
	if s["pending"] != true || s["request"].(map[string]any)["version"] != "v9.0.0" {
		t.Fatal(s)
	}
	if runtime.GOOS != "linux" {
		return
	}
	if err = os.WriteFile(filepath.Join(h.a.updateRoot(), "decision.lock"), nil, 0640); err != nil {
		t.Fatal(err)
	}
	body := `{"id":"` + result["id"].(string) + `"}`
	code, _ = h.call("POST", "/api/v1/updates/cancel", body)
	if code != 202 || !h.a.cancelRequested(result["id"].(string)) {
		t.Fatal(code)
	}
	if e := h.a.beginUpdateWork(); e == nil {
		t.Fatal("cancel request alone unlocked gate")
	}
	root["state"] = "installing"
	saveUpdateJSON(t, filepath.Join(h.a.updateRoot(), "status.json"), root)
	code, _ = h.call("POST", "/api/v1/updates/cancel", body)
	if code != 409 {
		t.Fatal("cancellation after dispatch")
	}
	root["state"] = "cancelled"
	saveUpdateJSON(t, filepath.Join(h.a.updateRoot(), "status.json"), root)
	if e := h.a.beginUpdateWork(); e != nil {
		t.Fatal(e)
	}
	h.a.endUpdateWork()
}
func TestUpdateExpirationNeverUnblocksAnInstallingWorker(t *testing.T) {
	h := updateHarness(t)
	request := updateRequest{ID: strings.Repeat("b", 32), Kind: "apply", Created: time.Now().Add(-time.Hour)}
	saveUpdateJSON(t, h.a.updateRequestPath(), request)
	if _, busy := h.a.pendingUpdate(); busy {
		t.Fatal("expired unaccepted job blocks forever")
	}
	saveUpdateJSON(t, filepath.Join(h.a.updateRoot(), "status.json"), map[string]string{"id": request.ID, "state": "installing"})
	if _, busy := h.a.pendingUpdate(); !busy {
		t.Fatal("installing worker was unblocked by TTL")
	}
}

func TestOfflineWorkerWaitExpiryReleasesOnlyUndispatchedWork(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("root/agent shared file lock")
	}
	h := updateHarness(t)
	root := h.a.updateRoot()
	lock := filepath.Join(root, "decision.lock")
	if err := os.WriteFile(lock, nil, 0640); err != nil {
		t.Fatal(err)
	}
	code, result := h.call("POST", "/api/v1/updates/apply", updateBody())
	if code != 202 {
		t.Fatal(result)
	}
	id := result["id"].(string)
	s := map[string]any{"id": id, "kind": "apply", "state": "waiting", "expires_at": time.Now().Add(-time.Second), "version": "v9.0.0"}
	saveUpdateJSON(t, filepath.Join(root, "status.json"), s)
	_ = os.Remove(filepath.Join(root, "ready.json"))
	release, e := lockUpdateDecision(lock)
	if e != nil {
		t.Fatal(e)
	}
	if e = h.a.beginUpdateWork(); e == nil {
		t.Fatal("could release while root owns the dispatch fence")
	}
	release()
	if e = h.a.beginUpdateWork(); e != nil {
		t.Fatal("offline root left an expired queue blocking all work", e)
	}
	h.a.endUpdateWork()
	_, state := h.call("GET", "/api/v1/updates", "")
	if state["pending"] != false || state["job"].(map[string]any)["state"] != "expired" || updateJSON(filepath.Join(filepath.Dir(h.a.path), "update-expired.json"))["id"] != id {
		t.Fatal(state)
	}
}

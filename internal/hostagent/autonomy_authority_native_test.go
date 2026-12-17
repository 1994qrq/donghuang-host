//go:build linux

package hostagent

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Explicitly opt in: real helper process, isolated /var/lib files, no installed
// service/config and no network model. Exercises the administrator HTTP path.
func TestAuthorityNativeHTTPToRoot(t *testing.T) {
	if os.Getenv("DONGHUANG_AUTHORITY_NATIVE") != "1" || os.Geteuid() != 0 {
		t.Skip("isolated native root integration opt-in required")
	}
	base, err := os.MkdirTemp("/var/lib", "dh-authority-http-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(base)
	if err = os.Chmod(base, 0755); err != nil {
		t.Fatal(err)
	}
	a, _ := actionAgent(t)
	a.path = filepath.Join(base, "agent", "state.json")
	a.sensorRoot = filepath.Join(base, "sensor")
	a.repairControlRoot = filepath.Join(base, "root")
	for _, dir := range []string{filepath.Dir(a.path), a.sensorRoot, a.repairSpool(), filepath.Join(base, "app")} {
		if err := os.MkdirAll(dir, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, 0755); err != nil {
			t.Fatal(err)
		}
	}
	file := filepath.Join(base, "app", "settings.json")
	if err := os.WriteFile(file, []byte(`{"safe":true}`), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(file, 0644); err != nil {
		t.Fatal(err)
	}
	a.config.AI.AllowEvidenceExport = true
	a.config.AI.LLM.Enabled = true
	a.config.AI.LLM.Endpoint = "http://127.0.0.1:9/v1/chat/completions"
	a.config.AI.LLM.Model = "native-authority-no-model-call"
	a.config.AI.LLM.KeyEnv = "DONGHUANG_AUTHORITY_NATIVE_TEST_KEY"
	t.Setenv(a.config.AI.LLM.KeyEnv, "isolated-test-no-real-key")
	python, err := exec.LookPath("python3.11")
	if err != nil {
		python, err = exec.LookPath("python3")
		if err != nil {
			t.Fatal(err)
		}
	}
	helperDir := filepath.Join(base, "helpers")
	if err := os.Mkdir(helperDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(helperDir, 0755); err != nil {
		t.Fatal(err)
	}
	runAs, verifyAs := "donghuang-repair", "donghuang-verify"
	runAccount, runErr := user.Lookup(runAs)
	verifyAccount, verifyErr := user.Lookup(verifyAs)
	if runErr != nil || verifyErr != nil {
		// This isolated helper copy uses existing independent service accounts;
		// it does not install users or mutate the host's production helper.
		runAs, verifyAs = "nobody", "daemon"
		runAccount, runErr = user.Lookup(runAs)
		verifyAccount, verifyErr = user.Lookup(verifyAs)
	}
	if runErr != nil || verifyErr != nil || runAccount.Uid == "0" || verifyAccount.Uid == "0" || runAccount.Uid == verifyAccount.Uid {
		t.Fatal("native test needs two distinct real non-root accounts", runErr, verifyErr)
	}
	t.Logf("isolated real helper identities: executor=%s uid=%s verifier=%s uid=%s", runAs, runAccount.Uid, verifyAs, verifyAccount.Uid)
	for _, name := range []string{"repair-control.py", "repair_policy.py", "repair_authority.py", "repair_container.py", "repair_host.py", "repair_packages.py", "repair-package-rules.json", "repair_service_autonomy.py", "service-control.py", "autonomy-check.py"} {
		data, err := os.ReadFile(filepath.Join("../../deploy/linux", name))
		if err != nil {
			t.Fatal(err)
		}
		if name == "repair_host.py" && runAs == "nobody" {
			text := string(data)
			if !strings.Contains(text, "RUN_AS = 'donghuang-repair'") || !strings.Contains(text, "VERIFY_AS = 'donghuang-verify'") {
				t.Fatal("isolated account substitution no longer matches helper source")
			}
			text = strings.Replace(text, "RUN_AS = 'donghuang-repair'", "RUN_AS = 'nobody'", 1)
			text = strings.Replace(text, "VERIFY_AS = 'donghuang-verify'", "VERIFY_AS = 'daemon'", 1)
			data = []byte(text)
		}
		if err := os.WriteFile(filepath.Join(helperDir, name), data, 0644); err != nil {
			t.Fatal(err)
		}
	}
	helper := filepath.Join(helperDir, "repair-control.py")
	command := exec.Command(python, helper, "--agent-user", "root", "--spool", a.repairSpool(), "--state", a.repairStatusDir(), "--policy", filepath.Join(base, "policy", "autonomy.json"), "--backups", filepath.Join(base, "backups"))
	log, err := os.Create(filepath.Join(base, "helper.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	command.Stdout = log
	command.Stderr = log
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = command.Process.Kill(); _ = command.Wait() }()
	ready := false
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		if a.repairAvailable() && len(a.autonomyPolicyView().Management) > 0 {
			ready = true
			break
		}
	}
	if !ready {
		b, _ := os.ReadFile(filepath.Join(base, "helper.log"))
		t.Fatal("helper not ready", string(b))
	}
	health := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("healthy")) }))
	defer health.Close()
	form := map[string]any{"days": 1, "scopes": []any{map[string]any{"id": "sample", "label": "Isolated HTTP test", "workspace": filepath.Dir(file), "edit_paths": []string{file}, "run_as": "nobody", "verify_as": "daemon", "checks": []any{map[string]any{"kind": "json", "path": file}}, "health_checks": []any{map[string]any{"kind": "http", "url": health.URL, "contains": "healthy"}}}}}
	post := func(route string, body any) map[string]any {
		t.Helper()
		b, _ := json.Marshal(body)
		w := httptest.NewRecorder()
		a.serveAutonomy(w, httptest.NewRequest("POST", "/api/v1/"+route, strings.NewReader(string(b))), route)
		if w.Code != 200 {
			t.Fatal(w.Code, w.Body.String())
		}
		var result map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		return result
	}
	wait := func() map[string]any {
		t.Helper()
		for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
			job, pending, err := a.authorityJob()
			if err != nil {
				t.Fatal(err)
			}
			if !pending && job != nil {
				return job["receipt"].(map[string]any)
			}
		}
		t.Fatal("root authority receipt timed out")
		return nil
	}
	post("autonomy/authorization/preview", map[string]any{"form": form, "checks_confirmed": true})
	preview := wait()
	if preview["state"] != "previewed" {
		t.Fatal(preview)
	}
	post("autonomy/authorization/install", map[string]any{"preview_id": preview["preview_id"], "preview_sha256": preview["preview_sha256"], "confirmed": true})
	installed := wait()
	if installed["installed"] != true {
		t.Fatal(installed)
	}
	p := a.autonomyPolicyView()
	if !p.Available || len(p.Policy.Scopes) != 1 {
		t.Fatal(p)
	}
	c, err := a.autonomyControl()
	if err != nil {
		t.Fatal(err)
	}
	post("autonomy", map[string]any{"enabled": true, "confirmed": true, "policy_sha256": p.SHA, "scopes": []string{"sample"}, "interval_seconds": 1800, "revision": c.Revision})
	c, err = a.autonomyControl()
	if err != nil || !c.Enabled || c.PolicySHA != p.SHA {
		t.Fatal(c, err)
	}
	post("autonomy/authorization/revoke", map[string]any{"confirmed": true})
	c, _ = a.autonomyControl()
	if c.Enabled {
		t.Fatal("runtime control stayed enabled")
	}
	revoked := wait()
	if revoked["revoked"] != true || a.autonomyPolicyView().Available {
		t.Fatal(revoked)
	}
	if _, err := os.Stat(filepath.Join(base, "policy", "autonomy.json")); !os.IsNotExist(err) {
		t.Fatal("root grant remained", err)
	}
	// Actual Go-produced control JSON must pass the real root validator. The
	// plan below is an explicit harmless integration fixture, not an AI result.
	post("autonomy/authorization/preview", map[string]any{"form": map[string]any{"mode": hostAllIn, "ttl_mode": "until_revoked"}})
	hostPreview := wait()
	if hostPreview["state"] != "previewed" {
		t.Fatal(hostPreview)
	}
	declaration, ok := hostPreview["declaration"].(map[string]any)
	if !ok {
		t.Fatal("missing whole-host declaration", hostPreview)
	}
	c, _ = a.autonomyControl()
	post("autonomy/authorization/install", map[string]any{"preview_id": hostPreview["preview_id"], "preview_sha256": hostPreview["preview_sha256"], "confirmed": true, "host_all_in_confirmed": true, "declaration_sha256": declaration["sha256"], "activate_after_install": true, "control_revision": c.Revision, "interval_seconds": 1800})
	hostInstalled := wait()
	if hostInstalled["state"] != "succeeded" {
		t.Fatal(hostInstalled)
	}
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		a.reconcileAuthorityActivationLocked(time.Now().UTC())
		c, _ = a.autonomyControl()
		if c.Enabled {
			break
		}
	}
	p = a.autonomyPolicyView()
	if !c.Enabled || c.Generation != p.Policy.Generation || c.HostID != p.Policy.HostID || c.InstanceNonce != p.Policy.InstanceNonce {
		t.Fatal("Go persisted incomplete root control envelope", c, p)
	}
	original, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(original)
	content := `{"safe":true,"native_contract":true}`
	plan := RepairPlan{Title: "isolated Go/root contract fixture", Changes: []RepairChange{{Path: file, Before: hex.EncodeToString(sum[:]), Content: &content}}, RollbackBoundary: "conditional file restore only"}
	now := time.Now().UTC()
	conversationID := strings.Repeat("a", 32)
	a.chats = []Conversation{{ID: conversationID, AutonomyMode: hostAllIn, Messages: []ChatMessage{{Role: "assistant", Time: now, Text: "Explicit synthetic integration fixture", Checks: []ChatCheck{{Tool: "file_info", Target: file, Result: "observed exact current fixture file", Fingerprint: hex.EncodeToString(sum[:]), ObservedAt: now}}, Suggestions: []ChatSuggestion{{ID: "native-fixture", Repair: &plan}}}}}}
	a.autonomy.Cases = append(a.autonomy.Cases, autonomyCase{ID: strings.Repeat("b", 32), Mode: hostAllIn, Generation: p.Policy.Generation, ConversationID: conversationID, Created: now, State: "investigating", PolicySHA: p.SHA, ControlRevision: c.Revision})
	x := &a.autonomy.Cases[len(a.autonomy.Cases)-1]
	a.consumeAutonomyReply(x, c, p, now)
	if x.State != "submitted" {
		t.Fatal(x)
	}
	var final map[string]any
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		_, final, err = a.readRepair(x.JobID)
		if err == nil && (final["state"] == "succeeded" || final["state"] == "failed") {
			break
		}
	}
	if final["state"] != "succeeded" || final["verified"] != true {
		t.Fatal("actual Go control JSON failed root execution contract", final)
	}
	current, err := os.ReadFile(file)
	if err != nil || string(current) != content {
		t.Fatal("root did not apply fixture content", err)
	}
	post("autonomy/authorization/revoke", map[string]any{"confirmed": true})
	if receipt := wait(); receipt["revoked"] != true {
		t.Fatal(receipt)
	}
}

package hostagent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func seedAutonomyConsole(t *testing.T, a *Agent) {
	t.Helper()
	a.sensorRoot = filepath.Join(filepath.Dir(a.path), "autonomy-fixture-root")
	a.repairControlRoot = filepath.Join(filepath.Dir(a.path), "autonomy-fixture-control")
	if err := os.MkdirAll(a.sensorRoot, 0700); err != nil {
		t.Fatal(err)
	}
	a.config.AI.AllowEvidenceExport = true
	a.config.AI.LLM.Enabled = true
	a.config.AI.LLM.Endpoint = "http://127.0.0.1:9/v1/chat/completions"
	a.config.AI.LLM.Model = "browser-fixture-no-network"
	a.config.AI.LLM.KeyEnv = "DONGHUANG_AUTONOMY_FIXTURE_KEY"
	t.Setenv(a.config.AI.LLM.KeyEnv, "synthetic-fixture-not-a-real-key")
	if err := os.MkdirAll(a.repairStatusDir(), 0700); err != nil {
		t.Fatal(err)
	}
	ready, _ := json.Marshal(map[string]string{"spool": a.repairSpool()})
	if err := os.WriteFile(filepath.Join(a.repairStatusDir(), "ready"), ready, 0600); err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	t.Cleanup(func() { close(stop) })
	go func() {
		tick := time.NewTicker(5 * time.Second)
		defer tick.Stop()
		for {
			select {
			case <-stop:
				return
			case now := <-tick.C:
				_ = os.Chtimes(filepath.Join(a.repairStatusDir(), "ready"), now, now)
			}
		}
	}()
	policy := autonomyPolicy{Available: true, SHA: "browser-fixture-policy"}
	policy.Policy.Revision = "browser-demo-1"
	policy.Policy.ExpiresAt = float64(time.Now().Add(time.Hour).Unix())
	policy.Policy.MaxHour = 2
	policy.Policy.MaxDay = 6
	policy.Policy.Scopes = []autonomyScope{{ID: "example-web", Workspace: "/srv/example-web", RunAs: "www-data", VerifyAs: "nobody", EditPaths: []string{"/srv/example-web/settings.json"}, Validators: []RepairCommand{{Argv: []string{"/usr/bin/check-example"}, CWD: "/opt/example-checks", Timeout: 5}}, HealthChecks: []RepairCommand{{Argv: []string{"/usr/bin/check-health"}, CWD: "/opt/example-checks", Timeout: 5}}}}
	policy.Policy.Scopes[0].AllowRootCommands = true
	policy.Policy.Scopes[0].CommandRules = []RepairCommand{{Argv: []string{"/usr/local/sbin/example-approved-update"}, CWD: "/opt/example-checks", Timeout: 5, RunAs: "root"}}
	b, _ := json.Marshal(policy)
	if err := os.WriteFile(filepath.Join(a.repairStatusDir(), "autonomy-policy.json"), b, 0600); err != nil {
		t.Fatal(err)
	}
	a.autonomy.Cases = []autonomyCase{{ID: "browser-fixture", ScopeID: "example-web", Created: time.Now(), Updated: time.Now(), State: "failed", Detail: "浏览器夹具：业务检查未通过，本次修改已恢复；原问题仍需处理。", Verified: false}}
	if err := a.saveAutonomyLocked(); err != nil {
		t.Fatal(err)
	}
}

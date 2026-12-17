package hostagent

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"donghuang/internal/inventory"
)

// No model or real executor is run. Browser acceptance exercises the actual
// HTTP control handlers and durable activation worker; the Python test driver
// explicitly supplies simulated root receipts.
func seedHostAllInConsole(t *testing.T, a *Agent) {
	t.Helper()
	if os.Getenv("DONGHUANG_CONSOLE_AUTONOMY") != "1" {
		seedAutonomyConsole(t, a)
	}
	p := a.autonomyPolicyView()
	p.PublishedAt = float64(time.Now().Unix())
	p.Policy.MaxFailures = 3
	p.Management = json.RawMessage(`{"version":1,"supported_modes":["scoped","host_all_in"],"max_days":30,"capabilities":[{"id":"file_repair","label":"自动文件修复（模拟执行器）","available":true,"executor":"root_helper","recovery":"仅有已核验备份的文件可有条件恢复"},{"id":"kill_process","label":"结束恶意进程（模拟执行器）","available":false,"reason":"浏览器夹具没有root服务执行器","recovery":"无通用恢复"}]}`)
	b, _ := json.Marshal(p)
	if e := os.WriteFile(filepath.Join(a.repairStatusDir(), "autonomy-policy.json"), b, 0600); e != nil {
		t.Fatal(e)
	}
	stop := make(chan struct{})
	t.Cleanup(func() { close(stop) })
	go func() {
		tick := time.NewTicker(250 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-stop:
				return
			case now := <-tick.C:
				a.autonomyMu.Lock()
				a.reconcileAuthorityActivationLocked(now)
				a.reconcileAutonomyTasksLocked(now)
				a.autonomyMu.Unlock()
			}
		}
	}()
}
func hostAllInFixtureHandler(a *Agent, token string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/fixture/host-all-in/new-asset" {
			next.ServeHTTP(w, r)
			return
		}
		if r.Method != http.MethodPost || r.Header.Get("Authorization") != "Bearer "+token {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		a.mu.Lock()
		id := "host-all-in-added-" + itoa(int(a.inventoryEvidenceGeneration))
		a.inventory.Assets = append(a.inventory.Assets, inventory.Asset{ID: id, Protocol: "tcp", Address: "0.0.0.0", Port: 18081, BindScope: "all_interfaces", Namespace: "host", ObservedType: "nodejs", Processes: []inventory.Process{{PID: 54321, Executable: "/usr/bin/node", Unit: "fixture-app.service"}}})
		a.inventory.Status = "ready"
		a.inventory.CollectedAt = time.Now().UTC()
		a.inventoryEvidenceGeneration++
		a.touchReadModelLocked()
		a.mu.Unlock()
		writeAPI(w, map[string]any{"simulated": true, "asset_id": id})
	})
}

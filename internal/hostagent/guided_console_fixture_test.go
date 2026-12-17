package hostagent

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"donghuang/internal/inventory"
)

// Isolated filesystem/inventory evidence for real candidate handlers. Native
// root authorization and runtime health are deliberately tested separately.
func seedGuidedConsole(t *testing.T, a *Agent, root string) {
	t.Helper()
	dir := filepath.Join(root, "srv", "example-web")
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 14; i++ {
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("settings-%02d.json", i)), []byte(`{"feature":true}`), 0644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "app.py"), []byte("def health():\n    return 'ok'\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("FIXTURE_ONLY=yes\n"), 0644); err != nil {
		t.Fatal(err)
	}
	mini := filepath.Join(root, "srv", "mini-web")
	if err := os.MkdirAll(mini, 0755); err != nil {
		t.Fatal(err)
	}
	for file, contents := range map[string]string{"settings.json": `{"feature":true}`, "app.py": "value = 1\n"} {
		if err := os.WriteFile(filepath.Join(mini, file), []byte(contents), 0644); err != nil {
			t.Fatal(err)
		}
	}
	a.sensorRoot = root
	a.inventoryState = "ready"
	a.inventory = candidateSnapshot(time.Now().UTC(), []inventory.Asset{{
		ID: "guided-example-web", Protocol: "tcp", Address: "127.0.0.1", Port: 18081, Namespace: "host",
		Processes: []inventory.Process{{PID: 123, Executable: "/usr/bin/python3", WorkingDirectory: "/srv/example-web", HostExecutable: true, DependencyState: "complete", ExecutionScope: &inventory.ExecutionScope{Kind: "host", ID: "fixture-host"}}},
	}, {
		ID: "guided-mini-web", Protocol: "tcp", Address: "127.0.0.1", Port: 18082, Namespace: "host",
		Processes: []inventory.Process{{PID: 124, Executable: "/usr/bin/python3", WorkingDirectory: "/srv/mini-web", HostExecutable: true, DependencyState: "complete", ExecutionScope: &inventory.ExecutionScope{Kind: "host", ID: "fixture-host"}}},
	}}...)
	a.inventory.Fingerprint = "guided-browser-fixture"
	jobID := "aabbccddeeff00112233445566778899"
	plan, err := json.Marshal(RepairPlan{
		Title: "浏览器夹具：部分文件恢复", Workspace: "/srv/example-web",
		BackupPaths:      []string{"/srv/example-web/settings-00.json", "/srv/example-web/settings-01.json", "/srv/example-web/app.py"},
		RollbackBoundary: "仅展示隔离夹具回执；不是原生执行证明",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = a.writeRepair(repairRequest{ID: jobID, Operation: "execute", Created: time.Now().UTC(), PlanJSON: string(plan)}); err != nil {
		t.Fatal(err)
	}
	job := filepath.Join(a.repairStatusDir(), "jobs", jobID)
	if err = os.MkdirAll(job, 0700); err != nil {
		t.Fatal(err)
	}
	receipt, err := json.Marshal(map[string]any{
		"state": "failed", "verified": false, "backup_verified": true, "backup_id": jobID,
		"error": "隔离浏览器夹具：验证失败后仅部分文件恢复", "recovery_partial": true,
		"recovery_files": []map[string]string{
			{"path": "/srv/example-web/settings-00.json", "state": "restored"},
			{"path": "/srv/example-web/app.py", "state": "already_original"},
			{"path": "/srv/example-web/settings-01.json", "state": "not_restored", "error": "文件已被外部修改，未覆盖"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(job, "receipt.json"), receipt, 0600); err != nil {
		t.Fatal(err)
	}
}

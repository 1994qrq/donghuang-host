package hostagent

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestWindowOperationCoversOnlyLocalChanges(t *testing.T) {
	now := time.Now().UTC()
	s := SensorState{Maintenance: &MaintenanceWindow{Started: now, Until: now.Add(30 * time.Minute)}}
	inside := now.Add(time.Minute)
	for _, kind := range []string{"persistence_new", "persistence_changed", "persistence_removed", "suspicious_process", "temporary_script"} {
		if windowOperation(s, kind, "/etc/systemd/system/app.service", inside) == "" {
			t.Fatal("window must cover", kind)
		}
	}
	for _, kind := range []string{"web_shell", "web_script_write", "ssh_success_after_failures", "ssh_bruteforce", "web_probe", "web_egress"} {
		if windowOperation(s, kind, "/usr/bin/dash", inside) != "" {
			t.Fatal("window must never cover", kind)
		}
	}
	if windowOperation(s, "persistence_changed", "/home/a/.ssh/authorized_keys", inside) != "" {
		t.Fatal("the SSH key list is never covered")
	}
	if windowOperation(s, "persistence_new", "/etc/cron.d/x", now.Add(31*time.Minute)) != "" || windowOperation(s, "persistence_new", "/etc/cron.d/x", now.Add(-time.Second)) != "" {
		t.Fatal("changes outside the window are not covered")
	}
	if windowOperation(SensorState{}, "persistence_new", "/etc/cron.d/x", inside) != "" {
		t.Fatal("no window, no cover")
	}
}

func TestMaintenanceWindowFilesHostChangesButStillRaisesKeyChanges(t *testing.T) {
	root := t.TempDir()
	for _, dir := range []string{"etc/systemd/system", "etc/cron.d", "root/.ssh", "proc"} {
		if err := os.MkdirAll(filepath.Join(root, filepath.FromSlash(dir)), 0700); err != nil {
			t.Fatal(err)
		}
	}
	a, err := New(DefaultConfig(), t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := a.ScanBehavior(root, now); err != nil {
		t.Fatal(err)
	}
	a.mu.Lock()
	a.state.Sensors.Initialized = true
	revision := a.revision
	a.mu.Unlock()
	if _, err := a.SetMaintenanceWindow(context.Background(), &MaintenanceWindowRequest{Minutes: 2}, revision); err == nil {
		t.Fatal("a window shorter than five minutes must be refused")
	}
	receipt, err := a.SetMaintenanceWindow(context.Background(), &MaintenanceWindowRequest{Minutes: 30, Reason: "升级应用"}, revision)
	if err != nil || receipt.Kind != "maintenance_window" || receipt.Expires.IsZero() {
		t.Fatal(err, receipt)
	}
	if _, err := a.SetMaintenanceWindow(context.Background(), &MaintenanceWindowRequest{Minutes: 30}, revision); err == nil {
		t.Fatal("a stale revision must be refused")
	}
	_ = os.WriteFile(filepath.Join(root, "etc/systemd/system/app.service"), []byte("[Service]\nExecStart=/opt/app\n"), 0600)
	_ = os.WriteFile(filepath.Join(root, "root/.ssh/authorized_keys"), []byte("ssh-ed25519 AAAAfixture someone\n"), 0600)
	if err := a.ScanBehavior(root, now.Add(2*time.Second)); err != nil {
		t.Fatal(err)
	}
	// Persistence events wait briefly for their writer; the next scan files them.
	if err := a.ScanBehavior(root, now.Add(7*time.Second)); err != nil {
		t.Fatal(err)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	kinds := map[string]string{}
	for _, alert := range a.state.Alerts {
		kinds[alert.Kind] = alert.Severity
	}
	if kinds["maintenance_change"] != "info" {
		t.Fatalf("the unit added during the window must be filed as maintenance: %+v", a.state.Alerts)
	}
	if kinds["persistence_new"] != "high" {
		t.Fatalf("an SSH key change during the window must still be raised: %+v", a.state.Alerts)
	}
	if a.maintenanceLocked(time.Now().UTC()) == nil || a.maintenanceLocked(time.Now().UTC().Add(31*time.Minute)) != nil {
		t.Fatal("the window must report itself until it expires")
	}
	inbox := a.inboxLocked(time.Now().UTC())
	if len(inbox) != 1 || inbox[0].Kind != "ssh_keys" {
		t.Fatalf("only the key change needs the owner: %+v", inbox)
	}
}

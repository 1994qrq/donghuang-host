package hostagent

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"donghuang/internal/inventory"
)

func TestBaotaAndRHELWebConfigurationIsObserved(t *testing.T) {
	root := t.TempDir()
	for name, value := range map[string]string{
		"www/server/panel/vhost/nginx/shop.conf": "server {\n server_name shop.example.com;\n autoindex on;\n}\n",
		"etc/httpd/conf.d/other.conf":            "ServerName apache.example.com\nOptions +Indexes\n",
	} {
		p := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(value), 0644); err != nil {
			t.Fatal(err)
		}
	}
	facts := postureFacts{}
	readWebConfig(root, &facts)
	if !stringIn(facts.webHosts, "shop.example.com") || !stringIn(facts.webHosts, "apache.example.com") || len(facts.listings) != 2 {
		t.Fatalf("site evidence not collected: hosts=%v listings=%v", facts.webHosts, facts.listings)
	}
}

func TestBaotaOpenedLogMapsToObservedAsset(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("/proc fd symlink paths require native Linux semantics")
	}
	root := t.TempDir()
	fd := filepath.Join(root, "proc", "42", "fd")
	info := filepath.Join(root, "proc", "42", "fdinfo")
	for _, p := range []string{fd, info} {
		if err := os.MkdirAll(p, 0755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("/www/wwwlogs/shop.log", filepath.Join(fd, "6")); err != nil {
		t.Skipf("symlink fixture unavailable: %v", err)
	}
	if err := os.WriteFile(filepath.Join(info, "6"), []byte("flags:\t0100002\n"), 0644); err != nil {
		t.Fatal(err)
	}
	snapshot := inventory.Snapshot{Assets: []inventory.Asset{{ID: "nginx-http", ObservedType: "unknown", Processes: []inventory.Process{{PID: 42, Executable: "/www/server/nginx/sbin/nginx"}}}}}
	logs := discoverLogs(root, snapshot, nil)
	if len(logs) != 1 || logs[0].Path != "/www/wwwlogs/shop.log" || len(logs[0].Assets) != 1 || logs[0].Assets[0] != "nginx-http" || logs[0].Error != "" {
		t.Fatalf("opened Baota log not associated with listener: %+v", logs)
	}
	if snapshot.Assets[0].ObservedType != "unknown" || len(snapshot.Assets[0].Packages) != 0 {
		t.Fatal("log discovery must not grant a verified package identity")
	}
}

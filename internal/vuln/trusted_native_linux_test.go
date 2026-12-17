//go:build linux

package vuln

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"

	"donghuang/internal/inventory"
)

// Opt-in isolated integration: a disposable loopback app, real /proc and npm
// metadata, public OSV responses and the production matching/finalization path.
// No exploit payload, running agent reconfiguration, or firewall operation.
func TestTrustedNativeDependencyLifecycle(t *testing.T) {
	output := os.Getenv("DONGHUANG_NATIVE_RETEST_EVIDENCE")
	if output == "" {
		t.Skip("isolated native integration not requested")
	}
	if os.Geteuid() != 0 {
		t.Fatal("complete /proc collection requires root in the isolated VM")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "package.json"), []byte(`{"name":"donghuang-native-retest-control","version":"1.0.0","private":true}`), 0600); err != nil {
		t.Fatal(err)
	}
	install := func(version string) {
		cmd := exec.CommandContext(ctx, "npm", "install", "--ignore-scripts", "--no-audit", "--no-fund", "--save-exact", "minimist@"+version)
		cmd.Dir = root
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("isolated package setup failed: %v %s", err, out)
		}
	}
	install("1.2.0")
	script := `const http=require('http');const v=require('minimist/package.json').version;require('minimist')([]);const s=http.createServer((q,r)=>r.end('control-ok:'+v));s.listen(Number(process.argv[2]||0),'127.0.0.1',()=>console.log(JSON.stringify({port:s.address().port})));setInterval(()=>{},1000);process.on('SIGUSR2',()=>s.close());`
	if err := os.WriteFile(filepath.Join(root, "control.js"), []byte(script), 0600); err != nil {
		t.Fatal(err)
	}
	var app *exec.Cmd
	port := 0
	stop := func() {
		if app != nil {
			_ = app.Process.Kill()
			_ = app.Wait()
			app = nil
		}
	}
	defer stop()
	start := func() {
		app = exec.CommandContext(ctx, "node", "control.js", strconv.Itoa(port))
		app.Dir = root
		stdout, err := app.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err = app.Start(); err != nil {
			t.Fatal(err)
		}
		line := bufio.NewScanner(stdout)
		if !line.Scan() {
			t.Fatal("control app did not report listening", line.Err())
		}
		var ready struct {
			Port int `json:"port"`
		}
		if json.Unmarshal(line.Bytes(), &ready) != nil || ready.Port == 0 {
			t.Fatal("invalid control port")
		}
		port = ready.Port
	}
	health := func(expected string) {
		client := http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: 3 * time.Second}
		resp, err := client.Get(fmt.Sprintf("http://127.0.0.1:%d/", port))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		if string(body) != "control-ok:"+expected {
			t.Fatalf("business control changed: %s", body)
		}
	}
	start()
	health("1.2.0")
	engine := New(filepath.Join(root, "feeds"))
	doh := os.Getenv("DONGHUANG_NATIVE_RETEST_DOH") == "1"
	if doh {
		engine.Fetcher.Client.CloseIdleConnections()
		engine.Fetcher.Client = NewFeedClient(true)
	}
	defer engine.Close()
	previous := Empty()
	records := []map[string]any{}
	scan := func(stage string) Snapshot {
		collected, err := inventory.Scan(ctx, "/")
		if err != nil {
			t.Fatal(err)
		}
		selected := []inventory.Asset{}
		for _, asset := range collected.Assets {
			if asset.Protocol == "tcp" && int(asset.Port) == port && asset.Address == "127.0.0.1" {
				selected = append(selected, asset)
			}
		}
		if len(selected) != 1 {
			t.Fatalf("native collector lost control app: %d", len(selected))
		}
		collected.Assets = selected // explicit integration scope: this disposable app
		findings, sources, _, warnings := engine.Fetcher.OSV(ctx, collected, previous.Findings)
		out := Snapshot{Version: 1, State: "running", Started: time.Now().UTC(), InventoryTime: collected.CollectedAt, Findings: findings, Sources: sources, Warnings: warnings, AssetEvidence: map[string]string{selected[0].ID: inventory.EvidenceHash(selected[0])}}
		finish(&out, previous, collected)
		records = append(records, map[string]any{"stage": stage, "snapshot": out, "collection_status": collected.CollectionStatus, "collector_warnings": collected.Warnings, "control_asset": selected[0]})
		b, _ := json.MarshalIndent(map[string]any{"scope": "isolated loopback native collector + production OSV/finalization; no model, exploit or firewall; not full-host coverage acceptance", "explicit_lab_doh": doh, "stages": records}, "", "  ")
		if err = os.WriteFile(output, b, 0600); err != nil {
			t.Fatal(err)
		}
		previous = out
		return out
	}
	before := scan("installed_1.2.0")
	ids := map[string]bool{}
	for _, f := range before.Findings {
		if f.Component == "minimist" && f.Status == "affected" {
			ids[f.ID] = true
		}
	}
	if len(ids) == 0 {
		t.Fatal("real OSV did not confirm affected baseline", before.Warnings)
	}
	install("1.2.8")
	health("1.2.0")
	stale := scan("disk_updated_process_unchanged")
	for id := range ids {
		found := false
		for _, f := range stale.Findings {
			if f.ID == id {
				found = true
				if f.Status == "not_affected" || !f.RuntimeStale {
					t.Fatal("live old process certified fixed", f)
				}
			}
		}
		if !found {
			t.Fatal("original issue vanished", id)
		}
	}
	oldApp := app
	defer func() { _ = oldApp.Process.Kill(); _ = oldApp.Wait() }()
	if err := oldApp.Process.Signal(syscall.SIGUSR2); err != nil {
		t.Fatal(err)
	}
	app = nil
	// Wait for the old process to release the socket, while it stays alive.
	deadline := time.Now().Add(3 * time.Second)
	for {
		client := http.Client{Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}, Timeout: 100 * time.Millisecond}
		response, err := client.Get(fmt.Sprintf("http://127.0.0.1:%d/", port))
		if err != nil {
			break
		}
		response.Body.Close()
		if time.Now().After(deadline) {
			t.Fatal("old process failed to release socket")
		}
		time.Sleep(20 * time.Millisecond)
	}
	start()
	health("1.2.8")
	for round := 0; round < 2; round++ {
		lingering := scan(fmt.Sprintf("replacement_healthy_old_process_without_listener_%d", round+1))
		for id := range ids {
			found := false
			for _, f := range lingering.Findings {
				if f.ID == id {
					found = true
					if f.Status == "not_affected" || len(f.PendingRuntimeProcesses) == 0 {
						t.Fatal("non-listening old process forgotten", f)
					}
				}
			}
			if !found {
				t.Fatal("old issue vanished", id)
			}
		}
	}
	if err := oldApp.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = oldApp.Wait()
	health("1.2.8")
	after := scan("restarted_and_business_control_ok")
	for id := range ids {
		found := false
		for _, f := range after.Findings {
			if f.ID == id {
				found = true
				if f.Status != "not_affected" || len(f.CoverageIDs) == 0 {
					t.Fatal("fresh fixed process not verified", f, after.Warnings)
				}
			}
		}
		if !found {
			t.Fatal("explicit original-CVE exclusion absent", id)
		}
	}
}

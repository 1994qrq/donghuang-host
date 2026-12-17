//go:build linux

package vuln

import (
	"context"
	"crypto/sha256"
	"donghuang/internal/intelligence"
	"donghuang/internal/inventory"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Explicit opt-in, isolated lab only. This executes checksum-pinned fixtures
// built from official historical sources, never discovered host executables.
// The product receives no manually constructed vulnerability findings.
func TestNativePHPRuntimeUpgradeLifecycle(t *testing.T) {
	if os.Getenv("DONGHUANG_TEST_PHP_LIFECYCLE") != "1" {
		t.Skip("requires disposable Alinux lab and official PHP fixtures")
	}
	host, err := os.Hostname()
	if err != nil || host != "donghuang-alinux3-lab" || os.Geteuid() != 0 {
		t.Fatal("wrong lifecycle lab or privileges")
	}
	output := os.Getenv("DONGHUANG_PHP_LIFECYCLE_OUTPUT")
	if !strings.HasPrefix(output, "/home/devuser/dh-m2-runtime/lifecycle-") || filepath.Clean(output) != output {
		t.Fatal("dedicated evidence path required")
	}
	if err := os.Mkdir(output, 0700); err != nil {
		t.Fatal("preserve previous evidence", err)
	}
	const prefix = "/opt/dh-m2-runtime/current"
	if _, err := os.Lstat(prefix); !os.IsNotExist(err) {
		t.Fatal("refuse to overwrite an existing fixture installation", err)
	}
	for _, dir := range []string{"bin", "include/php/main"} {
		if err := os.MkdirAll(filepath.Join(prefix, dir), 0755); err != nil {
			t.Fatal(err)
		}
	}
	hashes := map[string]string{"8.2.28": "9c6c735dd0bb44b80d8153f45232ecc7307ae3bc99cb8a332b4b4cbd1e79e573", "8.2.29": "295a13940b4ff13ac5eb74d3834cda1c7cc177c26084924206c8233446e0d925"}
	install := func(version string) {
		t.Helper()
		source := filepath.Join("/home/devuser/dh-m2-runtime", "stage-"+version, "opt/dh-m2-runtime/current")
		for _, rel := range []string{"bin/php", "bin/php-config", "include/php/main/php_version.h"} {
			data, err := os.ReadFile(filepath.Join(source, rel))
			if err != nil {
				t.Fatal(err)
			}
			if rel == "bin/php" {
				sum := sha256.Sum256(data)
				if hex.EncodeToString(sum[:]) != hashes[version] {
					t.Fatal("fixture checksum mismatch")
				}
			}
			mode := os.FileMode(0644)
			if rel == "bin/php" {
				mode = 0755
			}
			tmp := filepath.Join(prefix, rel+".new")
			if err := os.WriteFile(tmp, data, mode); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(tmp, filepath.Join(prefix, rel)); err != nil {
				t.Fatal(err)
			}
		}
	}
	start := func(version string) *exec.Cmd {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(prefix, "bin/php"))
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(data)
		if hex.EncodeToString(sum[:]) != hashes[version] {
			t.Fatal("refuse unknown executable")
		}
		cmd := exec.Command(filepath.Join(prefix, "bin/php"), "-n", "-r", "sleep(1800);")
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if cmd.ProcessState == nil {
				cmd.Process.Kill()
				cmd.Wait()
			}
		})
		// Wait for exec rather than assuming a fixed scheduling delay.
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			target, _ := os.Readlink(filepath.Join("/proc", itoaNative(cmd.Process.Pid), "exe"))
			if target == filepath.Join(prefix, "bin/php") {
				return cmd
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatal("fixture did not enter the expected executable")
		return nil
	}
	write := func(name string, value any) {
		t.Helper()
		b, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(output, name), b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Minute)
	defer cancel()
	engine := New(filepath.Join(output, "engine"))
	defer engine.Close()
	options := Options{Enabled: true, Online: true, IntervalMinutes: 360, FeedDoHFallback: os.Getenv("DONGHUANG_TEST_FEED_DOH") == "1"}
	previous := Empty()
	subject := ""
	selected := map[string]bool{}
	scan := func(stage string) Snapshot {
		t.Helper()
		started := time.Now().UTC()
		s, err := inventory.Scan(ctx, "/")
		if err != nil {
			t.Fatal(stage, err)
		}
		write(stage+"-inventory.private.json", s)
		for _, c := range s.RuntimeComponents {
			if c.Executable == filepath.Join(prefix, "bin/php") {
				if subject == "" {
					subject = c.SubjectKey
				}
				if subject == "" || c.SubjectKey != subject {
					t.Fatal("installation identity changed during upgrade", c)
				}
			}
		}
		result := engine.Scan(ctx, s, previous, options, intelligence.Provider{}, false, nil, func(step string) { t.Log(stage, step) })
		file, err := os.OpenFile(filepath.Join(output, stage+"-scan.private.json"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			t.Fatal(err)
		}
		err = WriteSnapshot(file, result)
		closeErr := file.Close()
		if err != nil || closeErr != nil {
			t.Fatal(err, closeErr)
		}
		rows := []map[string]any{}
		for _, f := range result.Findings {
			if f.RuntimeSubjectKey == subject {
				rows = append(rows, map[string]any{"id": f.ID, "cve": f.Vulnerability, "version": f.Installed, "fixed": f.Fixed, "status": f.Status, "reason_code": f.ReasonCode, "coverage_ids": f.CoverageIDs, "pending_instances": len(f.PendingRuntimeProcesses)})
				if stage == "01-old-running" && f.Status == "suspected" && f.Fixed == "8.2.29" {
					selected[f.Vulnerability] = true
				}
			}
		}
		write(stage+"-summary.json", map[string]any{"stage": stage, "started_at": started, "completed_at": time.Now().UTC(), "subject": subject, "inventory_state": s.Status, "collection_status": s.CollectionStatus, "scan_state": result.State, "feed_doh_fallback": options.FeedDoHFallback, "findings": rows, "sources": result.Sources})
		previous = result
		return result
	}
	install("8.2.28")
	old := start("8.2.28")
	scan("01-old-running")
	if len(selected) == 0 {
		t.Fatal("real NVD did not yield a deterministic 8.2.29 fix candidate; original evidence retained")
	}
	check := func(stage string, result Snapshot, want string) {
		t.Helper()
		found := map[string]bool{}
		for _, f := range result.Findings {
			if f.RuntimeSubjectKey == subject && selected[f.Vulnerability] {
				found[f.Vulnerability] = true
				if f.Status != want {
					t.Fatalf("%s %s got %s (%s), want %s", stage, f.Vulnerability, f.Status, f.ReasonCode, want)
				}
			}
		}
		if len(found) != len(selected) {
			t.Fatal(stage, "original candidate disappeared")
		}
	}
	install("8.2.29")
	check("disk replacement", scan("02-upgraded-old-alive"), "unknown")
	start("8.2.29")
	check("coexistence", scan("03-old-and-new"), "unknown")
	if err := old.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = old.Wait()
	check("restart complete", scan("04-old-exited"), "not_affected")
	write("result.json", map[string]any{"passed": true, "completed_at": time.Now().UTC(), "verified_cves": selected, "scope": "actual inventory and Engine.Scan with real NVD; no exploitation, no AI, no business availability claim"})
}

func itoaNative(pid int) string {
	// Keep process invocation arguments separate from shell command strings.
	return fmt.Sprint(pid)
}

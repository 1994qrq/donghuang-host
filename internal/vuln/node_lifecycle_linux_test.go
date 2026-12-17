//go:build linux

package vuln

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"donghuang/internal/intelligence"
	"donghuang/internal/inventory"
)

// Real product collector + Engine.Scan + live official sources. No finding or
// vulnerability state is injected. The fixture only sleeps without listeners.
func TestNativeNodeRuntimeUpgradeLifecycle(t *testing.T) {
	if os.Getenv("DONGHUANG_TEST_NODE_LIFECYCLE") != "1" {
		t.Skip("prepared isolated lab only")
	}
	host, e := os.Hostname()
	if e != nil || host != "donghuang-alinux3-lab" || os.Geteuid() != 0 {
		t.Fatal("wrong lifecycle host or privileges")
	}
	output := os.Getenv("DONGHUANG_NODE_LIFECYCLE_OUTPUT")
	if !strings.HasPrefix(output, "/home/devuser/dh-m2c/node-lifecycle-") || filepath.Clean(output) != output {
		t.Fatal("dedicated evidence path required")
	}
	if e = os.Mkdir(output, 0700); e != nil {
		t.Fatal("preserve previous evidence", e)
	}
	prefix := filepath.Join(output, "installation")
	for _, dir := range []string{"bin", "include/node"} {
		if e = os.MkdirAll(filepath.Join(prefix, dir), 0755); e != nil {
			t.Fatal(e)
		}
	}
	hashes := map[string]string{"22.15.0": "c43f3f73f6917481d2364daf7b7bf8c4fc4a7643580b4626f13f003131ec8716", "22.16.0": "8142d37c6f2f372ef040419e7a111a6baf17df89f8078d02447d6c639ae20c1d"}
	install := func(version string) {
		t.Helper()
		for _, rel := range []string{"bin/node", "include/node/node_version.h"} {
			in, e := os.Open(filepath.Join("/home/devuser/dh-m2c/stage-node-"+version, rel))
			if e != nil {
				t.Fatal(e)
			}
			mode := os.FileMode(0644)
			if rel == "bin/node" {
				mode = 0755
			}
			tmp := filepath.Join(prefix, rel+".new")
			out, e := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
			if e != nil {
				in.Close()
				t.Fatal(e)
			}
			h := sha256.New()
			_, e = io.CopyBuffer(io.MultiWriter(out, h), in, make([]byte, 64<<10))
			in.Close()
			syncErr := out.Sync()
			out.Close()
			if e != nil || syncErr != nil {
				t.Fatal(e, syncErr)
			}
			if rel == "bin/node" && hex.EncodeToString(h.Sum(nil)) != hashes[version] {
				t.Fatal("fixture checksum mismatch")
			}
			if e = os.Rename(tmp, filepath.Join(prefix, rel)); e != nil {
				t.Fatal(e)
			}
		}
	}
	start := func() *exec.Cmd {
		t.Helper()
		cmd := exec.Command(filepath.Join(prefix, "bin/node"), "-e", "console.log('ready'); setInterval(()=>{},1000)")
		cmd.Stderr = os.Stderr
		pipe, e := cmd.StdoutPipe()
		if e != nil {
			t.Fatal(e)
		}
		if e = cmd.Start(); e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() {
			if cmd.ProcessState == nil {
				cmd.Process.Kill()
				cmd.Wait()
			}
		})
		ready := make(chan string, 1)
		go func() {
			s := bufio.NewScanner(pipe)
			if s.Scan() {
				ready <- s.Text()
			} else {
				ready <- ""
			}
		}()
		select {
		case line := <-ready:
			if line != "ready" {
				t.Fatal("fixture startup failed")
			}
		case <-time.After(10 * time.Second):
			t.Fatal("fixture startup timeout")
		}
		return cmd
	}
	collector := &inventory.Collector{}
	engine := New(filepath.Join(output, "engine"))
	defer engine.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Minute)
	defer cancel()
	previous := Empty()
	subject := ""
	selected := map[string]bool{}
	last := time.Time{}
	scan := func(stage string) Snapshot {
		t.Helper()
		if delay := time.Until(last.Add(16 * time.Second)); delay > 0 {
			time.Sleep(delay)
		}
		s, e := collector.Scan(ctx, "/")
		if e != nil {
			t.Fatal(e)
		}
		last = s.CollectedAt
		out := engine.Scan(ctx, s, previous, Options{Enabled: true, Online: true, FeedDoHFallback: os.Getenv("DONGHUANG_TEST_FEED_DOH") == "1"}, intelligence.Provider{}, false, nil, func(message string) { t.Log(stage, message) })
		// Raw native snapshots are private lab artifacts for exact API/UI replay,
		// never repository evidence. Published evidence uses the scoped file below.
		for name, value := range map[string]any{stage + "-private-inventory.json": s, stage + "-private-vulnerabilities.json": out} {
			data, writeErr := json.Marshal(value)
			if writeErr != nil {
				t.Fatal(writeErr)
			}
			if writeErr = os.WriteFile(filepath.Join(output, name), data, 0600); writeErr != nil {
				t.Fatal(writeErr)
			}
		}
		runtime := []inventory.RuntimeComponent{}
		findings := []Finding{}
		for _, c := range s.RuntimeComponents {
			if c.Component == "nodejs" && c.Executable == filepath.Join(prefix, "bin/node") {
				runtime = append(runtime, c)
				if subject == "" {
					subject = c.SubjectKey
				}
				if c.SubjectKey != subject {
					t.Fatal("installation identity drift")
				}
			}
		}
		if len(runtime) != 1 {
			t.Fatal("runtime missing or split", runtime)
		}
		for _, f := range out.Findings {
			if f.RuntimeSubjectKey == subject {
				findings = append(findings, f)
			}
		}
		b, e := json.MarshalIndent(map[string]any{"stage": stage, "inventory_time": s.CollectedAt, "collection_status": s.CollectionStatus, "runtime_collection": s.RuntimeCollection, "runtime": runtime, "findings": findings, "sources": out.Sources}, "", "  ")
		if e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(filepath.Join(output, stage+".json"), b, 0600); e != nil {
			t.Fatal(e)
		}
		t.Logf("stage=%s version_builds=%v state=%s gaps=%v member_findings=%d bytes=%d", stage, runtime[0].Builds, runtime[0].State, runtime[0].Gaps, len(findings), s.RuntimeCollection.BytesRead)
		previous = out
		return out
	}
	install("22.15.0")
	time.Sleep(3 * time.Second)
	old := start()
	before := scan("01-before")
	for _, f := range before.Findings {
		if f.RuntimeSubjectKey == subject && f.Status == "suspected" && f.Fixed != "" && CompareDeb(f.Fixed, "22.16.0") <= 0 {
			selected[f.Vulnerability] = true
		}
	}
	if len(selected) == 0 {
		t.Fatal("no actual official vulnerability matched the fixture; do not substitute a synthetic finding")
	}
	check := func(out Snapshot, want string) {
		t.Helper()
		seen := map[string]bool{}
		for _, f := range out.Findings {
			if f.RuntimeSubjectKey == subject && selected[f.Vulnerability] {
				seen[f.Vulnerability] = true
				if f.Status != want {
					t.Fatalf("expected %s: %+v", want, f)
				}
			}
		}
		if len(seen) != len(selected) {
			t.Fatal("historical risks vanished", seen, selected)
		}
	}
	install("22.16.0")
	time.Sleep(3 * time.Second)
	check(scan("02-disk-upgraded-old-alive"), "unknown")
	_ = start()
	check(scan("03-coexist"), "unknown")
	old.Process.Kill()
	old.Wait()
	check(scan("04-old-exited"), "not_affected")
	b, _ := json.MarshalIndent(map[string]any{"passed": true, "selected_real_cves": selected, "path": "Collector.Scan + Engine.Scan; actual official sources; no model; no network exploitation"}, "", "  ")
	if e = os.WriteFile(filepath.Join(output, "summary.json"), b, 0600); e != nil {
		t.Fatal(e)
	}
}

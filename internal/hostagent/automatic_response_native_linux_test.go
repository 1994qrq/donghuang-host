//go:build linux

package hostagent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// TestAutomaticResponseNativeNFT exercises the actual agent-to-kernel path.
// Run ONLY in a disposable network namespace; it never creates traffic or
// alters host networking. Ordinary test runs do not opt into privileged work.
func TestAutomaticResponseNativeNFT(t *testing.T) {
	if os.Getenv("DONGHUANG_NATIVE_AUTOBLOCK") != "1" {
		t.Skip("opt-in native nftables test; use sudo unshare --net with DONGHUANG_NATIVE_AUTOBLOCK=1")
	}
	if os.Geteuid() != 0 {
		t.Fatal("native automatic-response test requires root in a disposable network namespace")
	}
	selfNS, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	initNS, err := os.Readlink("/proc/1/ns/net")
	if err != nil || selfNS == initNS {
		t.Fatalf("refusing host network namespace: namespace separation unverified (%v)", err)
	}
	nft, err := exec.LookPath("nft")
	if err != nil {
		t.Fatal("DONGHUANG_NATIVE_AUTOBLOCK=1 requires nftables; missing tools cannot count as a pass")
	}
	ip, err := exec.LookPath("ip")
	if err != nil {
		t.Fatal("DONGHUANG_NATIVE_AUTOBLOCK=1 requires iproute2")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	links, err := exec.CommandContext(ctx, ip, "-j", "link", "show").Output()
	if err != nil {
		t.Fatal(err)
	}
	var interfaces []struct {
		Name string `json:"ifname"`
	}
	if err := json.Unmarshal(links, &interfaces); err != nil {
		t.Fatal(err)
	}
	if len(interfaces) != 1 || interfaces[0].Name != "lo" {
		t.Fatal("test namespace is not empty: refusing networking connected to other machines")
	}
	config := DefaultConfig()
	config.Mode, config.AutoBlockWeb, config.BlockSeconds = "enforce", true, 60
	config.ManagementAllowlist = []string{"198.51.100.1/32"}
	if err := config.Validate(); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	configPath := filepath.Join(dir, "host.json")
	if err := SaveConfig(configPath, config); err != nil {
		t.Fatal(err)
	}
	a, err := NewWithConfig(config, filepath.Join(dir, "state"), false, configPath)
	if err != nil {
		t.Fatal(err)
	}
	runner := NFTRunner{Path: nft}
	if err := a.InitNetwork(ctx, runner); err != nil {
		t.Fatalf("actual nftables setup failed: %v", err)
	}
	t.Cleanup(func() {
		a.StopReadModels()
		cleanup, finish := context.WithTimeout(context.Background(), 5*time.Second)
		defer finish()
		if err := a.firewall.Remove(cleanup); err != nil {
			t.Errorf("isolated owned-table cleanup failed: %v", err)
		}
	})
	a.mu.Lock()
	a.state.Sensors.LearningUntil = time.Now().Add(5 * time.Minute)
	a.mu.Unlock()
	readState := func() State {
		a.mu.Lock()
		defer a.mu.Unlock()
		return a.stateCopyLocked(a.effectiveCursorLocked())
	}
	sshSource, webSource := "203.0.113.71", "203.0.113.72"
	sshFailures := func(source string, sequence int) {
		t.Helper()
		for i := 0; i < config.FailureThreshold; i++ {
			at := time.Now().UTC()
			line := journalLine(sequence+i, at, fmt.Sprintf("Failed password for invalid user admin from %s port 50231 ssh2", source), nil)
			if err := a.Process(ctx, line, at); err != nil {
				t.Fatal(err)
			}
		}
	}
	sshFailures(sshSource, 1)
	webAt := time.Now().UTC()
	automaticTestWebBatch(t, a, webSource, webAt, webAt, 1)
	sshFailures("198.51.100.1", 50)
	first := readState()
	firstSSH, firstWeb := first.Blocks[sshSource], first.Blocks[webSource]
	if !firstSSH.After(time.Now()) || !firstWeb.After(time.Now()) {
		t.Fatal("fresh SSH/Web evidence during learning did not produce response receipts")
	}
	readMembers := func() map[string]bool {
		t.Helper()
		b, err := runner.Run(ctx, []string{"-j", "list", "set", "inet", nftTable, "blocked_v4"}, "")
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			NFTables []struct {
				Set *struct {
					Elem []json.RawMessage `json:"elem"`
				} `json:"set"`
			} `json:"nftables"`
		}
		if err := json.Unmarshal(b, &doc); err != nil {
			t.Fatal(err)
		}
		members := map[string]bool{}
		for _, item := range doc.NFTables {
			if item.Set == nil {
				continue
			}
			for _, raw := range item.Set.Elem {
				var entry struct {
					Elem struct {
						Val string `json:"val"`
					} `json:"elem"`
				}
				if err := json.Unmarshal(raw, &entry); err == nil && entry.Elem.Val != "" {
					members[entry.Elem.Val] = true
					continue
				}
				var address string
				if err := json.Unmarshal(raw, &address); err != nil || address == "" {
					t.Fatalf("unsupported nft element encoding: %s", raw)
				}
				members[address] = true
			}
		}
		return members
	}
	members := readMembers()
	if !members[sshSource] || !members[webSource] || members["198.51.100.1"] {
		t.Fatalf("actual nft members do not match policy: %v", members)
	}
	for _, source := range []string{sshSource, webSource} {
		if present, err := a.firewall.hasSourceRestriction(ctx, source, "blocked"); err != nil || !present {
			t.Fatalf("product kernel-proof parser did not confirm real nft member: present=%v err=%v", present, err)
		}
	}
	t.Log("actual nftables contains SSH and Web automatic bans; management source excluded; learning active")
	// Do not shorten TTL, fake the clock, delete the elements or rebuild the
	// table. Observe one real 60-second kernel timeout for both sources.
	waitStart := time.Now()
	deadline := waitStart.Add(75 * time.Second)
	for {
		members = readMembers()
		// The product serializes integer-second nft timeouts, so the kernel can
		// expire a fraction of a second before the recorded wall-clock value.
		// Keep polling until both real expiry and the recorded boundary passed.
		if !members[sshSource] && !members[webSource] && !time.Now().Before(firstSSH) && !time.Now().Before(firstWeb) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("actual kernel timeout did not remove both 60-second bans within 75 seconds")
		}
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(3 * time.Second):
		}
	}
	t.Logf("actual nft timeout observed after %.1f seconds", time.Since(waitStart).Seconds())
	sshFailures(sshSource, 100)
	webAt = time.Now().UTC()
	automaticTestWebBatch(t, a, webSource, webAt, webAt, 2)
	members = readMembers()
	if !members[sshSource] || !members[webSource] || members["198.51.100.1"] {
		t.Fatalf("fresh post-expiry evidence did not restore both native bans: %v", members)
	}
	final := readState()
	for _, source := range []string{sshSource, webSource} {
		if !final.Blocks[source].After(time.Now().Add(100 * time.Second)) {
			t.Fatal("recurrence did not record a new doubled 120-second restriction")
		}
		found, preserved := 0, false
		for _, alert := range final.Alerts {
			if alert.Source == source && alert.Action == "blocked" && !alert.ActionReused {
				found++
				preserved = preserved || alert.Expires.Equal(firstSSH) || alert.Expires.Equal(firstWeb)
			}
		}
		if found != 2 || !preserved {
			t.Fatal("new execution must preserve the earlier automatic receipt")
		}
	}
	t.Log("fresh SSH and Web recurrence reached actual nftables; both original receipts retained; no external traffic generated")
}

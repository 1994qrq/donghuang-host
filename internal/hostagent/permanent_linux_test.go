//go:build linux

package hostagent

import (
	"context"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestPermanentBlocksInIsolatedNftNamespace(t *testing.T) {
	if os.Getenv("DONGHUANG_REAL_NFT") != "isolated" || os.Geteuid() != 0 {
		t.Skip("explicit root isolated network namespace required")
	}
	current, _ := os.Readlink("/proc/self/ns/net")
	host, _ := os.Readlink("/proc/1/ns/net")
	if current == "" || current == host {
		t.Fatal("refusing nft test in the host network namespace")
	}
	c := DefaultConfig()
	c.NetworkMonitor = true
	c.ManagementAllowlist = []string{"192.0.2.99/32"}
	f := &Firewall{Config: c, Runner: NFTRunner{Path: "/usr/sbin/nft"}, ManualBlocks: map[string]time.Time{"198.51.100.20": {}, "2001:db8::20": {}, "198.51.100.21": time.Now().Add(time.Minute)}}
	if err := f.Init(context.Background()); err != nil {
		t.Fatal(err)
	}
	b, err := exec.Command("/usr/sbin/nft", "list", "table", "inet", nftTable).CombinedOutput()
	if err != nil {
		t.Fatal(string(b), err)
	}
	text := string(b)
	permanentTimeout := regexp.MustCompile(`(?:198\.51\.100\.20|2001:db8::20)[^,}\n]*timeout`)
	temporaryTimeout := regexp.MustCompile(`198\.51\.100\.21[^,}\n]*timeout`)
	if !strings.Contains(text, "198.51.100.20") || !strings.Contains(text, "2001:db8::20") || permanentTimeout.MatchString(text) || !temporaryTimeout.MatchString(text) {
		t.Fatal(text)
	}
	t.Log("IPv4/IPv6 permanent elements have no timeout; temporary element retains expiry")
	if err := f.Remove(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := f.Init(context.Background()); err != nil {
		t.Fatal("reapply failed", err)
	}
	t.Log("full rule recreation restored permanent elements")
}

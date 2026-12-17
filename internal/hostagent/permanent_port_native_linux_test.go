//go:build linux

package hostagent

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"donghuang/internal/inventory"
)

// This proves actual nft rule installation/reconstruction/release and local
// namespace-to-namespace TCP connectivity, never a production change.
func TestPermanentPortPolicyNativeNFT(t *testing.T) {
	if os.Getenv("DONGHUANG_NATIVE_PORT_POLICY") != "1" {
		t.Skip("requires explicit isolated native port-policy verification")
	}
	if os.Geteuid() != 0 {
		t.Fatal("native port-policy verification requires root in a disposable network namespace")
	}
	self, selfErr := os.Readlink("/proc/self/ns/net")
	host, hostErr := os.Readlink("/proc/1/ns/net")
	if selfErr != nil || hostErr != nil || self == host {
		t.Fatal("refuse host network namespace")
	}
	nft, err := exec.LookPath("nft")
	if err != nil {
		t.Fatal("opted-in native verification requires nftables, cannot skip")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	runner := NFTRunner{Path: nft}
	config := DefaultConfig()
	config.ManagementAllowlist = []string{"192.0.2.99/32", "2001:db8::99/128"}
	dir := t.TempDir()
	configPath := filepath.Join(dir, "host.json")
	if err := SaveConfig(configPath, config); err != nil {
		t.Fatal(err)
	}
	a, err := NewWithConfig(config, filepath.Join(dir, "state"), false, configPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.InitNetwork(ctx, runner); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanup, done := context.WithTimeout(context.Background(), 5*time.Second)
		defer done()
		if err := a.firewall.Remove(cleanup); err != nil {
			t.Error(err)
		}
	})
	traffic := permanentPortDataPlane(t, ctx, 18091)
	traffic(false)
	a.inventory = inventory.Snapshot{CollectedAt: time.Now(), Assets: []inventory.Asset{
		{ID: "tcp-service", Namespace: "host", Protocol: "tcp", Port: 18091, BindScope: "all_interfaces"},
		{ID: "udp-service", Namespace: "host", Protocol: "udp", Port: 18092, BindScope: "all_interfaces"},
		{ID: "temporary-service", Namespace: "host", Protocol: "tcp", Port: 18093, BindScope: "all_interfaces"},
	}}
	request := ActionRequest{Kind: "restrict_port", AssetID: "tcp-service", Permanent: true, AllowedSources: []string{"10.0.0.0/8", "fc00::/7"}}
	first := lifecycleConfirm(t, a, request, runner)
	request.AssetID = "udp-service"
	second := lifecycleConfirm(t, a, request, runner)
	oldRelease := ActionRequest{Kind: "release_port", RestrictionID: first.RestrictionID}
	oldPreview := a.PreviewAction(oldRelease)
	third := lifecycleConfirm(t, a, ActionRequest{Kind: "restrict_port", AssetID: "temporary-service", TTL: 60, AllowedSources: request.AllowedSources}, runner)
	oldRelease.Confirmed, oldRelease.PreviewToken = true, oldPreview.PreviewToken
	if _, err := a.PerformAction(ctx, oldRelease, oldPreview.Revision, runner); err == nil {
		t.Fatal("stale configuration revision unexpectedly released permanent restriction")
	}
	read := func(args ...string) string {
		t.Helper()
		b, err := runner.Run(ctx, args, "")
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	verify := func() {
		t.Helper()
		for _, receipt := range []ActionReceipt{first, second} {
			text := read("list", "set", "inet", nftTable, "pr_"+receipt.RestrictionID)
			if strings.Contains(text, "timeout") || !strings.Contains(text, "elements = {") {
				t.Fatal("persistent kernel set is timed or empty", text)
			}
		}
		if !strings.Contains(read("list", "set", "inet", nftTable, "pr_"+third.RestrictionID), "timeout") {
			t.Fatal("finite policy lost kernel expiration")
		}
		rules := read("list", "table", "inet", nftTable)
		for _, match := range []string{"10.0.0.0/8", "fc00::/7", "192.0.2.99", "2001:db8::99", "iifname \"lo\" return", "tcp dport @pr_" + first.RestrictionID, "udp dport @pr_" + second.RestrictionID} {
			if !strings.Contains(rules, match) {
				t.Fatal("native IPv4/IPv6 policy or management protection missing", match)
			}
		}
	}
	verify()
	traffic(true)
	// A fresh Agent restores authoritative persisted policies even after its
	// isolated kernel table has been removed, as during startup reconstruction.
	restarted, err := NewWithConfig(config, filepath.Dir(a.path), false, configPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.firewall.Remove(ctx); err != nil {
		t.Fatal(err)
	}
	if err := restarted.InitNetwork(ctx, runner); err != nil {
		t.Fatal(err)
	}
	if len(restarted.activePortRestrictionsLocked(time.Now())) != 3 || !restarted.state.PortRestrictions[first.RestrictionID].Permanent || !restarted.state.PortRestrictions[third.RestrictionID].Expires.Equal(third.Expires) {
		t.Fatal("reconstruction dropped permanent or extended temporary lifetime")
	}
	verify()
	traffic(true)
	released := lifecycleConfirm(t, restarted, ActionRequest{Kind: "release_port", RestrictionID: first.RestrictionID}, runner)
	rules := read("list", "table", "inet", nftTable)
	if released.Status != "applied" || strings.Contains(rules, "pr_"+first.RestrictionID) || !strings.Contains(rules, "pr_"+second.RestrictionID) || !strings.Contains(rules, "pr_"+third.RestrictionID) {
		t.Fatal("scoped release removed wrong native policy")
	}
	if restarted.PreviewAction(ActionRequest{Kind: "release_port", RestrictionID: first.RestrictionID}).Allowed {
		t.Fatal("removed restriction still offers release")
	}
	traffic(false)
	t.Log("PASS: real namespace TCP traffic confirms private IPv4/IPv6 allowed, documentation-range sources blocked, management sources allowed, access restored after scoped release; permanent TCP/UDP kernel sets, reconstruction, finite expiry and stale CAS also verified; no external traffic")
}

// All traffic stays between an unshared server namespace and one child client
// namespace joined by a disposable veth pair. Neither has a default route.
func permanentPortDataPlane(t *testing.T, ctx context.Context, port int) func(bool) {
	t.Helper()
	tools := map[string]string{}
	for _, name := range []string{"ip", "unshare", "nsenter", "sleep", "python3"} {
		path, err := exec.LookPath(name)
		if err != nil {
			t.Fatal("native data-plane prerequisite missing", name)
		}
		tools[name] = path
	}
	run := func(path string, args ...string) []byte {
		t.Helper()
		commandCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		b, err := exec.CommandContext(commandCtx, path, args...).CombinedOutput()
		if err != nil {
			t.Fatalf("isolated network setup/probe failed: %s %v: %v\n%s", filepath.Base(path), args, err, b)
		}
		return b
	}
	var links []struct {
		Name string `json:"ifname"`
	}
	if err := json.Unmarshal(run(tools["ip"], "-j", "link", "show"), &links); err != nil || len(links) != 1 || links[0].Name != "lo" {
		t.Fatal("refusing data-plane setup in a namespace with non-test links")
	}
	client := exec.CommandContext(ctx, tools["unshare"], "--net", tools["sleep"], "120")
	if err := client.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = client.Process.Kill()
		_ = client.Wait()
	})
	pid := strconv.Itoa(client.Process.Pid)
	serverNS, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	ready := false
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); {
		if childNS, err := os.Readlink("/proc/" + pid + "/ns/net"); err == nil && childNS != serverNS {
			ready = true
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !ready {
		t.Fatal("child client did not enter a separate network namespace")
	}
	clientRun := func(path string, args ...string) []byte {
		return run(tools["nsenter"], append([]string{"--target", pid, "--net", path}, args...)...)
	}
	run(tools["ip"], "link", "add", "dhp-server", "type", "veth", "peer", "name", "dhp-client")
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = exec.CommandContext(cleanup, tools["ip"], "link", "delete", "dhp-server").Run()
	})
	run(tools["ip"], "link", "set", "dhp-client", "netns", pid)
	run(tools["ip"], "addr", "add", "10.77.52.1/24", "dev", "dhp-server")
	run(tools["ip"], "-6", "addr", "add", "fd77:52::1/64", "dev", "dhp-server", "nodad")
	run(tools["ip"], "link", "set", "dhp-server", "up")
	for _, prefix := range []string{"198.51.100.0/24", "192.0.2.0/24"} {
		run(tools["ip"], "route", "add", prefix, "dev", "dhp-server")
	}
	run(tools["ip"], "-6", "route", "add", "2001:db8::/64", "dev", "dhp-server")
	clientRun(tools["ip"], "link", "set", "lo", "up")
	clientRun(tools["ip"], "link", "set", "dhp-client", "up")
	for _, address := range []string{"10.77.52.2/24", "198.51.100.22/32", "192.0.2.99/32"} {
		clientRun(tools["ip"], "addr", "add", address, "dev", "dhp-client")
	}
	for _, address := range []string{"fd77:52::2/64", "2001:db8::22/128", "2001:db8::99/128"} {
		clientRun(tools["ip"], "-6", "addr", "add", address, "dev", "dhp-client", "nodad")
	}
	for _, network := range []string{"tcp4", "tcp6"} {
		address := "0.0.0.0"
		if network == "tcp6" {
			address = "::"
		}
		listener, err := net.Listen(network, net.JoinHostPort(address, strconv.Itoa(port)))
		if err != nil {
			t.Fatal("native IPv4/IPv6 listener unavailable", err)
		}
		t.Cleanup(func() { _ = listener.Close() })
		go func() {
			for {
				connection, err := listener.Accept()
				if err != nil {
					return
				}
				_ = connection.SetWriteDeadline(time.Now().Add(time.Second))
				_, _ = connection.Write([]byte("ok"))
				_ = connection.Close()
			}
		}()
	}
	const probe = `import socket,sys
source,target,port,expected=sys.argv[1:]
s=socket.socket(socket.AF_INET6 if ':' in source else socket.AF_INET,socket.SOCK_STREAM)
s.settimeout(1.25)
s.bind((source,0))
try:
    s.connect((target,int(port)))
except TimeoutError:
    if expected=='blocked':
        print('blocked');sys.exit(0)
    raise
if expected=='blocked':
    raise SystemExit('connection unexpectedly allowed')
if s.recv(2)!=b'ok':
    raise SystemExit('test listener did not answer')
print('allowed')
`
	return func(restricted bool) {
		t.Helper()
		for _, source := range []string{"10.77.52.2", "fd77:52::2", "198.51.100.22", "2001:db8::22", "192.0.2.99", "2001:db8::99"} {
			destination, expected := "10.77.52.1", "allowed"
			if strings.Contains(source, ":") {
				destination = "fd77:52::1"
			}
			if restricted && (source == "198.51.100.22" || source == "2001:db8::22") {
				expected = "blocked"
			}
			if result := strings.TrimSpace(string(clientRun(tools["python3"], "-c", probe, source, destination, strconv.Itoa(port), expected))); result != expected {
				t.Fatal("unexpected data-plane probe result", source, result)
			}
		}
	}
}

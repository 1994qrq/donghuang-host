package hostagent

import (
	"bytes"
	"context"
	"donghuang/internal/storage"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"donghuang/hostweb"
)

func journalLine(id int, now time.Time, message string, extra map[string]string) []byte {
	row := map[string]string{"__CURSOR": fmt.Sprintf("cursor-%d", id), "__REALTIME_TIMESTAMP": fmt.Sprint(now.UnixMicro()), "_UID": "0", "_COMM": "sshd", "_SYSTEMD_UNIT": "ssh.service", "MESSAGE": message}
	for k, v := range extra {
		row[k] = v
	}
	b, _ := json.Marshal(row)
	return b
}

func TestJournalRequiresTrustedMetadataAndStructuredSource(t *testing.T) {
	now := time.Now()
	message := "Failed password for invalid user admin from 203.0.113.4 port 50231 ssh2"
	for _, tc := range []struct {
		name    string
		extra   map[string]string
		message string
		kind    string
	}{
		{"sshd", nil, message, "ssh_failure"},
		{"spoofed_user", map[string]string{"_UID": "1000"}, message, ""},
		{"spoofed_program", map[string]string{"_COMM": "app"}, message, ""},
		{"wrong_service", map[string]string{"_SYSTEMD_UNIT": "app.service"}, message, ""},
		{"injected_command", nil, "Failed password for a from 203.0.113.145;reboot port 1 ssh2", ""},
		{"ipv6", nil, "Accepted publickey for root from 2001:db8::1 port 54321 ssh2: ED25519 SHA256:test", "ssh_success"},
		{"kernel", map[string]string{"_TRANSPORT": "kernel"}, "DH-PROBE IN=eth0 OUT= SRC=203.0.113.8 DST=10.0.0.2 PROTO=TCP SPT=2345 DPT=22 SYN", "network_probe"},
		{"icmp_kernel", map[string]string{"_TRANSPORT": "kernel"}, "DH-PROBE IN=eth0 OUT= SRC=203.0.113.8 DST=10.0.0.2 PROTO=ICMP TYPE=8 CODE=0", "network_probe"},
		{"fake_kernel", map[string]string{"_TRANSPORT": "stdout"}, "DH-PROBE SRC=203.0.113.8 PROTO=TCP DPT=22", ""},
		{"audit_login_failure", map[string]string{"_TRANSPORT": "kernel"}, `audit(1710000000.1:42): type=USER_LOGIN msg='op=login acct="root" addr=203.0.113.8 res=failed'`, "audit_login_failure"},
		{"audit_login_success", map[string]string{"_TRANSPORT": "kernel"}, `audit(1710000000.1:43): type=USER_LOGIN msg='op=login acct="operator" addr=2001:db8::8 res=success'`, "audit_login_success"},
		{"audit_transport", map[string]string{"_TRANSPORT": "audit"}, `audit(1710000000.1:46): type=USER_LOGIN msg='op=login acct="operator" addr=203.0.113.9 res=failed'`, "audit_login_failure"},
		{"audit_exec_no_command", map[string]string{"_TRANSPORT": "kernel"}, `audit(1710000000.1:44): type=EXECVE msg='argc=2 a0="sh" a1="-c"'`, "audit_exec"},
		{"audit_spoofed_app", map[string]string{"_TRANSPORT": "stdout"}, `audit(1710000000.1:45): type=EXECVE msg='argc=1 a0="sh"'`, ""},
		{"sudo", map[string]string{"_COMM": "sudo"}, "operator : TTY=pts/0 ; PWD=/home/operator ; USER=root ; COMMAND=/usr/bin/id", "privilege_use"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ev, cursor, err := ParseJournal(journalLine(1, now, tc.message, tc.extra))
			if err != nil || cursor == "" || ev.Kind != tc.kind {
				t.Fatalf("unexpected event: %+v %q %v", ev, cursor, err)
			}
			if strings.HasPrefix(tc.name, "audit_") && strings.Contains(ev.Detail, "a0") {
				t.Fatalf("audit command arguments were retained: %+v", ev)
			}
		})
	}
}

func TestDetectorCorrelatesButDoesNotClaimCompromise(t *testing.T) {
	c := DefaultConfig()
	d := NewDetector(c)
	now := time.Now()
	var found *Alert
	for i := 0; i < c.FailureThreshold; i++ {
		ev := Event{ID: fmt.Sprint(i), Time: now, Source: "203.0.113.4", Kind: "ssh_failure"}
		a := d.Observe(ev, now)
		if i < c.FailureThreshold-1 && a != nil {
			t.Fatal("premature brute-force alert")
		}
		if a != nil {
			found = a
		}
	}
	if found == nil || found.Kind != "ssh_bruteforce" || len(found.Evidence) != c.FailureThreshold {
		t.Fatalf("missing correlated alert: %+v", found)
	}
	if a := d.Observe(Event{ID: "duplicate", Time: now, Source: "203.0.113.4", Kind: "ssh_failure"}, now); a != nil {
		t.Fatal("cooldown failed")
	}
	success := d.Observe(Event{ID: "success", Time: now.Add(time.Second), Source: "203.0.113.4", Kind: "ssh_success"}, now.Add(time.Second))
	if success == nil || success.Kind != "ssh_success_after_failures" || !strings.Contains(success.Summary, "尚不能认定失陷") {
		t.Fatalf("incorrect success interpretation: %+v", success)
	}
	if a := d.Observe(Event{ID: "other", Time: now, Source: "203.0.113.5", Kind: "ssh_success"}, now); a != nil {
		t.Fatal("cross-source correlation")
	}
	d = NewDetector(c)
	for i := 0; i < 100; i++ {
		if a := d.Observe(Event{ID: fmt.Sprint(i), Time: now.Add(-time.Hour), Source: "203.0.113.4", Kind: "ssh_failure"}, now); a != nil {
			t.Fatal("historical log created a current decision")
		}
	}
}

func TestJournalCursorAdvancesInMemoryAndFlushesWithoutRewritingEveryKernelLine(t *testing.T) {
	dir := t.TempDir()
	a, err := New(DefaultConfig(), dir, false)
	if err != nil {
		t.Fatal(err)
	}
	base := time.Now().UTC()
	unknown := func(id int) []byte {
		return journalLine(id, base, "unrelated service message", map[string]string{"_COMM": "systemd", "_SYSTEMD_UNIT": "systemd-journald.service"})
	}
	if err := a.Process(context.Background(), unknown(1), base); err != nil {
		t.Fatal(err)
	}
	if got := a.Cursor(); got != "cursor-1" {
		t.Fatalf("first cursor not persisted: %q", got)
	}
	if err := a.Process(context.Background(), unknown(2), base.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if got := a.Cursor(); got != "cursor-1" || a.pendingCursor != "cursor-2" {
		t.Fatalf("durable/pending cursors not separated: durable=%q pending=%q", got, a.pendingCursor)
	}
	var disk State
	b, err := storage.ReadStateJSON(filepath.Join(dir, "host-state.json"), maxHostStateBytes)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &disk); err != nil {
		t.Fatal(err)
	}
	if disk.Cursor != "cursor-1" {
		t.Fatalf("cursor was rewritten before flush interval: %q", disk.Cursor)
	}
	restarted, err := New(DefaultConfig(), dir, false)
	if err != nil {
		t.Fatal(err)
	}
	if got := restarted.Cursor(); got != "cursor-1" {
		t.Fatalf("restart should resume last durable cursor, got %q", got)
	}
	invalid := journalLine(3, base, "unrelated", map[string]string{"__REALTIME_TIMESTAMP": "broken"})
	if _, cursor, parseErr := ParseJournal(invalid); parseErr == nil || cursor != "cursor-3" {
		t.Fatalf("invalid record lost its usable cursor: %q %v", cursor, parseErr)
	}
	if err := a.Process(context.Background(), invalid, base.Add(11*time.Second)); err != nil {
		t.Fatal(err)
	}
	b, err = storage.ReadStateJSON(filepath.Join(dir, "host-state.json"), maxHostStateBytes)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &disk); err != nil {
		t.Fatal(err)
	}
	if disk.Cursor != "cursor-3" {
		t.Fatalf("parse-error cursor was not flushed: %q", disk.Cursor)
	}
}

func TestPortScanRequiresDistinctPortsAndBoundsMemory(t *testing.T) {
	c := DefaultConfig()
	d := NewDetector(c)
	now := time.Now()
	for i := 0; i < 200; i++ {
		if a := d.Observe(Event{ID: fmt.Sprint(i), Time: now, Kind: "network_probe", Source: "203.0.113.4", Port: 22, Protocol: "TCP"}, now); a != nil {
			t.Fatal("same port counted as scan")
		}
	}
	var alert *Alert
	for i := 0; i < c.ScanPorts; i++ {
		if a := d.Observe(Event{ID: fmt.Sprintf("port-%d", i), Time: now, Kind: "network_probe", Source: "203.0.113.4", Port: uint16(100 + i), Protocol: "TCP"}, now); a != nil {
			alert = a
		}
	}
	if alert == nil || alert.Kind != "port_scan" {
		t.Fatal("distinct ports not detected")
	}
	for i := 0; i < 700; i++ {
		d.Observe(Event{ID: fmt.Sprint(i), Time: now, Kind: "ssh_failure", Source: netip.AddrFrom4([4]byte{10, 2, byte(i / 256), byte(i % 256)}).String()}, now)
	}
	if len(d.sources) > 512 {
		t.Fatal("unbounded source map")
	}
	for _, s := range d.sources {
		if len(s.Events) > 128 {
			t.Fatal("unbounded source history")
		}
	}
}

type fakeRunner struct {
	calls     []string
	table     bool
	foreign   bool
	failApply bool
}

func (f *fakeRunner) Run(ctx context.Context, args []string, input string) ([]byte, error) {
	f.calls = append(f.calls, strings.Join(args, " ")+"\n"+input)
	if len(args) > 1 && args[0] == "-j" {
		if !f.table {
			return []byte(`{"nftables":[]}`), nil
		}
		owner := nftOwner
		if f.foreign {
			owner = "someone else"
		}
		return []byte(fmt.Sprintf(`{"nftables":[{"table":{"family":"inet","name":"donghuang_host","comment":%q}}]}`, owner)), nil
	}
	if f.failApply && args[0] == "-f" {
		return nil, errors.New("injected kernel denial")
	}
	return nil, nil
}

func TestFirewallObserveCannotBlockAndDoesNotFlushOtherTables(t *testing.T) {
	c := DefaultConfig()
	f := &Firewall{Config: c, Runner: &fakeRunner{}}
	if err := f.Init(context.Background()); err != nil {
		t.Fatal(err)
	}
	rules := f.Rules(false)
	if strings.Contains(rules, " drop") || strings.Contains(rules, "flush ruleset") || !strings.Contains(rules, "hook input") || !strings.Contains(rules, "hook forward") || !strings.Contains(rules, "icmpv6") {
		t.Fatalf("bad observe rules: %s", rules)
	}
	if err := f.Block(context.Background(), "203.0.113.4", time.Now().Add(time.Minute)); err == nil {
		t.Fatal("observe mode blocked traffic")
	}
	f.Runner = &fakeRunner{table: true, foreign: true}
	if err := f.Init(context.Background()); err == nil {
		t.Fatal("replaced another owner's table")
	}
}

func TestFirewallEnforcementRequiresAllowlistAndUsesBoundedLiteralIPs(t *testing.T) {
	c := DefaultConfig()
	c.Mode = "enforce"
	if c.Validate() == nil {
		t.Fatal("enforcement allowed without management protection")
	}
	c.ManagementAllowlist = []string{"192.0.2.0/24", "2001:db8:1::/48"}
	runner := &fakeRunner{}
	f := &Firewall{Config: c, Runner: runner}
	if err := f.Init(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, source := range []string{"127.0.0.1", "::1", "192.0.2.7", "2001:db8:1::7", "203.0.113.4; reboot", "not-an-ip", "2001:db8:2::4%eth0", "2001:db8:2::4%x }; flush ruleset; #"} {
		if err := f.Block(context.Background(), source, time.Now().Add(time.Minute)); err == nil {
			t.Fatalf("protected/invalid address accepted: %s", source)
		}
	}
	for _, source := range []string{"203.0.113.4", "2001:db8:2::4"} {
		if err := f.Block(context.Background(), source, time.Now().Add(time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.Block(context.Background(), "203.0.113.4", time.Now().Add(time.Duration(maxBlockSeconds+1)*time.Second)); err == nil {
		t.Fatal("unbounded timeout accepted")
	}
	all := strings.Join(runner.calls, "\n")
	if !strings.Contains(all, "blocked_v4") || !strings.Contains(all, "blocked_v6") {
		t.Fatalf("missing finite family-specific rule: %s", all)
	}
	for _, match := range regexp.MustCompile(`timeout ([0-9]+)s`).FindAllStringSubmatch(all, -1) {
		seconds, _ := strconv.Atoi(match[1])
		if seconds < 1 || seconds > maxBlockSeconds {
			t.Fatalf("unbounded source timeout: %s", match[0])
		}
	}
}

func TestAgentPersistsEvidenceAndRefusesReplayEnforcement(t *testing.T) {
	c := DefaultConfig()
	dir := t.TempDir()
	a, err := New(c, dir, true)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	for i := 0; i < c.FailureThreshold; i++ {
		if err := a.Process(context.Background(), journalLine(i, now, "Failed password for admin from 203.0.113.4 port 50000 ssh2", nil), now); err != nil {
			t.Fatal(err)
		}
	}
	snap := a.Snapshot()
	alerts := snap["alerts"].([]Alert)
	if len(alerts) != 1 || alerts[0].Action != "observe" || snap["ready"] != false {
		t.Fatalf("replay claimed live protection: %+v", snap)
	}
	restored, err := New(c, dir, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(restored.state.Events) != c.FailureThreshold || restored.Cursor() != a.Cursor() {
		t.Fatal("restart lost evidence or cursor")
	}
	c.Mode = "enforce"
	c.ManagementAllowlist = []string{"192.0.2.0/24"}
	if _, err := New(c, t.TempDir(), true); err == nil {
		t.Fatal("offline replay can enforce")
	}
}

func TestAgentDoesNotExecuteWithoutDurableEvidence(t *testing.T) {
	c := DefaultConfig()
	c.Mode = "enforce"
	c.ManagementAllowlist = []string{"192.0.2.0/24"}
	a, err := New(c, t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	runner := &fakeRunner{}
	if err = a.InitNetwork(context.Background(), runner); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	for i := 0; i < c.FailureThreshold-1; i++ {
		if err = a.Process(context.Background(), journalLine(i, now, "Failed password for admin from 203.0.113.4 port 50000 ssh2", nil), now); err != nil {
			t.Fatal(err)
		}
	}
	a.path = filepath.Join(t.TempDir(), "missing", "state.json")
	before := len(runner.calls)
	if err = a.Process(context.Background(), journalLine(999, now, "Failed password for admin from 203.0.113.4 port 50000 ssh2", nil), now); err == nil {
		t.Fatal("did not report failed persistence")
	}
	if len(runner.calls) != before {
		t.Fatal("executed a block without durable evidence")
	}
	if a.Snapshot()["status"].(Status).StorageOK {
		t.Fatal("storage failure hidden")
	}
}

func TestAgentActualDecisionUsesExecutorReceipt(t *testing.T) {
	for _, fail := range []bool{false, true} {
		t.Run(fmt.Sprint(fail), func(t *testing.T) {
			c := DefaultConfig()
			c.Mode = "enforce"
			c.ManagementAllowlist = []string{"192.0.2.0/24"}
			a, err := New(c, t.TempDir(), false)
			if err != nil {
				t.Fatal(err)
			}
			runner := &fakeRunner{}
			if err = a.InitNetwork(context.Background(), runner); err != nil {
				t.Fatal(err)
			}
			runner.failApply = fail
			now := time.Now()
			for i := 0; i < c.FailureThreshold; i++ {
				if err = a.Process(context.Background(), journalLine(i, now, "Failed password for admin from 203.0.113.4 port 50000 ssh2", nil), now); err != nil {
					t.Fatal(err)
				}
			}
			want := "blocked"
			if fail {
				want = "failed"
			}
			if got := a.state.Alerts[0].Action; got != want {
				t.Fatalf("action=%s want=%s", got, want)
			}
		})
	}
}

func TestHostAPIAuthenticationAndSafeProbe(t *testing.T) {
	a, err := New(DefaultConfig(), t.TempDir(), true)
	if err != nil {
		t.Fatal(err)
	}
	token := strings.Repeat("x", 64)
	h := Handler(a, token, "127.0.0.1:18083", hostweb.Assets)
	for _, tc := range []struct {
		path, auth string
		status     int
	}{{"/api/host", "", 401}, {"/api/host", token, 401}, {"/api/host", "Bearer " + token, 200}, {"/api/ready", "", 503}, {"/api/health", "", 200}} {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", "http://127.0.0.1:18083"+tc.path, nil)
		r.Header.Set("Authorization", tc.auth)
		h.ServeHTTP(w, r)
		if w.Code != tc.status {
			t.Fatalf("%s: %d %s", tc.path, w.Code, w.Body.String())
		}
		if tc.path == "/api/ready" && strings.Contains(w.Body.String(), "events") {
			t.Fatal("public probe leaks evidence")
		}
		if tc.path == "/api/ready" && !strings.Contains(w.Body.String(), "checks") {
			t.Fatal("readiness probe omitted safe component checks")
		}
	}
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:18083/api/host", nil)
	r.Header.Set("Authorization", "Bearer "+token)
	h.ServeHTTP(w, r)
	if w.Code != 405 {
		t.Fatal("read-only API accepted mutation")
	}
	w = httptest.NewRecorder()
	r = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:18083/api/config", nil)
	r.Header.Set("Authorization", "Bearer "+token)
	h.ServeHTTP(w, r)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"revision":1`) {
		t.Fatalf("config read failed: %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	candidate := DefaultConfig()
	candidate.Mode = "enforce"
	candidate.ManagementAllowlist = []string{"192.0.2.0/24"}
	body, _ := json.Marshal(candidate)
	r = httptest.NewRequest(http.MethodPut, "http://127.0.0.1:18083/api/config", bytes.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+token)
	r.Header.Set("If-Match", "1")
	h.ServeHTTP(w, r)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "离线回放") {
		t.Fatalf("replay config mutation was accepted or misreported: %d %s", w.Code, w.Body.String())
	}
}

func TestConfigUpdateIsVersionedAndAppliesNetworkOnlyAfterValidation(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "host.json")
	initial := DefaultConfig()
	if err := SaveConfig(configPath, initial); err != nil {
		t.Fatal(err)
	}
	a, err := NewWithConfig(initial, filepath.Join(dir, "state"), false, configPath)
	if err != nil {
		t.Fatal(err)
	}
	runner := &fakeRunner{}
	next := initial
	next.Mode = "enforce"
	next.ManagementAllowlist = []string{"192.0.2.0/24"}
	if err := a.UpdateConfig(context.Background(), next, 1, runner); err != nil {
		t.Fatal(err)
	}
	if got, revision := a.ConfigSnapshot(); got.Mode != "enforce" || revision != 2 {
		t.Fatalf("config update not committed: %+v revision=%d", got, revision)
	}
	if saved, err := LoadConfig(configPath); err != nil || saved.Mode != "enforce" {
		t.Fatalf("config file not updated: %+v %v", saved, err)
	}
	if _, err := os.Stat(configPath + ".bak"); err != nil {
		t.Fatalf("config backup missing: %v", err)
	}
	bad := next
	bad.Mode = "invalid"
	if err := a.UpdateConfig(context.Background(), bad, 2, runner); err == nil {
		t.Fatal("invalid mode was accepted")
	}
	if _, revision := a.ConfigSnapshot(); revision != 2 {
		t.Fatal("invalid update changed revision")
	}
	if err := a.UpdateConfig(context.Background(), initial, 1, runner); err == nil || !strings.Contains(err.Error(), "版本已变化") {
		t.Fatalf("stale update was accepted: %v", err)
	}
	if _, revision := a.ConfigSnapshot(); revision != 2 {
		t.Fatal("stale update changed revision")
	}
	runner.failApply = true
	failed := next
	failed.Mode = "observe"
	if err := a.UpdateConfig(context.Background(), failed, 2, runner); err == nil || !strings.Contains(err.Error(), "回滚未能确认") {
		t.Fatalf("network execution failure was hidden: %v", err)
	}
	if a.Snapshot()["status"].(Status).Network != "error" || a.firewall != nil {
		t.Fatal("failed network recovery left enforcement active")
	}
	current, err := LoadConfig(configPath)
	if err != nil || current.Mode != "enforce" {
		t.Fatalf("failed update left new config active: %+v %v", current, err)
	}
	backup, err := LoadConfig(configPath + ".bak")
	if err != nil || backup.Mode != "enforce" {
		t.Fatalf("failed update overwrote known-good backup: %+v %v", backup, err)
	}
	restarted, err := NewWithConfig(next, filepath.Join(dir, "state"), false, configPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, revision := restarted.ConfigSnapshot(); revision != 2 {
		t.Fatalf("config revision was not durable across restart: %d", revision)
	}
	if err := restarted.UpdateConfig(context.Background(), initial, 1, runner); err == nil || !strings.Contains(err.Error(), "版本已变化") {
		t.Fatalf("stale pre-restart revision was accepted: %v", err)
	}
}

func TestBehaviorBaselineDetectsPersistenceChangesAndRemovals(t *testing.T) {
	root := t.TempDir()
	for _, dir := range []string{"etc/systemd/system", "etc/cron.d", "root/.ssh", "proc"} {
		if err := os.MkdirAll(filepath.Join(root, filepath.FromSlash(dir)), 0700); err != nil {
			t.Fatal(err)
		}
	}
	unit := filepath.Join(root, "etc/systemd/system/example.service")
	if err := os.WriteFile(unit, []byte("[Service]\nExecStart=/usr/bin/example\n"), 0600); err != nil {
		t.Fatal(err)
	}
	c := DefaultConfig()
	a, err := New(c, t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := a.ScanBehavior(root, now); err != nil {
		t.Fatal(err)
	}
	if len(a.state.Events) != 0 || len(a.state.Alerts) != 0 || !a.state.BehaviorBaseline {
		t.Fatalf("first behavior scan should establish a quiet baseline: %+v", a.state)
	}
	if err := a.ScanBehavior(root, now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if len(a.state.Events) != 0 {
		t.Fatal("unchanged baseline produced a behavior event")
	}
	if err := os.WriteFile(unit, []byte("[Service]\nExecStart=/tmp/untrusted\n"), 0600); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(root, "root/.ssh/authorized_keys")
	if err := os.WriteFile(key, []byte("ssh-ed25519 AAAAfixture operator\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := a.ScanBehavior(root, now.Add(2*time.Second)); err != nil {
		t.Fatal(err)
	}
	if len(a.state.Events) != 2 || len(a.state.Alerts) != 2 {
		t.Fatalf("persistence changes were not correlated: events=%+v alerts=%+v", a.state.Events, a.state.Alerts)
	}
	kinds := map[string]bool{}
	for _, event := range a.state.Events {
		kinds[event.Kind] = true
		if event.Path == "" || event.Hash == "" || event.ID == "" {
			t.Fatalf("behavior evidence lacks bounded identity: %+v", event)
		}
	}
	if !kinds["persistence_changed"] || !kinds["persistence_new"] {
		t.Fatalf("unexpected behavior kinds: %v", kinds)
	}
	if err := os.Remove(key); err != nil {
		t.Fatal(err)
	}
	if err := a.ScanBehavior(root, now.Add(3*time.Second)); err != nil {
		t.Fatal(err)
	}
	if len(a.state.Events) != 3 || a.state.Events[2].Kind != "persistence_removed" {
		t.Fatalf("persistence removal was not reported: %+v", a.state.Events)
	}
	loaded, err := New(c, a.path[:len(a.path)-len("host-state.json")], false)
	if err != nil {
		t.Fatal(err)
	}
	if !loaded.state.BehaviorBaseline || len(loaded.state.BehaviorFiles) != 1 {
		t.Fatalf("behavior baseline was not durable: %+v", loaded.state)
	}
}

func TestBehaviorScannerRequiresProcAndBoundsFiles(t *testing.T) {
	root := t.TempDir()
	if _, err := ScanBehavior(root); err == nil || !strings.Contains(err.Error(), "/proc") {
		t.Fatalf("missing process source was not visible: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(root, "proc"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "etc/systemd/system"), 0700); err != nil {
		t.Fatal(err)
	}
	large := filepath.Join(root, "etc/systemd/system/large.service")
	if err := os.WriteFile(large, make([]byte, behaviorMaxFile+1), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := ScanBehavior(root); err == nil || !strings.Contains(err.Error(), "大小") {
		t.Fatalf("oversized persistence file was accepted: %v", err)
	}
}

func TestSuspiciousProcessClassificationIsNarrow(t *testing.T) {
	for _, process := range []struct {
		exe  string
		want bool
	}{
		{"/tmp/dropper", true},
		{"/var/tmp/dropper", true},
		{"/dev/shm/dropper", true},
		{"/usr/bin/bash", false},
		{"/opt/app/current (deleted)", true},
	} {
		if got := suspiciousProcess(processObservation{Exe: process.exe}); got != process.want {
			t.Fatalf("suspiciousProcess(%q)=%t want %t", process.exe, got, process.want)
		}
	}
}

func TestConfigRejectsMalformedOrTrailingJSON(t *testing.T) {
	for _, text := range []string{"null", "{} {}", "{} rubbish", `{"mode":"invalid"}`, `{"unknown":true}`} {
		path := filepath.Join(t.TempDir(), "host.json")
		if err := os.WriteFile(path, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadConfig(path); err == nil {
			t.Fatalf("accepted invalid config %q", text)
		}
	}
}

func TestEnforcementRejectsIneffectiveManagementPrefixes(t *testing.T) {
	for _, prefix := range []string{"::ffff:192.0.2.0/120", "127.0.0.0/8", "::1/128", "224.0.0.0/4", "fe80::/64", "0.0.0.0/32"} {
		c := DefaultConfig()
		c.Mode = "enforce"
		c.ManagementAllowlist = []string{prefix}
		if c.Validate() == nil {
			t.Fatalf("ineffective management guard accepted: %s", prefix)
		}
	}
}

func TestForwardMonitoringCannotBeEnabledWithoutNetworkMonitoring(t *testing.T) {
	c := DefaultConfig()
	c.NetworkMonitor = false
	c.ForwardMonitor = true
	if err := c.Validate(); err == nil {
		t.Fatal("forward monitoring was accepted while network monitoring was disabled")
	}
}

func TestRawProbeAddressesCannotTriggerAutomaticBlocks(t *testing.T) {
	c := DefaultConfig()
	c.Mode = "enforce"
	c.ManagementAllowlist = []string{"192.0.2.0/24"}
	a, err := New(c, t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	runner := &fakeRunner{}
	if err = a.InitNetwork(context.Background(), runner); err != nil {
		t.Fatal(err)
	}
	before := len(runner.calls)
	now := time.Now()
	for i := 0; i < c.ScanPorts; i++ {
		line := journalLine(i, now, fmt.Sprintf("DH-PROBE IN=eth0 SRC=203.0.113.4 PROTO=TCP DPT=%d", 1000+i), map[string]string{"_TRANSPORT": "kernel"})
		if err = a.Process(context.Background(), line, now); err != nil {
			t.Fatal(err)
		}
	}
	if len(runner.calls) != before {
		t.Fatal("potentially spoofed SYNs triggered a source block")
	}
	if len(a.state.Alerts) != 1 || a.state.Alerts[0].Action != "observe" || !strings.Contains(a.state.Alerts[0].ActionDetail, "源地址伪造") {
		t.Fatalf("probe uncertainty was not exposed: %+v", a.state.Alerts)
	}
}

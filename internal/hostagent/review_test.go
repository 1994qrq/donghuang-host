package hostagent

import (
	"context"
	"donghuang/internal/storage"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func newConfiguredAgent(t *testing.T) (*Agent, string) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "host.json")
	c := DefaultConfig()
	if err := SaveConfig(path, c); err != nil {
		t.Fatal(err)
	}
	a, err := NewWithConfig(c, filepath.Join(dir, "state"), false, path)
	if err != nil {
		t.Fatal(err)
	}
	cleanupTestReadModels(t, a)
	return a, path
}

func TestIdentifiedEventIsDurableBeforeAlertThreshold(t *testing.T) {
	a, path := newConfiguredAgent(t)
	now := time.Now()
	for i := 1; i < 4; i++ {
		if err := a.Process(context.Background(), journalLine(i, now, "Failed password for admin from 203.0.113.4 port 5555 ssh2", nil), now); err != nil {
			t.Fatal(err)
		}
	}
	c, _ := LoadConfig(path)
	b, err := NewWithConfig(c, filepath.Dir(a.path), false, path)
	if err != nil {
		t.Fatal(err)
	}
	if len(b.state.Events) != 3 || len(b.state.Alerts) != 0 || b.Cursor() != "cursor-3" {
		t.Fatalf("pre-alert evidence not durable: %+v", b.state)
	}
}

func TestIdleJournalFlushesWithoutAnotherIncomingRecord(t *testing.T) {
	a, _ := newConfiguredAgent(t)
	now := time.Now()
	if err := a.Process(context.Background(), journalLine(1, now, "ignored", nil), now); err != nil {
		t.Fatal(err)
	}
	reader, writer := io.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	defer writer.Close()
	ticks := make(chan time.Time)
	done := make(chan error, 1)
	go func() { done <- a.consumeJournal(ctx, reader, ticks) }()
	if _, err := writer.Write(append(journalLine(2, now, "also ignored", nil), '\n')); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(time.Second)
	for {
		a.mu.Lock()
		pending := a.pendingCursor
		a.mu.Unlock()
		if pending == "cursor-2" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("record was not consumed")
		}
		time.Sleep(time.Millisecond)
	}
	ticks <- now.Add(11 * time.Second)
	deadline = time.Now().Add(time.Second)
	for a.Cursor() != "cursor-2" {
		if time.Now().After(deadline) {
			t.Fatal("idle timer did not flush durable cursor")
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("cancel did not unblock reader")
	}
	b, err := New(DefaultConfig(), filepath.Dir(a.path), false)
	if err != nil {
		t.Fatal(err)
	}
	if b.Cursor() != "cursor-2" {
		t.Fatal("idle checkpoint lost across restart")
	}
}

func TestStorageFailureStopsAllSensorsFromSkippingEvidence(t *testing.T) {
	a, _ := newConfiguredAgent(t)
	realPath := a.path
	now := time.Now()
	if err := a.Process(context.Background(), journalLine(1, now, "first", nil), now); err != nil {
		t.Fatal(err)
	}
	a.path = filepath.Join(t.TempDir(), "missing", "state.json")
	line := journalLine(2, now, "Failed password for admin from 203.0.113.4 port 5555 ssh2", nil)
	if err := a.Process(context.Background(), line, now); err == nil {
		t.Fatal("failed evidence write ignored")
	}
	a.path = realPath
	if err := a.Process(context.Background(), journalLine(3, now, "later", nil), now); !errors.Is(err, ErrStorageUnavailable) {
		t.Fatalf("continued past lost event: %v", err)
	}
	if err := a.FlushCursor(now.Add(time.Minute), true); !errors.Is(err, ErrStorageUnavailable) {
		t.Fatal("flush advanced across failure")
	}
	if err := a.ScanBehavior(t.TempDir(), now); !errors.Is(err, ErrStorageUnavailable) {
		t.Fatal("another sensor overwrote the failure checkpoint")
	}
	b, err := New(DefaultConfig(), filepath.Dir(realPath), false)
	if err != nil {
		t.Fatal(err)
	}
	if b.Cursor() != "cursor-1" {
		t.Fatalf("restart skipped unwritten evidence: %s", b.Cursor())
	}
	if err = b.Process(context.Background(), line, now); err != nil {
		t.Fatal(err)
	}
	if len(b.state.Events) != 1 || b.state.Events[0].Kind != "ssh_failure" {
		t.Fatal("unwritten event could not be replayed")
	}
}

func TestNativeAuditEventsKeepIdentityTimeAndUnknownOutcome(t *testing.T) {
	a, _ := newConfiguredAgent(t)
	now := time.Now()
	for i := 1; i <= 3; i++ {
		fields := map[string]string{"_TRANSPORT": "audit", "_AUDIT_TYPE_NAME": "USER_LOGIN", "AUDIT_FIELD_ACCT": "operator", "AUDIT_FIELD_ADDR": "2001:db8::8"}
		message := "USER_LOGIN pid=17 uid=0 msg='op=login acct=\"operator\" res=success'"
		if i == 2 {
			message = "USER_LOGIN pid=17 msg='op=login res=failed'"
		}
		if i == 3 {
			message = "USER_LOGIN pid=17 msg='op=login'"
		}
		if err := a.Process(context.Background(), journalLine(i, now, message, fields), now); err != nil {
			t.Fatal(err)
		}
	}
	if len(a.state.Events) != 3 {
		t.Fatalf("audit records were collapsed: %+v", a.state.Events)
	}
	ids := map[string]bool{}
	for i, event := range a.state.Events {
		if event.ID == "" || event.Time.IsZero() || ids[event.ID] {
			t.Fatal("audit identity missing or duplicate")
		}
		ids[event.ID] = true
		if i == 2 && event.Kind != "audit_login_unknown" {
			t.Fatal("unknown result was labelled as failure")
		}
	}
	args := strings.Join(journalArguments("cursor-1", true), " ")
	if !strings.Contains(args, "_TRANSPORT=audit") || !strings.Contains(args, "--no-tail") {
		t.Fatalf("live collector omits audit or backlog: %s", args)
	}
}

type transactionRunner struct {
	table   bool
	owner   string
	calls   []string
	failAt  map[int]bool
	applies int
	onApply func(int)
}

func (r *transactionRunner) Run(ctx context.Context, args []string, input string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	r.calls = append(r.calls, strings.Join(args, " ")+"\n"+input)
	if args[0] == "-j" {
		if !r.table {
			return []byte(`{"nftables":[]}`), nil
		}
		comment := ""
		if len(args) > 2 && args[2] == "table" {
			comment = r.owner
		}
		b, _ := json.Marshal(map[string]any{"nftables": []any{map[string]any{"table": map[string]string{"family": "inet", "name": nftTable, "comment": comment}}}})
		return b, nil
	}
	if args[0] == "-f" {
		r.applies++
		if r.onApply != nil {
			r.onApply(r.applies)
		}
		if r.failAt[r.applies] {
			return nil, errors.New("injected command timeout /private/path")
		}
		r.table = strings.Contains(input, "table inet donghuang_host {")
		r.owner = nftOwner
	}
	return nil, nil
}

func TestOwnedTableRemovalReadsFullMetadata(t *testing.T) {
	r := &transactionRunner{table: true, owner: nftOwner}
	f := &Firewall{Config: DefaultConfig(), Runner: r}
	if err := f.Remove(context.Background()); err != nil {
		t.Fatal(err)
	}
	if r.table {
		t.Fatal("owned table was not removed")
	}
	r = &transactionRunner{table: true, owner: "another-owner"}
	f.Runner = r
	if err := f.Remove(context.Background()); err == nil || r.applies != 0 {
		t.Fatal("foreign table mutation was allowed")
	}
}

func TestConfigurationPreservesBlocksAndRecoversFromCancelledClient(t *testing.T) {
	a, path := newConfiguredAgent(t)
	r := &transactionRunner{}
	next := DefaultConfig()
	next.Mode = "enforce"
	next.ManagementAllowlist = []string{"192.0.2.0/24"}
	if err := a.UpdateConfig(context.Background(), next, 1, r); err != nil {
		t.Fatal(err)
	}
	expiry := time.Now().Add(9 * time.Minute)
	a.state.Blocks = map[string]time.Time{"203.0.113.7": expiry}
	next.ScanPorts++
	if err := a.UpdateConfig(context.Background(), next, 2, r); err != nil {
		t.Fatal(err)
	}
	applied := r.calls[len(r.calls)-1]
	if !strings.Contains(applied, "203.0.113.7 timeout") {
		t.Fatal("saving config released unexpired block")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r.failAt = map[int]bool{r.applies + 1: true}
	r.onApply = func(i int) {
		if r.failAt[i] {
			cancel()
		}
	}
	next.ScanPorts++
	err := a.UpdateConfig(ctx, next, 3, r)
	if err == nil || !strings.Contains(err.Error(), "已恢复原配置") || strings.Contains(err.Error(), "/private") {
		t.Fatalf("recovery or error redaction failed: %v", err)
	}
	if got := r.calls[len(r.calls)-1]; !strings.Contains(got, "203.0.113.7 timeout") {
		t.Fatal("rollback did not restore old blocks")
	}
	c, loadErr := LoadConfig(path)
	if loadErr != nil || c.ScanPorts != next.ScanPorts-1 {
		t.Fatal("old disk config not restored")
	}
	if a.status.Network != "active" || a.revision != 3 {
		t.Fatal("verified recovery did not preserve old version")
	}
}

func TestConfigurationDigestRejectsEditsOutsideService(t *testing.T) {
	a, path := newConfiguredAgent(t)
	c := DefaultConfig()
	c.BlockSeconds++
	if err := SaveConfig(path, c); err != nil {
		t.Fatal(err)
	}
	if err := a.UpdateConfig(context.Background(), DefaultConfig(), 1, &transactionRunner{}); !errors.Is(err, ErrHostConfigConflict) {
		t.Fatalf("external edit overwritten: %v", err)
	}
	restarted, err := NewWithConfig(c, filepath.Dir(a.path), false, path)
	if err != nil {
		t.Fatal(err)
	}
	if restarted.revision == 1 {
		t.Fatal("changed configuration reused prior revision on startup")
	}
}

func TestAppliedConfigWithUnwrittenReceiptInvalidatesOldRevisionAfterRestart(t *testing.T) {
	a, path := newConfiguredAgent(t)
	statePath := a.path
	r := &transactionRunner{onApply: func(int) { a.path = filepath.Join(t.TempDir(), "missing", "state.json") }}
	c := DefaultConfig()
	c.ScanPorts++
	err := a.UpdateConfig(context.Background(), c, 1, r)
	var failure *ConfigOperationError
	if !errors.As(err, &failure) || !failure.Applied {
		t.Fatalf("partial success was hidden: %v", err)
	}
	disk, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	restarted, err := NewWithConfig(disk, filepath.Dir(statePath), false, path)
	if err != nil {
		t.Fatal(err)
	}
	if restarted.revision != 2 {
		t.Fatalf("partial commit reused obsolete revision: %d", restarted.revision)
	}
}

func TestUpgradeDoesNotExpandForwardEnforcement(t *testing.T) {
	path := filepath.Join(t.TempDir(), "host.json")
	data := []byte(`{"mode":"enforce","network_monitor":true,"management_allowlist":["192.0.2.0/24"]}`)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	c, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if c.ForwardMonitor {
		t.Fatal("legacy input-only enforcement expanded into forwarding")
	}
}

func TestReplayEOFCommitsOnlyIgnoredTail(t *testing.T) {
	a, _ := newConfiguredAgent(t)
	now := time.Now()
	input := fmt.Sprintf("%s\n%s\n", journalLine(1, now, "ignored", nil), journalLine(2, now, "ignored", nil))
	if err := a.Replay(context.Background(), strings.NewReader(input)); err != nil {
		t.Fatal(err)
	}
	data, err := storage.ReadStateJSON(a.path, maxHostStateBytes)
	if err != nil {
		t.Fatal(err)
	}
	var state State
	if err = json.Unmarshal(data, &state); err != nil {
		t.Fatal(err)
	}
	if state.Cursor != "cursor-2" || len(state.Events) != 0 {
		t.Fatal("EOF left an uncommitted ignored tail")
	}
}

func TestBehaviorEvidenceRepetitionHasUniqueIDsAndDoesNotRetainArguments(t *testing.T) {
	first := behaviorEventID("persistence_changed", "/etc/cron.d/app", "hash", time.Unix(1, 0))
	second := behaviorEventID("persistence_changed", "/etc/cron.d/app", "hash", time.Unix(2, 0))
	if first == second {
		t.Fatal("repeating a modification reused evidence identity")
	}
	a, path := newConfiguredAgent(t)
	a.state.Events = []Event{{ID: "old", Kind: "suspicious_process", Detail: "service --password=old-secret-value"}}
	if err := a.persist(a.state); err != nil {
		t.Fatal(err)
	}
	c, _ := LoadConfig(path)
	_, err := NewWithConfig(c, filepath.Dir(a.path), false, path)
	if err != nil {
		t.Fatal(err)
	}
	data, err := storage.ReadStateJSON(a.path, maxHostStateBytes)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "old-secret-value") {
		t.Fatal("upgrade retained collected process arguments")
	}
}

func TestBehaviorBaselineObservesServiceSymlinkWithoutReadingTarget(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "proc"), 0700); err != nil {
		t.Fatal(err)
	}
	unit := filepath.Join(root, "etc/systemd/system/app.service")
	if err := os.MkdirAll(filepath.Dir(unit), 0700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "outside-secret")
	if err := os.WriteFile(target, []byte("secret-not-for-baseline"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, unit); err != nil {
		t.Skipf("OS cannot create symlink fixture: %v", err)
	}
	scan, err := ScanBehavior(root)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(scan.Files["/etc/systemd/system/app.service"], "symlink:") || scan.Bytes != 0 {
		t.Fatalf("symlink target was ignored or followed: %+v", scan)
	}
}

func TestReadinessAllowsFreshScanInProgressButNotStalledOrFailed(t *testing.T) {
	a, _ := newConfiguredAgent(t)
	now := time.Now()
	a.status.Collector = "connected"
	a.status.Network = "active"
	a.status.Behavior = "scanning"
	a.status.BehaviorLastScan = now.Add(-time.Minute)
	if a.Readiness()["ready"] != true {
		t.Fatal("normal scan caused readiness flapping")
	}
	a.status.BehaviorLastScan = now.Add(-3 * time.Minute)
	if a.Readiness()["ready"] != false {
		t.Fatal("stalled scanner still ready")
	}
	a.status.Behavior = "error"
	a.status.BehaviorLastScan = now
	if a.Readiness()["ready"] != false {
		t.Fatal("recent timestamp hid failed scanner")
	}
}

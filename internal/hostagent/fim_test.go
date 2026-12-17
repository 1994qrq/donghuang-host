package hostagent

import (
	"context"
	"strings"
	"testing"
	"time"
)

// The set has to cover the ways an intruder stays: a new login, a new key, a
// job that runs by itself.
func TestTheWatchedSetCoversEveryWayBackIn(t *testing.T) {
	targets := fimTargets([]string{"/root", "/home/shop"})
	want := map[string]string{
		"/etc/passwd":                     fimCredential,
		"/etc/shadow":                     fimCredential,
		"/etc/sudoers":                    fimAuthorization,
		"/etc/ssh/sshd_config":            fimAuthorization,
		"/etc/cron.d":                     fimScheduled,
		"/var/spool/cron":                 fimScheduled,
		"/root/.ssh":                      fimAuthorization,
		"/home/shop/.ssh":                 fimAuthorization,
	}
	have := map[string]string{}
	for _, target := range targets {
		have[target.Path] = target.Kind
	}
	for path, kind := range want {
		if have[path] != kind {
			t.Fatalf("%s is not watched as %s (have %q)", path, kind, have[path])
		}
	}
}

// A bogus home must not become a watch, and the same home twice is one watch.
func TestHomesAreDeduplicatedAndBounded(t *testing.T) {
	targets := fimTargets([]string{"/root", "/root/", "/", "", "relative/path", "/home/../etc", "/var"})
	seen := map[string]int{}
	for _, target := range targets {
		seen[target.Path]++
	}
	if seen["/root/.ssh"] != 1 {
		t.Fatalf("/root/.ssh watched %d times", seen["/root/.ssh"])
	}
	for _, bad := range []string{"relative/path/.ssh", "/.ssh", "/etc/.ssh"} {
		if seen[bad] != 0 {
			t.Fatalf("a rejected home produced the watch %q", bad)
		}
	}
}

// Everything on this list is a way to come back. Calling any of it medium is
// how it gets read as noise.
func TestEveryWatchedReasonIsHigh(t *testing.T) {
	for _, target := range fimTargets([]string{"/root"}) {
		if got := fimSeverity(target); got != "high" {
			t.Fatalf("%s (%s) reported as %q", target.Path, target.Kind, got)
		}
	}
}

// The summary has to say what changed and where. When no writer is on record it
// must say that, instead of naming a plausible process.
func TestAnUnattributedChangeSaysSo(t *testing.T) {
	ev := fimEvent(fimChange{
		Target: fimTarget{Path: "/root/.ssh/authorized_keys", Kind: fimAuthorization, Why: "免密登录公钥目录"},
		Path:   "/root/.ssh/authorized_keys",
		Action: "改写",
		At:     time.Now().UTC(),
	})
	if ev.Kind != "file_integrity" || ev.Sensor != "fim" {
		t.Fatalf("kind/sensor = %q/%q", ev.Kind, ev.Sensor)
	}
	for _, want := range []string{"/root/.ssh/authorized_keys", "改写"} {
		if !strings.Contains(ev.Summary, want) {
			t.Fatalf("summary omits %q: %q", want, ev.Summary)
		}
	}
	if strings.Contains(ev.Summary, "写入进程") {
		t.Fatalf("an unattributed change named a writer: %q", ev.Summary)
	}
	if !strings.Contains(ev.Detail, "没有读取文件内容") {
		t.Fatalf("detail does not bound the claim: %q", ev.Detail)
	}
	// A file change proves a file changed. It does not prove anyone got in.
	for _, banned := range []string{"已入侵", "已失陷", "已获得权限", "已控制"} {
		if strings.Contains(ev.Summary+ev.Detail, banned) {
			t.Fatalf("claims compromise with %q", banned)
		}
	}
}

// When the audit trail already named the writer, the alert says which process,
// leaf first, without the kernel's deleted-binary suffix.
func TestAKnownWriterIsNamed(t *testing.T) {
	ev := fimEvent(fimChange{
		Target: fimTarget{Path: "/etc/cron.d/x", Kind: fimScheduled, Why: "计划任务片段"},
		Path:   "/etc/cron.d/x",
		Action: "新建",
		At:     time.Now().UTC(),
		Actor:  []ProcessEvidence{{Executable: "/bin/sh"}, {Executable: "/usr/bin/python3 (deleted)"}},
	})
	if !strings.Contains(ev.Summary, "/usr/bin/python3 > /bin/sh") {
		t.Fatalf("the recorded chain is not in the summary: %q", ev.Summary)
	}
	if strings.Contains(ev.Summary, "(deleted)") {
		t.Fatalf("the kernel suffix was left in: %q", ev.Summary)
	}
}

// A change on a watched path has to become evidence and an alert through the
// same durable path as a journalled event.
func TestAHostObservationBecomesEvidenceAndAnAlert(t *testing.T) {
	a, _ := newConfiguredAgent(t)
	now := time.Now().UTC()
	ev := fimEvent(fimChange{
		Target: fimTarget{Path: "/etc/passwd", Kind: fimCredential, Why: "账号数据库"},
		Path:   "/etc/passwd",
		Action: "改写",
		At:     now,
	})
	if err := a.RecordHostObservation(context.Background(), ev, "high"); err != nil {
		t.Fatal(err)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	found := false
	for _, have := range a.state.Events {
		if have.ID == ev.ID {
			found = true
		}
	}
	if !found {
		t.Fatal("the file change was not recorded as evidence")
	}
	alerted := false
	for _, alert := range a.state.Alerts {
		if alert.Kind == "file_integrity" {
			alerted = true
			// Nothing about a file write can be blocked, and the alert must not
			// pretend an automatic action is available.
			if alert.Action != "observe" {
				t.Fatalf("action = %q", alert.Action)
			}
		}
	}
	if !alerted {
		t.Fatal("the file change raised no alert")
	}
}

// The same change delivered twice is one piece of evidence.
func TestTheSameChangeIsRecordedOnce(t *testing.T) {
	a, _ := newConfiguredAgent(t)
	ev := fimEvent(fimChange{
		Target: fimTarget{Path: "/etc/sudoers", Kind: fimAuthorization, Why: "提权规则"},
		Path:   "/etc/sudoers",
		Action: "改写",
		At:     time.Now().UTC(),
	})
	for i := 0; i < 3; i++ {
		if err := a.RecordHostObservation(context.Background(), ev, "high"); err != nil {
			t.Fatal(err)
		}
	}
	count := 0
	a.mu.Lock()
	for _, have := range a.state.Events {
		if have.ID == ev.ID {
			count++
		}
	}
	a.mu.Unlock()
	if count != 1 {
		t.Fatalf("the same change was recorded %d times", count)
	}
}

// A declared deployment approval covers the paths it names and nothing else.
// Getting this backwards would quietly file every change as maintenance.
func TestOnlyAnApprovedScopeMarksAChangeAsMaintenance(t *testing.T) {
	a, _ := newConfiguredAgent(t)
	a.mu.Lock()
	a.state.Sensors.Deployments = map[string]DeploymentApproval{
		"d1": {ID: "d1", Paths: []string{"/var/www/shop"}, Expires: time.Now().Add(time.Hour)},
	}
	a.mu.Unlock()
	a.mu.Lock()
	inside := a.deploymentCoversLocked("/var/www/shop/index.php")
	outside := a.deploymentCoversLocked("/root/.ssh/authorized_keys")
	sibling := a.deploymentCoversLocked("/var/www/shopper/x")
	a.mu.Unlock()
	if !inside {
		t.Fatal("an approved path was not covered")
	}
	if outside {
		t.Fatal("an unrelated credential file was filed as maintenance")
	}
	if sibling {
		t.Fatal("a sibling directory with a shared prefix was covered")
	}
}

package hostagent

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"donghuang/internal/inventory"
)

func TestOnlyALetterCountsAsMail(t *testing.T) {
	for command, want := range map[string]bool{
		"/usr/sbin/sendmail -t -i":                                    true,
		"/usr/sbin/sendmail -t -i -fshop@example.test":                true,
		"/usr/sbin/sendmail -t -i -f'shop@example.test'":              true,
		"/usr/sbin/sendmail -oi -f shop+a@example.test -t":            true,
		"/usr/lib/sendmail.postfix -ti ":                              true,
		"/usr/bin/msmtp -t":                                           true,
		"/var/qmail/bin/sendmail -t -i":                               true,
		"/usr/sbin/sendmail -t -i -X/srv/site/log.php":                false,
		"/usr/sbin/sendmail -t -i -fa@example.test -X/srv/site/x.php": false,
		"/usr/sbin/sendmail -t -i -OQueueDirectory=/tmp":              false,
		"/usr/sbin/sendmail -t -i -C/tmp/own.cf":                      false,
		"/usr/sbin/exim4 -be ${run{/bin/id}}":                         false,
		"/usr/sbin/sendmail -t -i; id":                                false,
		"/usr/sbin/sendmail -t -i | id":                               false,
		"/usr/sbin/sendmail -t -i\nid":                                false,
		"/usr/sbin/sendmail -t -i\n":                                  false,
		"/usr/sbin/sendmail -f$(id)":                                  false,
		"/usr/sbin/sendmail -f'a' -f'$(id)'":                          false,
		"/usr/sbin/sendmail -t -i > /srv/site/x.php":                  false,
		"/tmp/sendmail -t -i":                                         false,
		"/srv/site/usr/sbin/sendmail -t -i":                           false,
		"sendmail -t -i":                                              false,
		"/usr/sbin/sendmailx -t":                                      false,
		"id":                                                          false,
		"":                                                            false,
	} {
		if got := mailCommand("3", "-c", command, ""); got != want {
			t.Errorf("%q counts as mail: %v", command, got)
		}
	}
	letter := "/usr/sbin/sendmail -t -i"
	if !mailCommand("4", "-c", "--", letter) {
		t.Error("the form glibc has used since 2.38 is not recognised")
	}
	if mailCommand("4", "-c", letter, "x") || mailCommand("", "-c", letter, "") || mailCommand("3", "-x", letter, "") || mailCommand("5", "-c", "--", letter) {
		t.Error("arguments that say more than the letter were passed over")
	}
}

// siteFeed is a feed whose processes were started by PHP.
func siteFeed(t *testing.T) *auditFeed {
	t.Helper()
	f := newAuditFeed(t)
	php := ProcessEvidence{PID: 900000, PPID: 1, UID: "33", StartTicks: "100", Executable: feedPHP}
	f.a.sensorBootTime = f.at.Add(-time.Hour)
	f.a.inventory.Assets = []inventory.Asset{{ID: "web", ObservedType: "php_fpm", Processes: []inventory.Process{{PID: php.PID, StartTicks: php.StartTicks, Executable: php.Executable}}}}
	f.a.state.Sensors.Audit = map[string]AuditRecord{"php": {BootID: feedBoot, Key: "donghuang_service_exec", Type: "exec", Success: true, PID: php.PID, Exe: php.Executable,
		Time: f.at.Add(-time.Minute), Updated: f.at.Add(time.Hour), Chain: []ProcessEvidence{php}}}
	return f
}

func (f *auditFeed) arguments(list ...string) {
	f.t.Helper()
	fields := map[string]string{"_AUDIT_FIELD_ARGC": fmt.Sprint(len(list))}
	for i, v := range list {
		// What the kernel does with a value that has a space in it.
		if v = `"` + v + `"`; strings.ContainsAny(v, " \n") {
			v = strings.ToUpper(hex.EncodeToString([]byte(strings.Trim(v, `"`))))
		}
		fields["_AUDIT_FIELD_A"+fmt.Sprint(i)] = v
	}
	f.process("EXECVE", fields)
}

func (f *auditFeed) shellFor(command string) {
	f.t.Helper()
	f.syscall("donghuang_service_exec", "59", "/usr/bin/bash")
	f.arguments("sh", "-c", command)
	f.process("CWD", map[string]string{"_AUDIT_FIELD_CWD": "/srv/site"})
	f.process("PROCTITLE", nil)
}

func (f *auditFeed) events(kind string) []Event {
	f.t.Helper()
	if err := f.a.FlushCursor(f.at, true); err != nil {
		f.t.Fatal(err)
	}
	f.a.mu.Lock()
	defer f.a.mu.Unlock()
	out := []Event{}
	for _, e := range f.a.state.Events {
		if e.Kind == kind {
			out = append(out, e)
		}
	}
	return out
}

// PHP that was reloaded after the last inventory has a new process number.
func TestAShellRightAfterPHPWasReloadedIsReported(t *testing.T) {
	reloaded := func(started time.Duration, more ...inventory.Asset) []Event {
		f := siteFeed(t)
		php := ProcessEvidence{PID: 900000, PPID: 1, UID: "33", StartTicks: fmt.Sprint(int64((time.Hour + started) / (10 * time.Millisecond))), Executable: feedPHP}
		f.a.inventory.CollectedAt = f.at.Add(-2 * time.Minute)
		f.a.inventory.Assets = append([]inventory.Asset{
			{ID: "pool-a", ObservedType: "php_fpm", Processes: []inventory.Process{{PID: 800, StartTicks: "90", Executable: feedPHP}, {PID: 801, StartTicks: "91", Executable: feedPHP}}},
			{ID: "pool-b", ObservedType: "php_fpm", Processes: []inventory.Process{{PID: 800, StartTicks: "90", Executable: feedPHP}}},
			{ID: "tool", ObservedType: "python", Processes: []inventory.Process{{PID: 802, StartTicks: "92", Executable: feedPHP}}},
		}, more...)
		record := f.a.state.Sensors.Audit["php"]
		record.Chain = []ProcessEvidence{php}
		f.a.state.Sensors.Audit["php"] = record
		f.shellFor("id")
		return f.events("web_shell")
	}
	if got := reloaded(-30 * time.Second); len(got) != 1 || strings.Join(got[0].AssetIDs, ",") != "pool-a,pool-b" {
		t.Fatalf("a shell from reloaded PHP is on record as %+v", got)
	}
	if got := reloaded(-10 * time.Minute); len(got) != 0 {
		t.Fatalf("a process the inventory saw and did not list was taken for the site: %+v", got)
	}
	second := inventory.Asset{ID: "other", ObservedType: "php_fpm", Processes: []inventory.Process{{PID: 950, StartTicks: "95", Executable: feedPHP}}}
	if got := reloaded(-30*time.Second, second); len(got) != 0 {
		t.Fatalf("one of two services was picked by guess: %+v", got)
	}
}

func TestALetterFromASiteIsNotAShell(t *testing.T) {
	f := siteFeed(t)
	f.shellFor("/usr/sbin/sendmail -t -i")
	mail := f.events(webMailKind)
	if len(mail) != 1 || strings.Join(mail[0].AssetIDs, "") != "web" || strings.Contains(mail[0].Summary+mail[0].Detail, "-t") {
		t.Fatalf("the letter is on record as %+v", mail)
	}
	if n := len(f.alerts("web_shell")) + len(f.alerts(webMailKind)); n != 0 {
		t.Fatal("a letter raised", n, "alerts")
	}
	for i := 0; i < 40; i++ {
		f.at = f.at.Add(time.Second)
		f.shellFor("/usr/sbin/sendmail -t -i")
	}
	if n := len(f.events(webMailKind)); n < 2 || n > 20 {
		t.Error("a newsletter left", n, "records")
	}
	f.shellFor("/usr/sbin/sendmail -t -i -X/srv/site/x.php")
	if alerts := f.alerts("web_shell"); len(alerts) != 1 || alerts[0].Count != 1 {
		t.Fatalf("a command dressed up as a letter: %+v", alerts)
	}
	f.shellFor("id")
	if n, alerts := len(f.events("web_shell")), f.alerts("web_shell"); n != 2 || len(alerts) != 1 || alerts[0].Count != 2 {
		t.Fatalf("a plain command: %d events, alerts %+v", n, alerts)
	}
}

// Nothing that happens to the records after the first may hide the shell.
func TestAShellIsReportedWithoutItsArguments(t *testing.T) {
	reported := func(f *auditFeed, how string) {
		t.Helper()
		events, alerts := f.events("web_shell"), f.alerts("web_shell")
		if len(events) != 1 || len(alerts) != 1 || alerts[0].Count != 1 || events[0].AuditID != feedBoot+":1" {
			t.Errorf("%s: %d events, alerts %+v", how, len(events), alerts)
		}
	}
	f := siteFeed(t)
	f.syscall("donghuang_service_exec", "59", "/usr/bin/bash")
	f.process("PROCTITLE", nil)
	reported(f, "only the last record followed")
	f.at = f.at.Add(time.Minute)
	f.connect("/usr/bin/true", "127.0.0.1", 80)
	reported(f, "a minute later")

	f = siteFeed(t)
	f.syscall("donghuang_service_exec", "59", "/usr/bin/bash")
	f.at = f.at.Add(time.Minute)
	f.connect("/usr/bin/true", "127.0.0.1", 80)
	reported(f, "nothing followed")

	f = siteFeed(t)
	f.id++
	f.arguments("sh", "-c", "id")
	f.id--
	f.syscall("donghuang_service_exec", "59", "/usr/bin/bash")
	f.process("PROCTITLE", nil)
	reported(f, "the arguments came first")
}

// The kernel quotes a plain string and writes any other in hexadecimal. A file
// or an argument that only looks like hexadecimal is taken as it stands.
func TestAQuotedValueIsNotDecoded(t *testing.T) {
	letter := strings.ToUpper(hex.EncodeToString([]byte("/usr/sbin/sendmail -t -i")))
	for command, want := range map[string]int{letter: 1, `"` + letter + `"`: 0} {
		f := newAuditFeed(t)
		f.a.inventory.Assets = []inventory.Asset{{ID: "web", ObservedType: "php_fpm"}}
		f.a.mu.Lock()
		state := f.a.stateCopyLocked(f.a.effectiveCursorLocked())
		row := func(kind string, fields map[string]string) {
			fields["_TRANSPORT"], fields["_AUDIT_TYPE_NAME"], fields["_AUDIT_ID"], fields["_BOOT_ID"] = "audit", kind, "77", feedBoot
			fields["__REALTIME_TIMESTAMP"] = fmt.Sprint(f.at.UnixMicro())
			line, _ := json.Marshal(fields)
			f.a.observeAuditLocked(line, &state, f.at)
		}
		row("SYSCALL", map[string]string{"_AUDIT_FIELD_KEY": "donghuang_user_exec", "_AUDIT_FIELD_ARCH": "c000003e", "_AUDIT_FIELD_SYSCALL": "59", "_AUDIT_FIELD_SUCCESS": "yes", "_PID": "900001", "_PPID": "900000", "_EXE": "/usr/bin/dash"})
		row("EXECVE", map[string]string{"MESSAGE": `EXECVE argc=3 a0="sh" a1="-c" a2=` + command, "_AUDIT_FIELD_ARGC": "3", "_AUDIT_FIELD_A1": `"-c"`, "_AUDIT_FIELD_A2": command})
		f.a.mu.Unlock()
		mail := 0
		for _, r := range state.Sensors.Audit {
			if r.Mail {
				mail++
			}
		}
		if mail != want {
			t.Errorf("%s counts as mail: %d", command, mail)
		}
	}
}

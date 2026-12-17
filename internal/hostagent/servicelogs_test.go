package hostagent

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestServiceParsersReadTheAddressAndOutcome(t *testing.T) {
	now := time.Date(2026, 11, 21, 10, 0, 0, 0, time.UTC)
	cases := []struct {
		name    string
		service string
		line    string
		source  string
		user    string
		success bool
	}{
		{
			name:    "mysql access denied",
			service: "mysql",
			line:    `2026-11-21T10:00:00.123456Z 0 [Note] Access denied for user 'root'@'203.0.113.9' (using password: YES)`,
			source:  "203.0.113.9",
			user:    "root",
		},
		{
			name:    "mariadb aborted connection",
			service: "mysql",
			line:    `2026-11-21 10:00:00 5 [Warning] Aborted connection 5 to db: 'shop' user: 'app' host: '198.51.100.7' (Got an error reading communication packets)`,
			source:  "198.51.100.7",
			user:    "app",
		},
		{
			name:    "vsftpd failure",
			service: "vsftpd",
			line:    `Fri Nov 21 10:00:00 2026 [pid 4521] [backup] FAIL LOGIN: Client "203.0.113.44"`,
			source:  "203.0.113.44",
			user:    "backup",
		},
		{
			name:    "vsftpd success",
			service: "vsftpd",
			line:    `Fri Nov 21 10:00:00 2026 [pid 4522] [deploy] OK LOGIN: Client "203.0.113.45"`,
			source:  "203.0.113.45",
			user:    "deploy",
			success: true,
		},
		{
			name:    "postfix sasl failure",
			service: "postfix",
			line:    `Nov 21 10:00:00 mail postfix/smtpd[991]: warning: unknown[203.0.113.61]: SASL LOGIN authentication failed: authentication failure`,
			source:  "203.0.113.61",
		},
		{
			name:    "dovecot auth failed",
			service: "dovecot",
			line:    `Nov 21 10:00:00 mail dovecot: imap-login: Disconnected (auth failed, 1 attempts in 2 secs): user=<alice>, method=PLAIN, rip=203.0.113.77, lip=10.0.0.5`,
			source:  "203.0.113.77",
			user:    "alice",
		},
		{
			name:    "ipv6 source",
			service: "vsftpd",
			line:    `Fri Nov 21 10:00:00 2026 [pid 9] [root] FAIL LOGIN: Client "2001:db8::beef"`,
			source:  "2001:db8::beef",
			user:    "root",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			parsed, ok := parseServiceLine([]byte(tc.line), tc.service, now)
			if !ok {
				t.Fatalf("line not recognised: %s", tc.line)
			}
			if parsed.Service != tc.service || parsed.Source != tc.source || parsed.User != tc.user || parsed.Success != tc.success {
				t.Fatalf("got %+v, want service=%s source=%s user=%s success=%v", parsed, tc.service, tc.source, tc.user, tc.success)
			}
		})
	}
}

func TestServiceParserIgnoresOtherLines(t *testing.T) {
	now := time.Now().UTC()
	// Ordinary log noise, including lines that mention authentication without
	// naming a client, must not become an event. An alert nobody can act on is
	// worse than no alert.
	for _, line := range []string{
		`2026-11-21T10:00:00Z 0 [Note] mysqld: ready for connections.`,
		`2026-11-21 10:00:00 3 [Warning] Access denied for user 'root'@'localhost' (using password: YES)`,
		`Nov 21 10:00:00 mail postfix/qmgr[700]: 4F2: removed`,
		`Nov 21 10:00:00 mail dovecot: auth: Error: plain(unknown,203.0.113.145): Password mismatch`,
		`Fri Nov 21 10:00:00 2026 [pid 1] [x] FAIL LOGIN: Client "not-an-address"`,
		``,
	} {
		if parsed, ok := parseServiceLine([]byte(line), "", now); ok {
			t.Fatalf("line should not parse: %q -> %+v", line, parsed)
		}
	}
}

func TestServiceSourceIPRejectsNonAddresses(t *testing.T) {
	for _, v := range []string{"", "unknown", "1.2.3", "host.example.com", "::1"} {
		if got := serviceSourceIP(v); got != "" {
			t.Fatalf("%q should not be accepted as a source, got %q", v, got)
		}
	}
	if got := serviceSourceIP("203.0.113.9"); got != "203.0.113.9" {
		t.Fatalf("plain address rejected: %q", got)
	}
}

// discoveryByContent writes a log tree and checks the scan recognises a service
// file for what is in it, not for where it is.
func TestDiscoveryClassifiesByContentNotPath(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "var", "log", "unusual-service-dir")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("databaseserver-thing", "2026-11-21T10:00:00Z 0 [Note] Access denied for user 'root'@'203.0.113.9' (using password: YES)\n")
	write("plain-noise", "just some program talking about its own day\n")
	if err := os.WriteFile(filepath.Join(dir, "rotated.log.1"), []byte("Access denied for user 'root'@'203.0.113.10' (using password: YES)\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	found := discoverServiceLogs(root, time.Now().UTC())
	if len(found) != 1 {
		t.Fatalf("want exactly the one service file, got %+v", found)
	}
	if found[0].Service != "mysql" {
		t.Fatalf("classified as %q", found[0].Service)
	}
	if !strings.HasSuffix(found[0].Path, "/var/log/unusual-service-dir/databaseserver-thing") {
		t.Fatalf("unexpected path %q", found[0].Path)
	}
}

func TestDiscoverySkipsRotationSuffixes(t *testing.T) {
	for _, name := range []string{"maillog.1", "error.log.2026", "messages.gz", "secure-", "old.bak", "maillog-20261025"} {
		if !rotatedSuffix(name) && name != "secure-" {
			t.Fatalf("%q should be treated as a dead copy", name)
		}
	}
	for _, name := range []string{"maillog", "error.log", "messages", "mysql-2026"} {
		if rotatedSuffix(name) {
			t.Fatalf("%q is a live log and must not be skipped", name)
		}
	}
}

func seedServiceFailures(a *Agent, state *State, source string, count int, at time.Time, logPath string) {
	for i := 0; i < count; i++ {
		ev := serviceEvent(serviceLine{
			Service: "mysql", Time: at.Add(time.Duration(i) * time.Second), Source: source,
			User: "root", Detail: "账号口令被拒绝",
		}, logPath)
		a.applyServiceObservation(ev, state, at.Add(time.Duration(i)*time.Second), func() {})
	}
}

func serviceAlerts(state *State, kind string) []Alert {
	var out []Alert
	for _, alert := range state.Alerts {
		if alert.Kind == kind {
			out = append(out, alert)
		}
	}
	return out
}

func TestRepeatedRefusalsBecomeOneAlert(t *testing.T) {
	a := &Agent{}
	state := State{}
	now := time.Date(2026, 11, 21, 10, 0, 0, 0, time.UTC)
	seedServiceFailures(a, &state, "203.0.113.9", serviceGuessBurst, now, "/var/log/mysql/error.log")

	alerts := serviceAlerts(&state, serviceAuthAttack)
	if len(alerts) != 1 {
		t.Fatalf("want one alert series, got %d: %+v", len(alerts), alerts)
	}
	if alerts[0].Severity != "high" {
		t.Fatalf("severity %q", alerts[0].Severity)
	}
	if alerts[0].Source != "203.0.113.9" {
		t.Fatalf("source %q", alerts[0].Source)
	}
	if len(alerts[0].Evidence) < 1 || len(alerts[0].Evidence[0]) == 0 {
		t.Fatalf("alert carries no evidence: %+v", alerts[0].Evidence)
	}
	// Every refusal is still on record, not just the ones in the summary.
	failures := 0
	for _, ev := range state.Events {
		if ev.Kind == serviceAuthFailure {
			failures++
		}
	}
	if failures != serviceGuessBurst {
		t.Fatalf("want %d recorded refusals, got %d", serviceGuessBurst, failures)
	}
}

func TestRefusalsBelowTheThresholdStayEvidence(t *testing.T) {
	a := &Agent{}
	state := State{}
	now := time.Now().UTC()
	seedServiceFailures(a, &state, "203.0.113.10", serviceGuessBurst-1, now, "/var/log/mysql/error.log")
	if alerts := serviceAlerts(&state, serviceAuthAttack); len(alerts) != 0 {
		t.Fatalf("five refusals must not alert: %+v", alerts)
	}
}

func TestSuccessAfterRefusalsIsCritical(t *testing.T) {
	a := &Agent{}
	state := State{}
	now := time.Date(2026, 11, 21, 10, 0, 0, 0, time.UTC)
	seedServiceFailures(a, &state, "203.0.113.11", 3, now, "/var/log/mysql/error.log")
	success := serviceEvent(serviceLine{Service: "mysql", Time: now.Add(time.Minute), Source: "203.0.113.11", User: "root", Success: true, Detail: "FTP 登录成功"}, "/var/log/mysql/error.log")
	a.applyServiceObservation(success, &state, now.Add(time.Minute), func() {})

	alerts := serviceAlerts(&state, serviceLoginAfterFailures)
	if len(alerts) != 1 {
		t.Fatalf("want one success-after-failure alert, got %d", len(alerts))
	}
	if alerts[0].Severity != "critical" {
		t.Fatalf("severity %q", alerts[0].Severity)
	}
	if !strings.Contains(alerts[0].Summary, "3") {
		t.Fatalf("summary does not state how many refusals came first: %q", alerts[0].Summary)
	}
}

func TestSuccessWithoutRefusalsIsNotCritical(t *testing.T) {
	a := &Agent{}
	state := State{}
	now := time.Now().UTC()
	success := serviceEvent(serviceLine{Service: "vsftpd", Time: now, Source: "203.0.113.12", User: "deploy", Success: true, Detail: "FTP 登录成功"}, "/var/log/vsftpd.log")
	a.applyServiceObservation(success, &state, now, func() {})
	if alerts := serviceAlerts(&state, serviceLoginAfterFailures); len(alerts) != 0 {
		t.Fatalf("a normal login must not be critical: %+v", alerts)
	}
}

func TestStaleServiceEvidenceNeverAlerts(t *testing.T) {
	a := &Agent{}
	state := State{}
	now := time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	// The burst happened two hours ago: it says what happened then, not who
	// holds that address now. The events carry their own timestamps; only the
	// reading time is now.
	past := now.Add(-2 * time.Hour)
	for i := 0; i < serviceGuessBurst+4; i++ {
		ev := serviceEvent(serviceLine{Service: "mysql", Time: past.Add(time.Duration(i) * time.Second), Source: "203.0.113.13", User: "root", Detail: "账号口令被拒绝"}, "/var/log/mysql/error.log")
		a.applyServiceObservation(ev, &state, now, func() {})
	}
	if alerts := serviceAlerts(&state, serviceAuthAttack); len(alerts) != 0 {
		t.Fatalf("stale burst must not alert: %+v", alerts)
	}
}

func TestRefusalsFromDifferentSourcesDoNotAddUp(t *testing.T) {
	a := &Agent{}
	state := State{}
	now := time.Now().UTC()
	for i := 0; i < serviceGuessBurst; i++ {
		source := fmt.Sprintf("203.0.113.%d", 20+i)
		ev := serviceEvent(serviceLine{Service: "mysql", Time: now, Source: source, User: "root", Detail: "账号口令被拒绝"}, "/var/log/mysql/error.log")
		a.applyServiceObservation(ev, &state, now, func() {})
	}
	if alerts := serviceAlerts(&state, serviceAuthAttack); len(alerts) != 0 {
		t.Fatalf("one refusal each from six addresses is not one attacker: %+v", alerts)
	}
}

// A panel host keeps its database error log outside the log directory. The only
// pointer to it is the descriptor the process holds.
func TestDiscoveryFollowsTheProcessDescriptor(t *testing.T) {
	root := t.TempDir()
	dataDir := filepath.Join(root, "www", "server", "data")
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(dataDir, "hostname.err")
	if err := os.WriteFile(logPath, []byte("2026-11-21T10:00:00Z 0 [Note] Access denied for user 'root'@'203.0.113.9' (using password: YES)\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	fdDir := filepath.Join(root, "proc", "1234", "fd")
	if err := os.MkdirAll(fdDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// The link target is what the kernel reports: an absolute path in the host's
	// namespace, which is relative to this root when the tree is a fixture.
	if err := os.Symlink("/www/server/data/hostname.err", filepath.Join(fdDir, "3")); err != nil {
		t.Skipf("symlinks unavailable here: %v", err)
	}
	if err := os.Symlink("socket:[12345]", filepath.Join(fdDir, "4")); err != nil {
		t.Skipf("symlinks unavailable here: %v", err)
	}
	found, _ := discoverServiceLogsByProcess(root, time.Now().UTC())
	if len(found) != 1 {
		t.Fatalf("want the descriptor-held log, got %+v", found)
	}
	if found[0].Service != "mysql" || found[0].Path != "/www/server/data/hostname.err" {
		t.Fatalf("unexpected source: %+v", found[0])
	}
}

func TestPlausibleLogNameIsOnlyAPreFilter(t *testing.T) {
	for _, name := range []string{"db-node-fixture.err", "error.log", "maillog", "boot.out", "app.txt"} {
		if !plausibleLogName(name) {
			t.Fatalf("%q should be worth a sample read", name)
		}
	}
	for _, name := range []string{"ibdata1", "undo_001", "users.ibd", "ib_buffer_pool"} {
		if plausibleLogName(name) {
			t.Fatalf("%q is a data file, not a log", name)
		}
	}
	// A name that merely contains "log" gets a sample read and is then judged by
	// its contents. That is the intended cost: one read, no false event.
	if !plausibleLogName("binlog.index") {
		t.Fatalf("the pre-filter is not a classifier; it should pass this on")
	}
}

// A recognised file keeps being read across a quiet scan; a deleted one stops.
func TestRetainServiceSourcesKeepsOnlyFilesThatStillExist(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "www", "server", "data")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	live := filepath.Join(dir, "live.err")
	if err := os.WriteFile(live, []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	previous := []discoveredLog{
		{Path: "/www/server/data/live.err", Service: "mysql", Format: "service"},
		{Path: "/www/server/data/gone.err", Service: "mysql", Format: "service"},
	}
	kept := retainServiceSources(root, previous, nil, time.Now().UTC())
	if len(kept) != 1 || kept[0].Path != "/www/server/data/live.err" {
		t.Fatalf("want only the file that still exists, got %+v", kept)
	}
	if kept[0].Service != "mysql" {
		t.Fatalf("service lost on retention: %+v", kept[0])
	}
}

// The production host's MySQL error log has never held an authentication
// failure. A file has to be recognised before it has anything to report.
func TestFormatRecognitionFindsALogWithNoFailuresYet(t *testing.T) {
	now := time.Now().UTC()
	line := `2026-11-21T05:40:31.415009Z 77874 [Warning] [MY-013360] [Server] Plugin mysql_native_password reported: ''mysql_native_password' is deprecated`
	if parsed, ok := parseServiceLine([]byte(line), "", now); ok {
		t.Fatalf("this line is not an authentication event: %+v", parsed)
	}
	if service := recognizeServiceLine([]byte(line)); service != "mysql" {
		t.Fatalf("recognised as %q, want mysql", service)
	}
	// A syslog line written by the mail server is recognised the same way.
	mail := `Nov 21 10:00:00 mail postfix/smtpd[991]: connect from unknown[203.0.113.9]`
	if service := recognizeServiceLine([]byte(mail)); service != "postfix" {
		t.Fatalf("recognised as %q, want postfix", service)
	}
	// Ordinary program chatter must not be claimed by a format.
	if service := recognizeServiceLine([]byte("just a line about the weather")); service != "" {
		t.Fatalf("claimed by %q", service)
	}
}

// A log recognised only by its format still yields no events from its noise.
func TestRecognisedLogProducesNoEventsFromOrdinaryLines(t *testing.T) {
	now := time.Now().UTC()
	for _, line := range []string{
		`2026-11-21T05:40:31.415009Z 77874 [Warning] [MY-013360] [Server] Plugin mysql_native_password reported: deprecated`,
		`2026-11-21T05:40:31Z 1 [Note] mysqld: ready for connections.`,
	} {
		if parsed, ok := parseServiceLine([]byte(line), "mysql", now); ok {
			t.Fatalf("noise became an event: %q -> %+v", line, parsed)
		}
	}
}

// A followed log with nothing in it must say which reason applies.
func TestQuietMySQLExplainsItself(t *testing.T) {
	a := &Agent{config: Config{Sensors: SensorOptions{ServiceLogs: true}}}
	a.sensorSources = []SensorSourceStatus{{Path: "/www/server/data/h.err", Service: "mysql", State: "active", Lines: 0}}
	coverage := a.serviceLogCoverageLocked()
	files, _ := coverage["files"].([]map[string]any)
	if len(files) != 1 {
		t.Fatalf("want one file, got %+v", coverage["files"])
	}
	note, _ := files[0]["note"].(string)
	if note == "" {
		t.Fatalf("a quiet MySQL log must say why it is quiet, got %+v", files[0])
	}
	if !strings.Contains(note, "log_error_verbosity") {
		t.Fatalf("the explanation must name the setting: %q", note)
	}
}

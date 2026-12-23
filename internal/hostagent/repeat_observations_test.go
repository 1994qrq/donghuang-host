package hostagent

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// auditFeed writes kernel record groups the way journald delivers them: one
// line per record, each through Process, with the collector's own flush calls.
type auditFeed struct {
	t    *testing.T
	a    *Agent
	at   time.Time
	id   int
	line int
}

const feedBoot = "f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0"

func newAuditFeed(t *testing.T) *auditFeed {
	t.Helper()
	c := DefaultConfig()
	c.Sensors.WebRoots = []string{"/srv/site"}
	a, err := New(c, t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	cleanupTestReadModels(t, a)
	if err = a.InitSensors(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	f := &auditFeed{t: t, a: a, at: time.Now().UTC().Truncate(time.Second)}
	a.state.Sensors.LearningUntil = time.Time{}
	a.sensorBootID = feedBoot
	if err = a.FlushCursor(f.at, true); err != nil {
		t.Fatal(err)
	}
	a.lastCursorPersist = f.at
	return f
}

func (f *auditFeed) process(kind string, fields map[string]string) {
	f.t.Helper()
	f.line++
	row := map[string]string{"_TRANSPORT": "audit", "_AUDIT_TYPE_NAME": kind, "_AUDIT_ID": fmt.Sprint(f.id), "_BOOT_ID": feedBoot, "_SYSTEMD_UNIT": ""}
	for k, v := range fields {
		row[k] = v
	}
	if err := f.a.Process(context.Background(), journalLine(f.line, f.at, "", row), f.at); err != nil {
		f.t.Fatal(err)
	}
}

func (f *auditFeed) syscall(key, call, exe string) {
	f.t.Helper()
	f.id++
	f.process("SYSCALL", map[string]string{"_AUDIT_FIELD_KEY": key, "_AUDIT_FIELD_ARCH": "c000003e", "_AUDIT_FIELD_SYSCALL": call, "_AUDIT_FIELD_SUCCESS": "yes", "_PID": "900001", "_PPID": "900000", "_UID": "33", "_EXE": exe})
}

const feedPHP = "/usr/sbin/php-fpm8.3"

func (f *auditFeed) write(exe, p string) {
	f.t.Helper()
	f.syscall("donghuang_web_write", "257", exe)
	f.process("PATH", map[string]string{"_AUDIT_FIELD_NAME": filepath.ToSlash(filepath.Dir(p)) + "/"})
	f.process("PATH", map[string]string{"_AUDIT_FIELD_NAME": p})
	f.process("PROCTITLE", nil)
}

func (f *auditFeed) connect(exe string, address string, port int) {
	f.t.Helper()
	var ip [4]byte
	fmt.Sscanf(address, "%d.%d.%d.%d", &ip[0], &ip[1], &ip[2], &ip[3])
	f.syscall("donghuang_connect", "42", exe)
	f.process("SOCKADDR", map[string]string{"_AUDIT_FIELD_SADDR": "0200" + fmt.Sprintf("%04x", port) + hex.EncodeToString(ip[:]) + strings.Repeat("0", 16)})
	f.process("PROCTITLE", nil)
}

func (f *auditFeed) script(p string) {
	f.t.Helper()
	f.syscall("donghuang_user_exec", "59", "/usr/bin/dash")
	f.process("EXECVE", map[string]string{"_AUDIT_FIELD_A1": p})
	f.process("PROCTITLE", nil)
}

// wait lets time pass with nothing but the collector's regular flush.
func (f *auditFeed) wait(d time.Duration) {
	f.t.Helper()
	f.at = f.at.Add(d)
	if err := f.a.FlushCursor(f.at, false); err != nil {
		f.t.Fatal(err)
	}
}

func (f *auditFeed) saves(reason string) uint64 {
	writes, _ := f.a.persistence.saveReasons()
	return writes[reason]
}

func (f *auditFeed) alerts(kind string) []Alert {
	f.t.Helper()
	f.a.mu.Lock()
	defer f.a.mu.Unlock()
	out := []Alert{}
	for _, alert := range f.a.state.Alerts {
		if alert.Kind == kind {
			out = append(out, alert)
		}
	}
	return out
}

// evidenceFor finds the saved alert that names p in its evidence.
func (f *auditFeed) evidenceFor(kind, p string) *Alert {
	f.t.Helper()
	f.a.mu.Lock()
	defer f.a.mu.Unlock()
	ids := map[string]bool{}
	for _, e := range f.a.state.Events {
		if e.Kind == kind && e.Path == p {
			ids[e.ID] = true
		}
	}
	for i := range f.a.state.Alerts {
		for _, id := range f.a.state.Alerts[i].Evidence {
			if ids[id] {
				alert := f.a.state.Alerts[i]
				return &alert
			}
		}
	}
	return nil
}

func cacheFile(i int) string {
	return fmt.Sprintf("/srv/site/data/temp/_cache/cache_%032x.php", i+0x1a2b3c)
}

// The case that cost 288 GB in three days: an application rewriting its own
// cached PHP every second. A script somebody else drops into the same
// directory halfway through has to be saved at once, on an alert of its own.
func TestCacheRewriteStormDoesNotHideANewScript(t *testing.T) {
	f := newAuditFeed(t)
	const seconds = 3600
	dropped := "/srv/site/data/temp/_cache/upload.php"
	for i := 0; i < seconds; i++ {
		p := cacheFile(i % 4)
		f.write(feedPHP, p) // unlink
		f.write(feedPHP, p) // create
		if i == seconds/2 {
			before := f.saves("journal_security")
			f.write(feedPHP, dropped)
			if f.saves("journal_security") != before+1 {
				t.Fatal("the new script waited for a checkpoint")
			}
			if f.evidenceFor("web_script_write", dropped) == nil {
				t.Fatal("the new script is not on disk as evidence")
			}
		}
		f.wait(time.Second)
	}
	f.wait(4 * time.Minute)
	if n := len(f.a.state.Events); n > 400 {
		t.Fatalf("%d events kept for one cache directory", n)
	}
	if n := f.saves("journal_security"); n > 8 {
		t.Fatalf("%d immediate saves for one cache directory", n)
	}
	alert := f.evidenceFor("web_script_write", dropped)
	if alert == nil || alert.Severity != "high" {
		t.Fatalf("the new script lost its evidence during the storm: %+v", alert)
	}
	if alert.Count > 3 {
		t.Fatalf("the new script is buried among %d other writes", alert.Count)
	}
	total := 0
	for _, kind := range []string{"web_script_write", "web_script_rewrite"} {
		for _, alert := range f.alerts(kind) {
			total += alert.Count
		}
	}
	if total != 2*seconds+1 {
		t.Fatalf("counted %d writes, want %d", total, 2*seconds+1)
	}
	if n := len(f.alerts("web_script_rewrite")); n != 1 {
		t.Fatalf("%d alerts for one application rewriting its cache", n)
	}
}

func (f *auditFeed) restart() {
	f.t.Helper()
	if err := f.a.FlushCursor(f.at, true); err != nil {
		f.t.Fatal(err)
	}
	b, err := New(f.a.config, filepath.Dir(f.a.path), false)
	if err != nil {
		f.t.Fatal(err)
	}
	cleanupTestReadModels(f.t, b)
	b.sensorRoot, b.sensorBootID = f.a.sensorRoot, feedBoot
	b.lastCursorPersist = f.at
	f.a = b
}

func TestCacheRewriteStormContinuesQuietlyAfterRestart(t *testing.T) {
	f := newAuditFeed(t)
	for i := 0; i < 120; i++ {
		f.write(feedPHP, cacheFile(i%4))
		f.wait(time.Second)
	}
	for i := 0; i < 40; i++ {
		f.write(feedPHP, cacheFile(0))
		f.wait(time.Second)
	}
	f.restart()
	for i := 0; i < 300; i++ {
		f.write(feedPHP, cacheFile(0))
		f.wait(time.Second)
	}
	if n := f.saves("journal_security"); n != 0 {
		t.Fatalf("a restart made known rewriting news again: %d immediate saves", n)
	}
	before := f.saves("journal_security")
	f.write(feedPHP, "/srv/site/data/temp/_cache/x.php")
	if f.saves("journal_security") != before+1 || f.evidenceFor("web_script_write", "/srv/site/data/temp/_cache/x.php") == nil {
		t.Fatal("a new script after the restart was not saved at once")
	}
}

// Many applications add a new cache file for every page instead of rewriting a
// few. Every file stays on record, but the alert for real changes stays short.
func TestSeriesOfGeneratedScriptsKeepsOddOnesApart(t *testing.T) {
	f := newAuditFeed(t)
	page := func(i int) string {
		sum := sensorID(fmt.Sprint(i))
		return "/srv/site/runtime/cache/" + sum[:2] + "/" + sum[2:] + ".php"
	}
	for i := 0; i < 1800; i++ {
		f.write(feedPHP, page(i))
		f.wait(time.Second)
	}
	odd := "/srv/site/runtime/cache/" + sensorID("0")[:2] + "/conf.php"
	before := f.saves("journal_security")
	f.write(feedPHP, odd)
	if f.saves("journal_security") != before+1 || f.evidenceFor("web_script_write", odd) == nil {
		t.Fatal("a script that does not look like its neighbours was filed with them")
	}
	f.wait(4 * time.Minute)
	if n := f.saves("journal_security"); n > 12 {
		t.Fatalf("%d immediate saves for generated cache files", n)
	}
	seen := map[string]bool{}
	f.a.mu.Lock()
	for _, e := range f.a.state.Events {
		seen[e.Path] = true
	}
	f.a.mu.Unlock()
	for i := 0; i < 1800; i++ {
		if !seen[page(i)] {
			t.Fatalf("new file %d left no record", i)
		}
	}
}

func TestChangedScriptIsNewsAgain(t *testing.T) {
	f := newAuditFeed(t)
	p := "/srv/site/index.php"
	f.write(feedPHP, p)
	f.wait(time.Hour)
	before := f.saves("journal_security")
	f.write(feedPHP, p)
	if f.saves("journal_security") != before+1 || len(f.alerts("web_script_write")) != 2 {
		t.Fatal("a later change by the same program was treated as known")
	}
}

func TestAnotherProgramWritingAKnownPathIsNews(t *testing.T) {
	f := newAuditFeed(t)
	for i := 0; i < 100; i++ {
		f.write(feedPHP, cacheFile(0))
		f.wait(time.Second)
	}
	before := f.saves("journal_security")
	f.write("/usr/bin/curl", cacheFile(0))
	if f.saves("journal_security") != before+1 {
		t.Fatal("a different writer was taken for the application")
	}
	alerts := f.alerts("web_script_write")
	if len(alerts) == 0 || alerts[len(alerts)-1].Severity != "high" {
		t.Fatal("a different writer raised nothing")
	}
}

// A flood of unrelated new scripts may not save the state for every one of
// them, but nothing it brought may be missing after the checkpoint.
func TestUrgentSavesAreBoundedWithoutDroppingEvidence(t *testing.T) {
	f := newAuditFeed(t)
	names := strings.Fields("alpha bravo charlie delta echo foxtrot golf hotel india juliett kilo lima mike november oscar papa quebec romeo sierra tango uniform victor whiskey xray yankee zulu")
	for _, n := range names {
		f.write(feedPHP, "/srv/site/plugins/shop/class-"+n+".php")
	}
	if n := f.saves("journal_security"); n > 12 {
		t.Fatalf("%d immediate saves for one update", n)
	}
	f.wait(3 * time.Minute)
	for _, n := range names {
		if f.evidenceFor("web_script_write", "/srv/site/plugins/shop/class-"+n+".php") == nil {
			t.Fatal("lost evidence for", n)
		}
	}
}

func TestReportLostWithAFailedSaveIsReportedAgain(t *testing.T) {
	f := newAuditFeed(t)
	p := "/srv/site/late.php"
	now := f.at
	state := f.a.stateCopyLocked("")
	ev := Event{ID: "one", Kind: "web_script_write", Sensor: "auditd", Source: "local", Path: p, Time: now, UID: "33"}
	f.a.fileObservationLocked(&state, ev, "high", now)
	// The state that held the first report never reached the disk.
	state = f.a.stateCopyLocked("")
	ev.ID, ev.Time = "two", now.Add(time.Second)
	f.a.urgentEvidence = false
	f.a.fileObservationLocked(&state, ev, "high", ev.Time)
	if !f.a.urgentEvidence || len(state.Alerts) != 1 {
		t.Fatal("a report that was never saved counts as known")
	}
}

func TestSmallAppendsKeepWorkingDuringAStorm(t *testing.T) {
	f := newAuditFeed(t)
	for i := 0; i < 60; i++ {
		f.write(feedPHP, cacheFile(0))
		f.wait(time.Second)
	}
	if err := f.a.FlushCursor(f.at, true); err != nil {
		t.Fatal(err)
	}
	full, small := f.a.persistence.writes.Load(), f.a.persistence.deltaEvents.Load()
	for i := 0; i < 5; i++ {
		f.write(feedPHP, cacheFile(0))
		f.line++
		message := fmt.Sprintf("Failed password for invalid user admin from 203.0.113.%d port 50231 ssh2", 10+i)
		if err := f.a.Process(context.Background(), journalLine(f.line, f.at, message, nil), f.at); err != nil {
			t.Fatal(err)
		}
	}
	if f.a.persistence.writes.Load() != full {
		t.Fatalf("counting repeats forced %d full saves; fallbacks %v", f.a.persistence.writes.Load()-full, f.a.persistence.deltaFallbackStatus())
	}
	if f.a.persistence.deltaEvents.Load() == small {
		t.Fatal("nothing was appended")
	}
	count := f.alerts("web_script_rewrite")[0].Count
	f.restart()
	if got := f.alerts("web_script_rewrite")[0].Count; got != count+5 {
		t.Fatalf("the checkpoint saved %d repeats, want %d", got, count+5)
	}
}

func TestClosedRepeatsStayClosedUntilTheNextSample(t *testing.T) {
	f := newAuditFeed(t)
	for i := 0; i < 60; i++ {
		f.write(feedPHP, cacheFile(0))
		f.wait(time.Second)
	}
	f.wait(time.Minute)
	first := f.alerts("web_script_rewrite")[0]
	f.a.state.Reviews[first.ID] = AlertReview{Status: "resolved", Time: f.at}
	for i := 0; i < 60; i++ {
		f.write(feedPHP, cacheFile(0))
		f.wait(time.Second)
	}
	if got := f.alerts("web_script_rewrite"); len(got) != 1 || got[0].Count != first.Count {
		t.Fatal("closing an alert about ongoing rewriting lasted a second")
	}
	for i := 0; i < 600; i++ {
		f.write(feedPHP, cacheFile(0))
		f.wait(time.Second)
	}
	alerts := f.alerts("web_script_rewrite")
	if len(alerts) != 2 {
		t.Fatalf("rewriting that goes on must come back: %d alerts", len(alerts))
	}
	said := false
	for _, e := range f.a.state.Events {
		said = said || e.ID == alerts[1].Evidence[0] && strings.Contains(e.Detail, "次")
	}
	if !said {
		t.Fatal("the new alert does not say how many writes it stands for")
	}
}

func TestRepeatedScriptRunsAreCounted(t *testing.T) {
	f := newAuditFeed(t)
	for i := 0; i < 1200; i++ {
		f.script("/tmp/worker.sh")
		f.wait(time.Second)
	}
	if n := f.saves("journal_security"); n > 4 {
		t.Fatalf("%d immediate saves for one script", n)
	}
	before := f.saves("journal_security")
	f.script("/tmp/other.sh")
	if f.saves("journal_security") != before+1 || f.evidenceFor("temporary_script", "/tmp/other.sh") == nil {
		t.Fatal("another script was not saved at once")
	}
	f.wait(4 * time.Minute)
	total := 0
	for _, alert := range f.alerts("temporary_script") {
		total += alert.Count
	}
	if total != 1201 {
		t.Fatalf("counted %d runs, want 1201", total)
	}
}

// The emergency rules only accept a shell event from the last half hour, so
// counting may not make a shell that keeps coming back disappear from them.
func TestRepeatedShellStaysVisibleToEmergencyRules(t *testing.T) {
	f := newAuditFeed(t)
	state := f.a.stateCopyLocked("")
	saved, last := 0, f.at
	for i := 0; i < 4*3600; i += 5 {
		at := f.at.Add(time.Duration(i) * time.Second)
		f.a.urgentEvidence = false
		f.a.fileObservationLocked(&state, Event{ID: fmt.Sprint("shell-", i), Kind: "web_shell", Sensor: "auditd", Source: "local", Path: "/usr/bin/dash", Time: at, AssetIDs: []string{"web"}, AuditID: fmt.Sprint(i)}, "high", at)
		if f.a.urgentEvidence {
			saved++
		}
		if e := state.Events[len(state.Events)-1]; e.Kind == "web_shell" && e.Time.After(last) {
			last = e.Time
		}
		if at.Sub(last) > repeatWindow {
			t.Fatalf("no shell evidence for %s", at.Sub(last))
		}
	}
	if saved < 20 || saved > 40 {
		t.Fatalf("%d immediate saves in four hours of shells", saved)
	}
}

func TestRepeatedConnectionsLeaveRoomForANewDestination(t *testing.T) {
	f := newAuditFeed(t)
	state := f.a.stateCopyLocked("")
	saved := 0
	connect := func(i int, address string) {
		at := f.at.Add(time.Duration(i) * time.Second)
		f.a.urgentEvidence = false
		f.a.fileObservationLocked(&state, Event{ID: fmt.Sprint("egress-", i, address), Kind: "web_egress", Sensor: "auditd", Source: "local", Path: feedPHP, Destination: address, Port: 3306, Time: at, AssetIDs: []string{"web"}, CausalIDs: []string{fmt.Sprint("cause-", i)}}, "medium", at)
		if f.a.urgentEvidence {
			saved++
		}
	}
	for i := 0; i < 3600; i++ {
		connect(i, "10.0.0.5")
		if i == 1800 {
			before := saved
			connect(i, "198.51.100.77")
			if saved != before+1 {
				t.Fatal("a new destination waited")
			}
		}
	}
	if saved > 3 {
		t.Fatalf("%d immediate saves for one database", saved)
	}
	kept := false
	for _, alert := range state.Alerts {
		kept = kept || stringIn(alert.Evidence, "egress-1800198.51.100.77")
	}
	if !kept {
		t.Fatal("the new destination was pushed out of the evidence")
	}
}

func TestUploadIntoASeriesStillLinks(t *testing.T) {
	now := time.Now().UTC()
	ref := strings.Repeat("a", 32) + ":17"
	u := Event{ID: "req", Kind: "upload_request_evidence", Time: now, AssetIDs: []string{"web"}, VHost: "a.example", UploadRef: "request-one", UploadStart: now.Add(-time.Second), UploadPID: 111, UploadPath: "/srv/site/a.py", UploadAuditID: ref}
	w := Event{ID: "write", Kind: siteRewriteKind, Sensor: "auditd", Time: now, AssetIDs: []string{"web"}, PID: 111, Path: u.UploadPath, AuditID: ref}
	a := new(Agent)
	surfaces := []webSurface{{AssetID: "web", Root: "/srv/site", Names: []string{"a.example"}}}
	a.webSurfaces.Store(&surfaces)
	for _, pair := range [][2]Event{{u, w}, {w, u}} {
		state := State{Events: []Event{pair[0], pair[1]}}
		a.correlateUploadLocked(&state, pair[1], now)
		if len(state.Alerts) != 1 || state.Alerts[0].Kind != "web_upload_script" {
			t.Fatal("an upload was missed because its file name looks generated")
		}
	}
}

func TestScriptSeriesNames(t *testing.T) {
	for p, want := range map[string]string{
		"/srv/site/_cache/cache_3f786850e387550fdab836ed7e6dc881.php":                    "/srv/site/_cache/cache_#.php",
		"/srv/site/runtime/cache/3f/786850e387550fdab836ed7e6dc881.php":                  "/srv/site/runtime/cache/#/#.php",
		"/srv/site/storage/framework/views/da39a3ee5e6b4b0d3255bfef95601890afd80709.php": "/srv/site/storage/framework/views/#.php",
		"/srv/site/upload.php":                    "/srv/site/upload.php",
		"/srv/site/wp-content/plugins/x/main.php": "/srv/site/wp-content/plugins/x/main.php",
		"/srv/site/.php":                          "/srv/site/.php",
		"/srv/site/report-20261223.php":           "/srv/site/report-#.php",
	} {
		if got := scriptSeries(p); got != want {
			t.Errorf("%s: %s, want %s", p, got, want)
		}
	}
}

func TestRepeatMemoryIsBounded(t *testing.T) {
	r := newRepeatObservations(nil)
	saved := func(string) (bool, bool) { return true, true }
	now := time.Now()
	for i := 0; i < 3*maxRepeatKeys; i++ {
		r.observe(Event{ID: fmt.Sprint(i), Kind: "web_script_write", Path: fmt.Sprintf("/srv/site/%x/n%dq.php", i, i), Time: now.Add(time.Duration(i) * time.Second)}, saved)
	}
	if len(r.targets) > maxRepeatKeys || len(r.series) > maxWriteSeries {
		t.Fatal("unbounded", len(r.targets), len(r.series))
	}
	if r.targets[repeatKey(Event{Kind: "web_script_write", Path: fmt.Sprintf("/srv/site/%x/n%dq.php", 3*maxRepeatKeys-1, 3*maxRepeatKeys-1)})] == nil {
		t.Fatal("the newest entry was dropped")
	}
	if _, err := json.Marshal(State{}); err != nil {
		t.Fatal(err)
	}
}

// One rename names two files. When the temporary one is only counted and the
// final one is kept, the kept one still needs the record of their shared call.
func TestKeptRepeatStillHasItsAuditRecord(t *testing.T) {
	f := newAuditFeed(t)
	for n := range 90 {
		temporary := fmt.Sprintf("/srv/site/cache/2245023265ae4cf87d02c8b6ba991139.php.%013x.tmp.php", 0x6b2b960d65332+n)
		f.write(feedPHP, temporary)
		f.syscall("donghuang_web_write", "82", feedPHP)
		f.process("PATH", map[string]string{"_AUDIT_FIELD_NAME": temporary})
		f.process("PATH", map[string]string{"_AUDIT_FIELD_NAME": "/srv/site/cache/2245023265ae4cf87d02c8b6ba991139.php"})
		f.process("PROCTITLE", nil)
		f.wait(time.Minute)
	}
	f.a.mu.Lock()
	defer f.a.mu.Unlock()
	known := map[string]bool{}
	for _, ev := range f.a.state.Events {
		known[ev.ID] = true
	}
	for _, ev := range f.a.state.Events {
		for _, id := range ev.CausalIDs {
			if !known[id] {
				t.Errorf("%s %s has lost its audit record", ev.Kind, ev.Path)
			}
		}
	}
	for _, alert := range f.a.state.Alerts {
		for _, id := range alert.Evidence {
			if !known[id] {
				t.Errorf("alert %s refers to evidence that is gone", alert.Kind)
			}
		}
	}
}

// A dozen ordinary edits must not turn a page into something that is only
// counted from then on. That would hide the one edit that matters.
func TestPageEditedManyTimesIsStillNews(t *testing.T) {
	f := newAuditFeed(t)
	p := "/srv/site/wp-config.php"
	reported := func(when string) {
		t.Helper()
		before := f.saves("journal_security")
		f.write(feedPHP, p)
		if f.saves("journal_security") != before+1 {
			t.Fatal(when, "was not saved at once")
		}
		alerts := f.alerts("web_script_write")
		f.a.mu.Lock()
		last := f.a.state.Events[len(f.a.state.Events)-1]
		f.a.mu.Unlock()
		if last.Path != p || last.Kind != "web_script_write" || !stringIn(alerts[len(alerts)-1].Evidence, last.ID) || alerts[len(alerts)-1].Severity != "high" {
			t.Fatal(when, "is not on a high alert")
		}
	}
	for i := range 20 {
		reported(fmt.Sprint("edit ", i))
		f.wait(2 * time.Hour)
	}
	// Also when one of them was a long burst.
	for range 100 {
		f.write(feedPHP, p)
		f.wait(time.Second)
	}
	f.wait(2 * time.Hour)
	reported("an edit after the burst")
	f.wait(2 * time.Hour)
	f.restart()
	reported("an edit after a restart")
}

// An upload that replaces a script the site itself keeps rewriting is tied to
// its request, whichever of the two records arrives first.
func TestUploadOverACountedScriptStillLinks(t *testing.T) {
	for _, requestFirst := range []bool{false, true} {
		f := newAuditFeed(t)
		p := cacheFile(0)
		surfaces := []webSurface{{AssetID: "web", Root: "/srv/site", Names: []string{"a.example"}}}
		f.a.webSurfaces.Store(&surfaces)
		state := f.a.stateCopyLocked("")
		write := func(n int) Event {
			f.at = f.at.Add(time.Second)
			record := Event{ID: fmt.Sprint("record-", n), Kind: "audit_record", Sensor: "auditd", Time: f.at}
			f.a.addObservationLocked(&state, record, "")
			ev := Event{ID: fmt.Sprint("write-", n), Kind: "web_script_write", Sensor: "auditd", Source: "local", Time: f.at, AssetIDs: []string{"web"}, PID: 111, Path: p, AuditID: strings.Repeat("a", 32) + ":" + fmt.Sprint(n), CausalIDs: []string{record.ID}}
			ev = f.a.fileObservationLocked(&state, ev, "high", f.at)
			f.a.correlateUploadLocked(&state, ev, f.at)
			return ev
		}
		for i := range 60 {
			write(i)
		}
		request := func(n int) Event {
			return Event{ID: fmt.Sprint("request-", n), Kind: "upload_request_evidence", Time: f.at.Add(2 * time.Second), AssetIDs: []string{"web"}, VHost: "a.example", UploadRef: "request", UploadStart: f.at.Add(-time.Second), UploadPID: 111, UploadPath: p, UploadAuditID: strings.Repeat("a", 32) + ":" + fmt.Sprint(n)}
		}
		var w Event
		if requestFirst {
			f.a.addObservationLocked(&state, request(60), "")
			w = write(60)
		} else {
			w = write(60)
			if slices.ContainsFunc(state.Events, func(e Event) bool { return e.ID == w.ID }) {
				t.Fatal("the write was not counted, so this proves nothing")
			}
			for i := 61; i < 90; i++ {
				write(i)
			}
			u := request(60)
			u.Time, u.UploadStart = w.Time.Add(time.Second), w.Time.Add(-time.Second)
			f.a.addObservationLocked(&state, u, "")
			f.a.correlateUploadLocked(&state, u, f.at)
		}
		linked := false
		for _, alert := range state.Alerts {
			linked = linked || alert.Kind == "web_upload_script" && alert.Severity == "high" && stringIn(alert.Evidence, w.ID)
		}
		have := map[string]bool{}
		for _, e := range state.Events {
			if have[e.ID] {
				t.Fatal("recorded twice:", e.ID)
			}
			have[e.ID] = true
		}
		if !linked || !have[w.ID] || !have["record-60"] {
			t.Fatalf("request first %v: linked %v, write %v, record %v", requestFirst, linked, have[w.ID], have["record-60"])
		}
	}
}

// The emergency rules want a connection beside the shell, both within half an
// hour. A service that always talks to its database must not lose the second.
func TestConnectionsStayVisibleBesideAShell(t *testing.T) {
	f := newAuditFeed(t)
	state := f.a.stateCopyLocked("")
	file := func(kind, id string, at time.Time) {
		ev := Event{ID: id, Kind: kind, Sensor: "auditd", Source: "local", Path: feedPHP, Time: at, AssetIDs: []string{"web"}}
		if kind == "web_egress" {
			ev.Destination, ev.Port = "10.0.0.5", 3306
		}
		f.a.fileObservationLocked(&state, ev, "medium", at)
	}
	kept := func() (n int, last time.Time) {
		for _, e := range state.Events {
			if e.Kind == "web_egress" {
				n, last = n+1, e.Time
			}
		}
		return n, last
	}
	for i := range 12 * 360 {
		file("web_egress", fmt.Sprint("quiet-", i), f.at.Add(time.Duration(i)*10*time.Second))
	}
	before, _ := kept()
	if before > 30 {
		t.Fatalf("%d records of one database in half a day", before)
	}
	start := f.at.Add(12 * time.Hour)
	for i := range 8 * 360 {
		at := start.Add(time.Duration(i) * 10 * time.Second)
		if i%360 == 0 {
			file("web_shell", fmt.Sprint("shell-", i), at)
		}
		file("web_egress", fmt.Sprint("beside-", i), at)
		if _, last := kept(); i%360 < 180 && (at.Sub(last) > repeatWindow || i%360 == 0 && !last.Equal(at)) {
			t.Fatalf("no connection on record for %s, %d minutes after a shell", at.Sub(last), i%360/6)
		}
	}
}

// Repeats alone, without anything else to save, still reach the disk.
func TestCountsAloneAreSaved(t *testing.T) {
	f := newAuditFeed(t)
	for range 60 {
		f.write(feedPHP, cacheFile(0))
		f.wait(time.Second)
	}
	f.wait(4 * time.Minute)
	total := func() (n int) {
		for _, kind := range []string{"web_script_write", siteRewriteKind} {
			for _, alert := range f.alerts(kind) {
				n += alert.Count
			}
		}
		return n
	}
	have := total()
	f.a.mu.Lock()
	open := f.a.state.Alerts[len(f.a.state.Alerts)-1]
	f.a.repeats.count(Event{Kind: open.Kind, Source: open.Source, AssetIDs: open.AssetIDs, Time: f.at}, "low")
	f.a.mu.Unlock()
	if err := f.a.FlushCursor(f.at.Add(time.Minute), true); err != nil {
		t.Fatal(err)
	}
	if got := total(); got != have+1 {
		t.Fatalf("%d counted, want %d", got, have+1)
	}
}

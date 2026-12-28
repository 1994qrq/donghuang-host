package hostagent

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"donghuang/internal/inventory"
)

// siteLog gives a feed a website whose access log the reader follows.
type siteLog struct {
	*auditFeed
	root, file string
}

func newSiteLog(t *testing.T) *siteLog {
	t.Helper()
	f := siteFeed(t)
	root := t.TempDir()
	file := filepath.Join(root, "var/log/nginx/access.log")
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	f.a.mu.Lock()
	f.a.inventory.Assets = append(f.a.inventory.Assets, inventory.Asset{ID: "front", ObservedType: "nginx", Protocol: "tcp", Address: "0.0.0.0", Port: 80, BindScope: "all_interfaces"})
	f.a.config.Sensors.ManualLogs = []LogSource{{Path: "/var/log/nginx/access.log", AssetID: "front", Format: "auto"}}
	f.a.mu.Unlock()
	s := &siteLog{f, root, file}
	s.read(f.at)
	return s
}

func (s *siteLog) read(at time.Time) {
	s.a.readWebLogsAt(context.Background(), s.root, at)
}

func (s *siteLog) visit(source, request string, status int, at time.Time) {
	s.t.Helper()
	f, err := os.OpenFile(s.file, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		s.t.Fatal(err)
	}
	defer f.Close()
	fmt.Fprintf(f, "%s - - [%s] \"%s HTTP/1.1\" %d 5 \"-\" \"Mozilla/5.0\"\n", source, at.Format("02/Jan/2006:15:04:05 -0700"), request, status)
}

func (s *siteLog) shell() {
	s.t.Helper()
	s.syscall("donghuang_service_exec", "59", "/usr/bin/bash")
	s.process("PROCTITLE", nil)
}

func (s *siteLog) detail() map[string]any {
	s.t.Helper()
	alerts := s.alerts("web_shell")
	if len(alerts) != 1 {
		s.t.Fatalf("one shell, one alert: %+v", alerts)
	}
	detail, ok := s.a.alertDetail(alerts[0].ID)
	if !ok {
		s.t.Fatal("no detail")
	}
	return detail["visitors"].(map[string]any)
}

func TestAShellNamesWhoWasVisiting(t *testing.T) {
	s := newSiteLog(t)
	at := s.at
	s.visit("198.51.100.20", "GET /early", 200, at.Add(-20*time.Second))
	s.visit("203.0.113.9", "GET /plugins/db/index.php?token=abcdef", 302, at)
	s.visit("198.51.100.21", "GET /style.css", 200, at.Add(4*time.Second))
	s.visit("198.51.100.21", "GET /logo.png", 200, at.Add(5*time.Second))
	s.visit("198.51.100.22", "GET /late", 200, at.Add(30*time.Second))
	s.shell()
	s.read(at.Add(5 * time.Second))
	if v := s.detail(); v["state"] != "unread" {
		t.Fatalf("the window has not passed yet: %+v", v)
	}
	s.read(at.Add(31 * time.Second))
	v := s.detail()
	rows, _ := v["nearest"].([]VisitorView)
	if v["state"] != "read" || v["sources"] != 2 || len(rows) != 2 {
		t.Fatalf("%+v", v)
	}
	if first := rows[0]; first.Source != "203.0.113.9" || first.Path != "/plugins/db/index.php" || first.Status != 302 || first.Requests != 1 {
		t.Fatalf("the closest in time comes first, without its query: %+v", first)
	}
	if second := rows[1]; second.Source != "198.51.100.21" || second.Requests != 2 || second.Path != "/style.css" {
		t.Fatalf("%+v", second)
	}
	// Being there is not a reason to block, not even on an enforcing host.
	s.a.mu.Lock()
	defer s.a.mu.Unlock()
	if len(s.a.state.Blocks) != 0 || len(s.a.state.ManualBlocks) != 0 || len(s.a.state.Actions) != 0 || s.a.state.Alerts[len(s.a.state.Alerts)-1].Severity != "high" {
		t.Fatalf("%+v", s.a.state.Actions)
	}
	if len(s.a.shellMoments) != 0 {
		t.Fatal("an answered question must not be asked again")
	}
}

func TestAShellWithoutVisitorsSaysSo(t *testing.T) {
	s := newSiteLog(t)
	at := s.at
	s.shell()
	s.visit("198.51.100.22", "GET /later", 200, at.Add(25*time.Second))
	s.read(at.Add(26 * time.Second))
	if v := s.detail(); v["state"] != "read" || v["sources"] != 0 || len(v["nearest"].([]VisitorView)) != 0 {
		t.Fatalf("%+v", v)
	}
}

// The server itself asks the same site in the same second, as the assistant and
// scheduled jobs do. The shell stays an alarm.
func TestARequestFromTheHostDoesNotExcuseAShell(t *testing.T) {
	s := newSiteLog(t)
	at := s.at
	s.visit("127.0.0.1", "GET /cron.php", 200, at)
	s.visit("203.0.113.9", "POST /upload.php", 200, at)
	s.shell()
	s.read(at.Add(20 * time.Second))
	rows := s.detail()["nearest"].([]VisitorView)
	if len(rows) != 2 || !rows[0].Local || rows[1].Local || rows[1].Protected {
		t.Fatalf("%+v", rows)
	}
	s.a.mu.Lock()
	defer s.a.mu.Unlock()
	for _, g := range s.a.inboxLocked(at.Add(20 * time.Second)) {
		if g.Kind == "web_shell" && g.Risk == riskDanger {
			return
		}
	}
	t.Fatal("a shell started by a website must stay among the dangers")
}

func TestVisitsStayWithinTheirBounds(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	events := []Event{}
	for i := range maxSiteVisits + 100 {
		events = append(events, Event{Sensor: "web_log", Method: "GET", Path: "/", Source: fmt.Sprintf("198.51.%d.%d", i/250, i%250), Time: now.Add(time.Duration(i-maxSiteVisits-100) * 20 * time.Millisecond)})
	}
	v := siteVisits{}.with(events, now)
	if len(v.rows) != maxSiteVisits || v.lost.IsZero() {
		t.Fatal(len(v.rows), v.lost)
	}
	around := v.around(events[99].Time)
	if !around.Partial || len(around.Nearest) != maxAlertVisitors || around.Sources <= maxAlertVisitors {
		t.Fatalf("a busy site lists the closest few and says it is not all: %+v", around)
	}
	if late := v.around(now); late.Partial {
		t.Fatal("nothing was dropped near this moment")
	}
	if v = v.with(nil, now.Add(siteVisitMemory+time.Second)); len(v.rows) != 0 {
		t.Fatal("visits are forgotten", len(v.rows))
	}
}

// Every kind of alert that automatic blocking acts on is in the preview, and
// the kinds it leaves alone are not.
func TestPreviewListsWhatBlockingActsOn(t *testing.T) {
	now := time.Now().UTC()
	for _, c := range []struct {
		name  string
		alert Alert
		block bool
	}{
		{"ssh", Alert{Kind: "ssh_bruteforce", Severity: "high"}, true},
		{"attack-only path", Alert{Kind: "web_honeypot", Pattern: "honeypot_probe"}, true},
		{"secret paths", Alert{Kind: "web_recon", Pattern: "recon_sensitive"}, true},
		{"secret paths, sure", Alert{Kind: "web_recon", Pattern: "recon_confirmed_sensitive"}, true},
		{"five probes", Alert{Kind: "web_probe", Count: 5}, true},
		{"wide port scan", Alert{Kind: "port_scan", Transport: portScanBlockPorts}, true},
		{"service guessing", Alert{Kind: "service_connect", Severity: "high", Pattern: "independent_connections"}, true},
		{"four probes", Alert{Kind: "web_probe", Count: 4}, false},
		{"many missing pages", Alert{Kind: "web_recon", Pattern: "recon_wide", Count: 90}, false},
		{"narrow port scan", Alert{Kind: "port_scan", Transport: portScanBlockPorts - 1}, false},
		{"unknown protocol", Alert{Kind: "service_connect", Severity: "high", Pattern: "relay_connections"}, false},
		{"reply sizes", Alert{Kind: "web_blind_probe"}, false},
		{"read too late", Alert{Kind: "web_honeypot", Action: "observed_late"}, false},
		{"a shell", Alert{Kind: "web_shell", Severity: "high"}, false},
	} {
		a, _ := newConfiguredAgent(t)
		c.alert.ID, c.alert.Source, c.alert.Time = c.name, "203.0.113.4", now
		a.mu.Lock()
		a.state.Alerts = []Alert{c.alert}
		got := a.blockCandidatesLocked(nil, true)
		web, _ := blockRule(&c.alert)
		without := a.blockCandidatesLocked(nil, false)
		a.mu.Unlock()
		if (got.Blocked == 1) != c.block || c.block && (len(got.Listed) != 1 || len(got.Listed[0].Labels) != 1) {
			t.Errorf("%s: %+v", c.name, got)
		}
		if c.block && (without.Blocked == 1) == web {
			t.Errorf("%s without the web option: %+v", c.name, without)
		}
	}
}

func TestPreviewCountsBeforeItShortens(t *testing.T) {
	a, _ := newConfiguredAgent(t)
	now := time.Now().UTC()
	a.mu.Lock()
	defer a.mu.Unlock()
	for i := range 22 {
		a.state.Alerts = append(a.state.Alerts, Alert{ID: fmt.Sprint(i), Kind: "ssh_bruteforce", Source: fmt.Sprintf("203.0.113.%d", i+1), Severity: "high", Time: now.Add(time.Duration(i) * time.Second)})
	}
	got := a.blockCandidatesLocked([]string{"203.0.113.22/32"}, true)
	if got.Blocked != 21 || got.Spared != 1 || len(got.Listed) != 7 || got.Listed[0].Source != "203.0.113.21" || got.Listed[6].Spared == "" {
		t.Fatalf("%+v", got)
	}
}

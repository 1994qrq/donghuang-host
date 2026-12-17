package hostagent

import (
	"strings"
	"testing"
	"time"
)

// The decoy answer must depend on the site, not on us: a path is a decoy hit
// only when the site itself says the file is not there. A real file that
// happens to carry an alarming name is the site's own business and must not be
// reported as an attack.
func TestHoneypotNeedsTheSiteToSayThePathIsAbsent(t *testing.T) {
	for _, target := range []struct {
		path   string
		status int
	}{
		{"/shell.php", 404},
		{"/.git/config", 404},
		{"/actuator/env", 403},
		{"/backup.tar.gz", 404},
	} {
		line := "203.0.113.145 - - [02/Jan/2026:15:04:05 -0700] \"GET " + target.path + " HTTP/1.1\" " + itoa(target.status) + " 10 \"-\" \"Mozilla/5.0\""
		e, ok := parseWebLine([]byte(line), "auto", time.Now())
		if !ok {
			t.Fatalf("%s did not parse", target.path)
		}
		if e.Kind != "web_honeypot" {
			t.Errorf("%s with status %d: kind = %q, want web_honeypot", target.path, target.status, e.Kind)
		}
	}

	line := "203.0.113.145 - - [02/Jan/2026:15:04:05 -0700] \"GET /shell.php HTTP/1.1\" 200 10 \"-\" \"Mozilla/5.0\""
	e, ok := parseWebLine([]byte(line), "auto", time.Now())
	if !ok {
		t.Fatal("200 line did not parse")
	}
	if e.Kind == "web_honeypot" {
		t.Fatal("a real file with a scanner-friendly name was reported as a decoy hit")
	}
}

// A decoy hit is more certain than any count, but the alert must not claim
// anything was taken or that an intrusion succeeded.
func TestHoneypotAlertStatesIntentNotSuccess(t *testing.T) {
	line := "203.0.113.145 - - [02/Jan/2026:15:04:05 -0700] \"GET /.git/config HTTP/1.1\" 404 0 \"-\" \"Mozilla/5.0\""
	e, ok := parseWebLine([]byte(line), "auto", time.Now())
	if !ok {
		t.Fatal("line did not parse")
	}
	for _, banned := range []string{"已成功入侵", "已经拿到", "已提权", "已利用成功"} {
		if strings.Contains(e.Summary, banned) {
			t.Errorf("summary claims more than the log shows (%q): %q", banned, e.Summary)
		}
	}
	if !strings.Contains(e.Summary, "不是") {
		t.Errorf("summary does not separate intent from success: %q", e.Summary)
	}
	if e.Pattern != "honeypot_probe" {
		t.Errorf("pattern = %q, want honeypot_probe", e.Pattern)
	}
}

// One request is enough. There is no ordinary visitor behind a decoy path, so
// waiting for a threshold only gives the scanner more time.
func TestOneHoneypotHitRaisesImmediately(t *testing.T) {
	now := time.Now().UTC()
	state := &State{Sensors: SensorState{Clients: map[string]ClientObservation{}}}
	a := &Agent{}
	ev := Event{Source: "198.51.100.30", Path: "/.git/config", HTTPStatus: 404,
		Pattern: "honeypot_probe", Kind: "web_honeypot", AssetIDs: []string{"web"}, Port: 8080, Time: now}
	scanners := map[string]bool{}
	a.applyWebObservation(ev, state, now, scanners, func() {})

	var found bool
	for _, alert := range state.Alerts {
		if alert.Kind == "web_honeypot" && alert.Source == "198.51.100.30" {
			found = true
			if alert.Severity != "high" {
				t.Errorf("severity = %q, want high", alert.Severity)
			}
		}
	}
	if !found {
		t.Fatalf("a decoy hit produced no alert: %+v", state.Alerts)
	}
	if !scanners["198.51.100.30"] {
		t.Fatal("a decoy hit did not mark the source for the enforcement step")
	}
}

// Repeats must fold into one episode rather than one alert per request.
func TestRepeatedHoneypotHitsFoldIntoOneEpisode(t *testing.T) {
	now := time.Now().UTC()
	state := &State{Sensors: SensorState{Clients: map[string]ClientObservation{}}}
	a := &Agent{}
	for i := 0; i < 25; i++ {
		a.applyWebObservation(Event{Source: "198.51.100.31", Path: "/shell.php", HTTPStatus: 404,
			Pattern: "honeypot_probe", Kind: "web_honeypot", AssetIDs: []string{"web"}, Port: 8080, Time: now}, state, now, map[string]bool{}, func() {})
	}
	count := 0
	for _, alert := range state.Alerts {
		if alert.Kind == "web_honeypot" {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("25 decoy hits produced %d alerts, want 1", count)
	}
}

// An ordinary 404 is not a decoy hit, or every broken link on the site would
// page someone.
func TestOrdinaryMissingPageIsNotAHoneypot(t *testing.T) {
	line := "203.0.113.145 - - [02/Jan/2026:15:04:05 -0700] \"GET /article/2019-review HTTP/1.1\" 404 0 \"-\" \"Mozilla/5.0\""
	e, ok := parseWebLine([]byte(line), "auto", time.Now())
	if !ok {
		t.Fatal("line did not parse")
	}
	if e.Kind == "web_honeypot" || e.Pattern == "honeypot_probe" {
		t.Fatalf("an ordinary broken link was treated as a decoy hit: %+v", e)
	}
}

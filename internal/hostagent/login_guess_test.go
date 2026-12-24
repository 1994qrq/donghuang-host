package hostagent

import (
	"fmt"
	"testing"
	"time"
)

// loginLine is one access-log line, as far as the rule can see it.
type loginLine struct {
	method, path  string
	status, bytes int
}

// readLogins feeds lines to the rule one second apart, or as far apart as
// fits a minute, and returns the login alerts by pattern.
func readLogins(t *testing.T, lines []loginLine) map[string]Alert {
	t.Helper()
	a, _ := newConfiguredAgent(t)
	now := time.Now().UTC()
	step := min(time.Second, 50*time.Second/time.Duration(len(lines)))
	a.processMu.Lock()
	defer a.processMu.Unlock()
	a.mu.Lock()
	state := a.stateCopyLocked(a.effectiveCursorLocked())
	a.mu.Unlock()
	if state.Sensors.Clients == nil {
		state.Sensors.Clients = map[string]ClientObservation{}
	}
	for i, l := range lines {
		a.applyWebObservation(Event{ID: fmt.Sprintf("line-%d", i), Kind: "web_access", Sensor: "web_log", Protocol: "TCP",
			Time: now.Add(-time.Minute).Add(time.Duration(i) * step), Source: "203.0.113.60", Port: 80, AssetIDs: []string{"web"},
			Method: l.method, Path: l.path, VHost: "shop.example.test", HTTPStatus: l.status, ReplyBytes: l.bytes},
			&state, now, map[string]bool{}, func() {})
	}
	out := map[string]Alert{}
	for _, alert := range state.Alerts {
		if alert.Kind == "web_login_failure" || alert.Kind == webLoginAfterGuesses {
			if _, twice := out[alert.Pattern]; twice || alert.Count > 1 {
				t.Fatalf("reported more than once in a minute: %+v", alert)
			}
			out[alert.Pattern] = alert
		}
	}
	return out
}

func repeatLine(n int, lines ...loginLine) []loginLine {
	out := []loginLine{}
	for range n {
		out = append(out, lines...)
	}
	return out
}

// WordPress answers a wrong password with 200 and the login page. Twenty-five
// guesses against a real one went unreported.
func TestGuessingIsSeenWhenTheSiteNeverSaysNo(t *testing.T) {
	page := loginLine{"POST", "/wp-login.php", 200, 5657}
	wordpress := repeatLine(25, page)
	for i := range wordpress {
		wordpress[i].bytes += i % 7 // the user name is repeated back
	}
	scan := repeatLine(19, loginLine{"GET", "/backup.sql", 404, 146})
	for name, lines := range map[string][]loginLine{
		"login page again":                 wordpress,
		"page fetched every time":          repeatLine(12, loginLine{"GET", "/wp-login.php", 200, 5500}, page),
		"api with a short answer":          repeatLine(15, loginLine{"POST", "/api/user/login", 200, 64}),
		"redirected back":                  repeatLine(15, loginLine{"POST", "/admin/login", 302, 350}, loginLine{"GET", "/admin/login", 200, 4100}),
		"first answer differs":             append([]loginLine{{"POST", "/wp-login.php", 200, 9000}}, wordpress...),
		"after a scan":                     append(scan, wordpress...),
		"over xml-rpc":                     repeatLine(15, loginLine{"POST", "/xmlrpc.php", 200, 403}),
		"one address in several spellings": repeatLine(5, page, loginLine{"POST", "//wp-login.php", 200, 5657}, loginLine{"POST", "/./wp-login.php/", 200, 5657}),
		"robots.txt in between":            repeatLine(12, page, loginLine{"GET", "/robots.txt", 200, 67}),
		"thinkphp controller":              repeatLine(15, loginLine{"POST", "/admin/login/index.html", 200, 58}),
	} {
		got := readLogins(t, lines)
		if len(got) != 1 || got["login_same_reply"].Severity != "medium" {
			t.Errorf("%s: want one report of guessing, got %+v", name, got)
		}
	}
}

func TestOrdinaryLoginsAreNotCalledGuessing(t *testing.T) {
	login := loginLine{"POST", "/api/login", 200, 420}
	for name, lines := range map[string][]loginLine{
		"a person mistyping": append(repeatLine(4, loginLine{"POST", "/wp-login.php", 200, 5657}), loginLine{"POST", "/wp-login.php", 302, 5}),
		"an office behind one address": repeatLine(15, login, loginLine{"GET", "/", 200, 8000}, loginLine{"GET", "/app.js", 200, 90000},
			loginLine{"GET", "/api/me", 200, 300}),
		"a script that signs in before each call": repeatLine(20, login, loginLine{"GET", "/api/orders", 200, 900}),
		"waiting for a QR code":                   repeatLine(50, loginLine{"POST", "/passport/login/qrcode", 200, 48}),
		"waiting for a QR code, one step":         repeatLine(50, loginLine{"POST", "/api/qrlogin", 200, 48}),
		"asking whether still signed in":          repeatLine(50, loginLine{"POST", "/api/login/status", 200, 48}),
		"keeping a session alive":                 repeatLine(50, loginLine{"POST", "/api/session/refresh", 200, 48}),
		"sent on to https":                        repeatLine(50, loginLine{"POST", "/wp-login.php", 301, 162}),
		"only reading the page":                   repeatLine(50, loginLine{"GET", "/wp-login.php", 200, 5500}),
		"length not recorded":                     repeatLine(50, loginLine{"POST", "/login", 200, 0}),
	} {
		if got := readLogins(t, lines); len(got) != 0 {
			t.Errorf("%s was reported: %+v", name, got)
		}
	}
}

func TestTheAnswerToARightGuessIsReported(t *testing.T) {
	page, in := loginLine{"POST", "/wp-login.php", 200, 5657}, loginLine{"POST", "/wp-login.php", 302, 5}
	refused := loginLine{"POST", "/api/login", 401, 40}
	for name, lines := range map[string][]loginLine{
		"login page, then sent on":    append(repeatLine(12, page), in),
		"refusals, then let in":       append(repeatLine(12, refused), loginLine{"POST", "/api/login", 200, 512}),
		"let in once, and used again": append(repeatLine(12, page), in, page, in),
	} {
		got := readLogins(t, lines)
		if alert, ok := got["login_answer_changed"]; !ok || alert.Kind != webLoginAfterGuesses || alert.Severity != "high" || len(got) != 2 {
			t.Errorf("%s: want the guessing and what came of it, got %+v", name, got)
		}
	}
	for name, lines := range map[string][]loginLine{
		"a lockout notice":            append(repeatLine(12, page), loginLine{"POST", "/wp-login.php", 200, 2100}),
		"told to slow down":           append(repeatLine(12, refused), loginLine{"POST", "/api/login", 429, 20}),
		"a site that always sends on": append(repeatLine(12, loginLine{"POST", "/login", 302, 350}), loginLine{"POST", "/login", 302, 900}),
		"another site's login":        append(repeatLine(12, page), loginLine{"POST", "/other/login", 302, 5}),
	} {
		if got := readLogins(t, lines); len(got) != 1 {
			t.Errorf("%s: want only the guessing, got %+v", name, got)
		}
	}
}

// What a burst is compared with has to survive the minute it was seen in, and
// must not outlive it for long.
func TestALaterMinuteStillKnowsTheGuessing(t *testing.T) {
	start := time.Now().UTC()
	line := func(at time.Time, status, bytes int) Event {
		return Event{Time: at, Method: "POST", Path: "/wp-login.php", VHost: "shop.example.test", HTTPStatus: status, ReplyBytes: bytes}
	}
	for gap, want := range map[time.Duration]loginSign{3 * time.Minute: loginAnswerChanged, 20 * time.Minute: loginQuiet} {
		client := ClientObservation{}
		reported := 0
		for i := range 12 {
			if client.observeLogin(line(start.Add(time.Duration(i)*time.Second), 200, 5657)) == loginSameReply {
				reported++
			}
		}
		client.startLoginWindow()
		if got := client.observeLogin(line(start.Add(gap), 302, 5)); got != want || reported != 1 {
			t.Errorf("after %v: got %v, want %v (reported %d)", gap, got, want, reported)
		}
	}
}

package hostagent

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// A site that answers every path with its own index page is the common case on
// this host, and a 200 there means nothing. Almost all probes end in this test
// and never reach the owner.
func TestAPageAnsweringEverythingIsNotALeak(t *testing.T) {
	const page = `<!doctype html><html lang="zh"><head><meta charset="utf-8" /><title>App</title></head><body><div id="root"></div></body></html>`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(page))
	}))
	t.Cleanup(server.Close)
	port, host := httpPort(t, server), "127.0.0.1"

	for _, path := range []string{"/.env", "/.git/config", "/.git/HEAD", "/backup.sql", "/.htpasswd", "/wp-config.php"} {
		if verdict := verifyExposure(context.Background(), host, port, "", path); verdict.Leaked {
			t.Fatalf("%s: an index page was read as a leak: %+v", path, verdict)
		}
	}
}

// A file that really is where a scanner looks is a leak, and the kind of file
// decides whether it is severe enough to stop serving.
func TestOnlyRealFilesCountAsALeak(t *testing.T) {
	cases := []struct {
		path   string
		body   string
		leaked bool
		severe bool
	}{
		{"/.env", "APP_KEY=" + strings.Repeat("a7", 20) + "\n", true, true},
		{"/.env", "COLOR=blue\n", false, false},
		{"/.env", "APP_KEY=\nACCESS_TOKEN=\"<placeholder>\"\nAPI_SECRET=${FROM_VAULT}\n", false, false},
		{"/.git/HEAD", "ref: refs/heads/main\n", true, true},
		{"/.git/config", "[core]\n\trepositoryformatversion = 0\n", true, true},
		{"/backup.sql", "CREATE TABLE users (id int);\nINSERT INTO users VALUES (1);\n", true, true},
		{"/phpinfo.php", "<html><head><title>phpinfo()</title></head></html>", true, false},
		{"/.env.example", "APP_KEY=\nDB_HOST=localhost\n", false, false},
	}
	for _, tc := range cases {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(tc.body))
		}))
		port, host := httpPort(t, server), "127.0.0.1"
		verdict := verifyExposure(context.Background(), host, port, "", tc.path)
		server.Close()
		if verdict.Leaked != tc.leaked || verdict.Severe != tc.severe {
			t.Fatalf("%s: leaked=%t severe=%t want %t/%t (%+v)", tc.path, verdict.Leaked, verdict.Severe, tc.leaked, tc.severe, verdict)
		}
	}
}

// The path test is by request, not by guess: a site that refuses the file gets
// no finding at all, however many times the scanner asks.
func TestARefusedPathProducesNothing(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	}))
	t.Cleanup(server.Close)
	port, host := httpPort(t, server), "127.0.0.1"
	if verdict := verifyExposure(context.Background(), host, port, "", "/.env"); verdict.Leaked {
		t.Fatalf("a 404 was read as a leak: %+v", verdict)
	}
}

func TestClientStringsNeverConferProxyExemption(t *testing.T) {
	for _, protected := range []bool{false, true} {
		a, runner := enforcingAgent(t)
		runner.calls = nil
		now, source := time.Now().UTC(), "203.0.113.40"
		if protected {
			a.config.ManagementAllowlist = append(a.config.ManagementAllowlist, source+"/32")
			if err := a.config.Validate(); err != nil {
				t.Fatal(err)
			}
		}
		state := a.stateCopyLocked("")
		candidates := map[string]bool{}
		uas := []string{"Mozilla/5.0 (Windows NT 10.0)", "Mozilla/5.0 (iPhone)", "Mozilla/5.0 (Linux; Android 14)"}
		for i, path := range []string{"/.env", "/.git/config", "/.aws/credentials", "/.env.local", "/backup.sql", "/wp-config.php.bak"} {
			ev := Event{ID: path, Kind: "web_probe", Pattern: "sensitive_probe_path", Time: now, Source: source, Path: path, HTTPStatus: 200, UserAgent: uas[i%len(uas)]}
			a.applyWebObservation(ev, &state, now, candidates, func() {})
		}
		if err := a.commitEvidence(state, now); err != nil {
			t.Fatal(err)
		}
		a.autoBlockWebSources(context.Background(), candidates, now)
		if a.state.Blocks[source].After(now) == protected {
			t.Fatalf("protected=%v blocks=%v", protected, a.state.Blocks)
		}
		if protected && len(runner.calls) != 0 {
			t.Fatal("explicit protected source reached firewall")
		}
		if !protected {
			warned := false
			for _, alert := range a.state.Alerts {
				if alert.Action == "blocked" && strings.Contains(alert.ActionDetail, "白名单") {
					warned = true
				}
			}
			if !warned {
				t.Fatal("shared-source impact and recovery are not explained")
			}
		}
	}
}

func TestReconCardinalityCannotInventPathsOrSites(t *testing.T) {
	o := reconObservation{Requests: 6, Errors: 6}
	for _, value := range []string{"a", "b", "c", "d", "e", "f"} {
		setReconBit(&o.PathBits, "/missing-"+value)
		setReconBit(&o.VHostBits, value+".invalid")
	}
	if o.distinctPaths() > 6 || o.distinctVHosts() > 6 || o.level() != 0 {
		t.Fatal("inflated cardinality raised an alert", o)
	}
}

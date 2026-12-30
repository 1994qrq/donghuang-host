package app

import (
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const testEntrance, testToken = "k3vq8zpa", "0123456789abcdef0123456789abcdef"

func TestRemoteSettingsFailClosed(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "console.json")
	if v, err := loadRemote(path); err != nil || v.Remote {
		t.Fatal("no file must mean this machine only", v, err)
	}
	for body, ok := range map[string]bool{
		`{"remote":true,"entrance":"k3vq8zpa"}`: true,
		`{"remote":false,"entrance":""}`:        true,
		`{"remote":true}`:                       false,
		`{"remote":true,"entrance":"a/../b1"}`:  false,
		`{"remote":true,"entrance":"short"}`:    false,
		`{"remote":true`:                        false,
	} {
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		v, err := loadRemote(path)
		if (err == nil) != ok || (!ok && v.Remote) {
			t.Fatal(body, v, err)
		}
	}
}

func TestCertificateSurvivesRestartAndIsRenewed(t *testing.T) {
	dir, now := t.TempDir(), time.Now()
	first, err := (&consoleCerts{dir: dir}).current(now)
	if err != nil {
		t.Fatal(err)
	}
	again, err := (&consoleCerts{dir: dir}).current(now)
	if err != nil || string(first.Certificate[0]) != string(again.Certificate[0]) {
		t.Fatal("a restart must not change the certificate", err)
	}
	later, err := (&consoleCerts{dir: dir}).current(now.Add(remoteCertLife - remoteCertRenew + time.Hour))
	if err != nil || string(first.Certificate[0]) == string(later.Certificate[0]) {
		t.Fatal("a certificate about to end must be replaced", err)
	}
	if info, err := os.Stat(filepath.Join(dir, "console-tls.pem")); err != nil || info.Size() == 0 {
		t.Fatal(err)
	}
}

// console stands for the real one and reports what reached it.
func startConsole(t *testing.T) (string, func() []string) {
	t.Helper()
	dir := t.TempDir()
	settings := filepath.Join(dir, "console.json")
	if err := os.WriteFile(settings, []byte(`{"remote":true,"entrance":"`+testEntrance+`"}`), 0600); err != nil {
		t.Fatal(err)
	}
	l, remote, err := openConsole("127.0.0.1:0", settings, dir)
	if err != nil || !remote.Remote {
		t.Fatal(remote, err)
	}
	_, port, _ := net.SplitHostPort(l.Addr().String())
	seen := make(chan string, 64)
	server := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: remoteGate(remote, testToken, "127.0.0.1:"+port, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen <- r.Host + r.URL.Path
		io.WriteString(w, "console")
	}))}
	go server.Serve(l)
	t.Cleanup(func() { server.Close() })
	return port, func() []string {
		out := []string{}
		for {
			select {
			case s := <-seen:
				out = append(out, s)
			default:
				return out
			}
		}
	}
}

func outsideAddress(t *testing.T) string {
	t.Helper()
	all, _ := net.InterfaceAddrs()
	for _, a := range all {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && !n.IP.IsLoopback() && !n.IP.IsLinkLocalUnicast() {
			return n.IP.String()
		}
	}
	t.Skip("no address besides loopback")
	return ""
}

func TestOneConsolePortServesBothSides(t *testing.T) {
	port, seen := startConsole(t)
	local := "127.0.0.1:" + port
	// This machine and an SSH tunnel: plain HTTP, no entrance.
	r, err := http.Get("http://" + local + "/api/health")
	if err != nil || r.StatusCode != 200 {
		t.Fatal(r, err)
	}
	r.Body.Close()
	if got := seen(); len(got) != 1 || got[0] != local+"/api/health" {
		t.Fatal(got)
	}
	outside := net.JoinHostPort(outsideAddress(t), port)
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	get := func(url string, cookies ...*http.Cookie) *http.Response {
		t.Helper()
		q, _ := http.NewRequest("GET", url, nil)
		for _, c := range cookies {
			q.AddCookie(c)
		}
		// A connection from outside carries a name the console would refuse.
		r, err := client.Do(q)
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		return r
	}
	if r := get("http://" + outside + "/" + testEntrance); r.StatusCode != 307 || r.Header.Get("Location") != "https://"+outside+"/"+testEntrance {
		t.Fatal("plain HTTP from outside must only be sent to TLS", r.Status, r.Header)
	}
	for _, path := range []string{"/", "/api/health", "/assets/x.js", "/" + testEntrance + "x", "/" + strings.ToUpper(testEntrance)} {
		r := get("https://" + outside + path)
		if r.StatusCode != 404 || r.Header.Get("Www-Authenticate") != "" || r.Header.Get("Content-Security-Policy") != "" {
			t.Fatal("without the entrance nothing may be told", path, r.Status, r.Header)
		}
	}
	if got := seen(); len(got) != 0 {
		t.Fatal("the console was reached without the entrance", got)
	}
	in := get("https://" + outside + "/" + testEntrance)
	if in.StatusCode != 302 || in.Header.Get("Location") != "/" || len(in.Cookies()) != 1 {
		t.Fatal(in.Status, in.Header)
	}
	c := in.Cookies()[0]
	if !c.Secure || !c.HttpOnly || c.Value == testEntrance || strings.Contains(c.Value, testToken) {
		t.Fatal("cookie", c)
	}
	if r := get("https://"+outside+"/", c); r.StatusCode != 200 {
		t.Fatal(r.Status)
	}
	if got := seen(); len(got) != 1 || got[0] != local+"/" {
		t.Fatal("the console must see its own name", got)
	}
	if r := get("https://"+outside+"/", &http.Cookie{Name: entranceCookie, Value: strings.Repeat("0", 64)}); r.StatusCode != 404 {
		t.Fatal("a made up cookie was accepted")
	}
}

func TestGuessingTheEntranceIsSlowedDown(t *testing.T) {
	reached := 0
	gate := remoteGate(remoteAccess{Remote: true, Entrance: testEntrance}, testToken, "127.0.0.1:18083", http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached++ }))
	knock := func(from, path string) int {
		q := httptest.NewRequest("GET", "https://203.0.113.5:18083"+path, nil)
		q.RemoteAddr = from + ":40000"
		w := httptest.NewRecorder()
		gate.ServeHTTP(w, q)
		return w.Code
	}
	for i := 0; i < remoteMisses; i++ {
		if knock("198.51.100.9", "/guess") != 404 {
			t.Fatal(i)
		}
	}
	if knock("198.51.100.9", "/"+testEntrance) != 404 {
		t.Fatal("the right answer must not stand out once somebody is guessing")
	}
	if knock("198.51.100.10", "/"+testEntrance) != 302 {
		t.Fatal("somebody else must not be locked out")
	}
	// Without TLS a request from outside gets nothing, whatever it carries.
	q := httptest.NewRequest("GET", "http://203.0.113.5:18083/"+testEntrance, nil)
	q.RemoteAddr = "198.51.100.11:40000"
	w := httptest.NewRecorder()
	gate.ServeHTTP(w, q)
	if w.Code != 404 || reached != 0 {
		t.Fatal(w.Code, reached)
	}
	// Changing the token ends every visit.
	one := remoteGate(remoteAccess{Remote: true, Entrance: testEntrance}, testToken, "", http.NotFoundHandler())
	two := remoteGate(remoteAccess{Remote: true, Entrance: testEntrance}, strings.Repeat("z", 32), "", http.NotFoundHandler())
	cookie := func(h http.Handler) string {
		q := httptest.NewRequest("GET", "https://203.0.113.5:18083/"+testEntrance, nil)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, q)
		return w.Result().Cookies()[0].Value
	}
	if cookie(one) == cookie(two) {
		t.Fatal("the cookie must depend on the token")
	}
}

func TestOneAddressCannotHoldEveryConnection(t *testing.T) {
	s := &slotCounter{held: map[string]int{}}
	for i := 0; i < remotePerSource; i++ {
		if !s.take("198.51.100.9") {
			t.Fatal(i)
		}
	}
	if s.take("198.51.100.9") || !s.take("198.51.100.10") {
		t.Fatal("limit per address")
	}
	s.release("198.51.100.9")
	if !s.take("198.51.100.9") {
		t.Fatal("a closed connection must free its place")
	}
}

func TestRedirectOnlyRepeatsAPlainAddress(t *testing.T) {
	for host, ok := range map[string]bool{"203.0.113.5:18083": true, "console.example.com:18083": true, "203.0.113.5": false, "a b:1": false, "x\r\nSet-Cookie: a:1": false, "": false} {
		if plainHost(host) != ok {
			t.Error(host)
		}
	}
}

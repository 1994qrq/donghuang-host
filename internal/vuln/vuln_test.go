package vuln

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"donghuang/internal/intelligence"
	"donghuang/internal/inventory"
)

func TestDebianVersionOrdering(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		want int
	}{{"1.0", "1.0-0", 0}, {"1:0.1-1", "99.0-99", 1}, {"1.0~rc1", "1.0", -1}, {"1.0-1ubuntu0.1", "1.0-1ubuntu0.2", -1}, {"8.2.33-1~deb12u1", "8.2.34-1~deb12u1", -1}, {"1.0002", "1.2", 0}, {"1.0+git1", "1.0~git1", 1}, {"1.0~~", "1.0~", -1}, {"0:1.0", "1.0", 0}, {"99999999999999999999:1", "99999999999999999998:2", 1}} {
		got := CompareDeb(tc.a, tc.b)
		if got != tc.want {
			t.Errorf("%s vs %s: %d want %d", tc.a, tc.b, got, tc.want)
		}
	}
	n, v := SourcePackage("libfoo", "1.2-2+b1", "foo (1.2-2)")
	if n != "foo" || v != "1.2-2" {
		t.Fatal(n, v)
	}
}
func TestDebianOrderingAgainstDpkg(t *testing.T) {
	bin, err := exec.LookPath("dpkg")
	if err != nil {
		t.Skip("dpkg oracle requires Linux")
	}
	r := rand.New(rand.NewSource(42))
	suffix := []string{"", "~rc1", "+dfsg", "-1ubuntu0.1", "-1~deb12u1", "-2+b3"}
	for i := 0; i < 300; i++ {
		version := func() string {
			return fmt.Sprintf("%d:%d.%d%s", r.Intn(4), r.Intn(30), r.Intn(30), suffix[r.Intn(len(suffix))])
		}
		a, b := version(), version()
		cmp := CompareDeb(a, b)
		op := "eq"
		if cmp < 0 {
			op = "lt"
		}
		if cmp > 0 {
			op = "gt"
		}
		if err = exec.Command(bin, "--compare-versions", a, op, b).Run(); err != nil {
			t.Fatalf("dpkg disagrees %s %s %s", a, op, b)
		}
	}
}
func TestPublicFeedBoundary(t *testing.T) {
	for _, s := range []string{"127.0.0.1", "10.0.0.1", "169.254.169.254", "100.64.1.1", "192.168.55.23", "::1", "fc00::1", "::ffff:127.0.0.1", "64:ff9b::7f00:1"} {
		if publicIP(netip.MustParseAddr(s)) {
			t.Fatal("allowed private destination", s)
		}
	}
	if !publicIP(netip.MustParseAddr("8.8.8.8")) {
		t.Fatal("public IP rejected")
	}
	for _, u := range []string{"http://api.osv.dev/v1/vulns/a", "https://api.osv.dev.evil.test/v1/vulns/a", "https://fixture-user:example-only@api.osv.dev/v1/vulns/a", "https://api.osv.dev:444/v1/vulns/a", "https://127.0.0.1/", "https://api.osv.dev/other", "https://api.osv.dev/v1/vulns/a#x"} {
		if AllowedURL(u) {
			t.Fatal("allowed unsafe URL", u)
		}
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (fn roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return fn(r) }
func jsonResponse(s string) *http.Response {
	return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(s))}
}
func TestFeedFailureRetainsStaleCache(t *testing.T) {
	now := time.Now().UTC()
	dir := t.TempDir()
	raw := "https://api.osv.dev/v1/vulns/TEST"
	body := `{"id":"TEST"}`
	path := filepath.Join(dir, identity(raw)+".feed")
	os.WriteFile(path, []byte(body), 0600)
	writeJSON(path+".json", cacheMeta{Source: Source{ID: "osv", URL: raw, State: "ready", SHA256: hash([]byte(body)), Retrieved: now.Add(-24 * time.Hour), Checked: now.Add(-24 * time.Hour)}})
	f := Fetcher{Dir: dir, Client: &http.Client{Transport: roundTrip(func(*http.Request) (*http.Response, error) { return nil, errors.New("offline") })}}
	p, s, e := f.Get(context.Background(), "osv", raw, 100, time.Hour)
	if e != nil || p != path || s.State != "stale" || s.Retrieved.Equal(now) {
		t.Fatal(p, s, e)
	}
}
func TestAIRejectsInventedProof(t *testing.T) {
	a := Advisory{ID: "CVE-2099-0001", EvidenceIDs: []string{"fact-1"}, References: []Reference{{URL: "https://example.org/a", Retrieved: time.Now(), SHA256: "test-fixture", Excerpt: "Versions before 2.0 require option X."}}}
	v := aiVerdict{ID: a.ID, Status: "unknown", Summary: "证据不足", EvidenceIDs: []string{"fact-1"}, URLs: []string{"https://example.org/a"}, VersionRange: "before 2.0", VersionQuote: "Versions before 2.0"}
	if e := validateVerdict(v, a); e != nil {
		t.Fatal(e)
	}
	v.VersionQuote = "before 99.0"
	if validateVerdict(v, a) == nil {
		t.Fatal("invented range accepted")
	}
	v.VersionQuote = "Versions before 2.0"
	v.EvidenceIDs = []string{"invented"}
	if validateVerdict(v, a) == nil {
		t.Fatal("invented host evidence accepted")
	}
	v.EvidenceIDs = []string{"fact-1"}
	v.URLs = []string{"https://other.example/"}
	if validateVerdict(v, a) == nil {
		t.Fatal("invented source accepted")
	}
}
func TestDebianSourceVersionAndRuntime(t *testing.T) {
	path := filepath.Join(t.TempDir(), "debian.json")
	os.WriteFile(path, []byte(`{"foo":{"CVE-2099-0001":{"description":"synthetic parser fixture","releases":{"bookworm":{"status":"resolved","fixed_version":"1:2.0-2","urgency":"high"}}}}}`), 0600)
	s := inventory.Snapshot{OS: map[string]string{"ID": "debian", "VERSION_ID": "12"}, Packages: []inventory.Package{{Name: "libfoo", Version: "1:2.0-2+b1", Source: "foo (1:2.0-2)", Architecture: "amd64"}}, Assets: []inventory.Asset{{ID: "a", RuntimePackages: []inventory.Package{{Name: "libfoo"}}, Processes: []inventory.Process{{RuntimeState: "stale"}}}}}
	m, e := Debian(context.Background(), path, Source{}, s, nil)
	if e != nil || len(m.Findings) != 0 || m.Records != 1 {
		t.Fatal(m, e)
	}
	if items, _ := m.Settled().Find("CVE-2099-0001"); len(items) != 1 || items[0].Runtime == RuntimeVerified {
		t.Fatal("a service with replaced files was reported as verified", items)
	}
	earlier := []Finding{{ID: identity("CVE-2099-0001", "libfoo", "amd64", "debian"), Path: "debian", Status: "affected"}}
	m, e = Debian(context.Background(), path, Source{}, s, earlier)
	if e != nil || len(m.Findings) != 1 || m.Findings[0].Status != "unknown" || !m.Findings[0].RuntimeStale {
		t.Fatal(m, e)
	}
	s.Assets = nil
	m, e = Debian(context.Background(), path, Source{}, s, nil)
	if e != nil || len(m.Findings) != 0 || m.Records != 1 {
		t.Fatal(m, e)
	}
	if items, complete := m.Settled().Find("cve-2099-0001"); !complete || len(items) != 1 || items[0].Kind != SettledFixed || items[0].Source != "foo" || items[0].Version != "1:2.0-2" {
		t.Fatal(items, complete)
	}
	s.Packages[0].Source = "foo (1:2.0-1)"
	m, e = Debian(context.Background(), path, Source{}, s, nil)
	if e != nil || len(m.Findings) != 1 || m.Findings[0].Status != "affected" || len(m.packages) != 0 {
		t.Fatal(m, e)
	}
}
func TestOSVExactVersionAndRescan(t *testing.T) {
	s := inventory.Snapshot{Assets: []inventory.Asset{{ID: "asset", Dependencies: []inventory.Dependency{{Name: "minimist", Version: "1.2.5", Ecosystem: "npm", VersionKind: "installed", Evidence: "package-json-hash"}, {Name: "declared", Version: "1.0.0", Ecosystem: "npm", VersionKind: "declared_pin"}}}}}
	updated := false
	f := Fetcher{Dir: t.TempDir(), Client: &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.Method == "POST" {
			b, _ := io.ReadAll(r.Body)
			if strings.Contains(string(b), "declared") {
				t.Error("queried declared version")
			}
			if updated {
				return jsonResponse(`{"results":[{}]}`), nil
			}
			return jsonResponse(`{"results":[{"vulns":[{"id":"TEST-fixture"}]}]}`), nil
		}
		return jsonResponse(`{"id":"TEST-fixture","summary":"synthetic OSV fixture","affected":[{"package":{"name":"minimist","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"1.0.0"},{"fixed":"1.2.6"}]}]}]}`), nil
	})}}
	findings, _, n, w := f.OSV(context.Background(), s, nil)
	if n != 1 || len(w) != 1 || len(findings) != 1 || findings[0].Status != "affected" {
		t.Fatal(findings, n, w)
	}
	updated = true
	s.Assets[0].Dependencies[0].Version = "1.2.8"
	next, _, _, _ := f.OSV(context.Background(), s, findings)
	if len(next) != 1 || next[0].Status != "not_affected" || next[0].Installed != "1.2.8" {
		t.Fatal(next)
	}
}
func TestSnapshotPersistenceAndOfflineFailure(t *testing.T) {
	e := New(t.TempDir())
	defer e.Close()
	s := Empty()
	s.State = "ready"
	s.Findings = []Finding{{ID: "fixture", Status: "affected"}}
	if err := e.Save(s); err != nil {
		t.Fatal(err)
	}
	loaded, err := e.Load()
	if err != nil || len(loaded.Findings) != 1 {
		t.Fatal(err, loaded)
	}
	inv := inventory.Snapshot{CollectedAt: time.Now(), Status: "ready", OS: map[string]string{"ID": "ubuntu", "VERSION_ID": "24.04"}}
	o := DefaultOptions()
	o.Online = false
	got := e.Scan(context.Background(), inv, s, o, intelligence.Provider{}, false, &intelligence.Budget{}, func(string) {})
	if got.State != "partial" || len(got.Sources) != 1 || got.Sources[0].State != "missing" {
		t.Fatal(got)
	}
}
func TestOfficialUbuntuFeed(t *testing.T) {
	feed := os.Getenv("DONGHUANG_TEST_UBUNTU_FEED")
	if feed == "" {
		t.Skip("optional official-feed integration")
	}
	s := inventory.Snapshot{OS: map[string]string{"ID": "ubuntu", "VERSION_ID": "24.04"}, Packages: []inventory.Package{{Name: "php8.3-fpm", Version: "8.3.5-1", Architecture: "amd64"}}}
	m, e := Ubuntu(context.Background(), feed, Source{Retrieved: time.Now()}, s, nil)
	if e != nil {
		t.Fatal(e)
	}
	seen := false
	for _, v := range m.Findings {
		if v.Vulnerability == "CVE-2024-2756" {
			seen = true
			if v.Status != "affected" {
				t.Fatal(v)
			}
		}
	}
	if !seen {
		t.Fatal("official PHP record missing")
	}
	t.Log("official Ubuntu PHP records", m.Records)
	s.Packages[0].Version = "8.3.6-0maysync1"
	m, e = Ubuntu(context.Background(), feed, Source{}, s, m.Findings)
	if e != nil {
		t.Fatal(e)
	}
	for _, v := range m.Findings {
		if v.Vulnerability == "CVE-2024-2756" && v.Status != "not_affected" {
			t.Fatal(v)
		}
	}
	s.OS["VERSION_ID"] = "22.04"
	if _, e = Ubuntu(context.Background(), feed, Source{}, s, nil); e == nil {
		t.Fatal("wrong-release feed accepted")
	}
}
func TestOfficialDebianFeed(t *testing.T) {
	feed := os.Getenv("DONGHUANG_TEST_DEBIAN_FEED")
	if feed == "" {
		t.Skip("optional official-feed integration")
	}
	s := inventory.Snapshot{OS: map[string]string{"ID": "debian", "VERSION_ID": "12"}, Packages: []inventory.Package{{Name: "php8.2-cli", Version: "8.2.0-1", Source: "php8.2", Architecture: "amd64"}}}
	m, e := Debian(context.Background(), feed, Source{}, s, nil)
	if e != nil || m.Records < 10 {
		t.Fatal(m, e)
	}
	b, _ := json.Marshal(map[string]any{"source": "official Debian tracker", "records": m.Records})
	t.Log(string(b))
}

func TestDependencyUpgradeRequiresProcessRestart(t *testing.T) {
	s := inventory.Snapshot{Assets: []inventory.Asset{{ID: "asset", Processes: []inventory.Process{{PID: 42, StartTicks: "100", Executable: "/usr/bin/node"}}, Dependencies: []inventory.Dependency{{Name: "minimist", Version: "1.2.8", Ecosystem: "npm", VersionKind: "installed", Evidence: "installed-metadata"}}}}}
	old := Finding{ID: identity("TEST", "minimist", "npm"), Vulnerability: "TEST", Component: "minimist", Ecosystem: "npm", Installed: "1.2.5", Status: "affected", Path: "osv", RuntimeProcesses: processIdentities(s, []string{"asset"})}
	f := Fetcher{Dir: t.TempDir(), Client: &http.Client{Transport: roundTrip(func(*http.Request) (*http.Response, error) { return jsonResponse(`{"results":[{}]}`), nil })}}
	before, _, _, _ := f.OSV(context.Background(), s, []Finding{old})
	if len(before) != 1 || before[0].Status != "unknown" || !before[0].RuntimeStale {
		t.Fatal(before)
	}
	s.Assets[0].Processes[0].Executable = "/usr/bin/node (deleted)"
	deleted, _, _, _ := f.OSV(context.Background(), s, []Finding{old})
	if len(deleted) != 1 || deleted[0].Status != "unknown" || !deleted[0].RuntimeStale {
		t.Fatal("unlinked executable mistaken for restarted process", deleted)
	}
	s.Assets[0].Processes[0].Executable = "/usr/bin/node"
	s.Assets[0].Processes[0].StartTicks = "200" // The same PID reused by a new process is a new runtime.
	after, _, _, _ := f.OSV(context.Background(), s, before)
	if len(after) != 1 || after[0].Status != "not_affected" || after[0].RuntimeStale {
		t.Fatal(after)
	}
}
func TestConcurrentVersionsKeepAffectedFinding(t *testing.T) {
	out := Empty()
	out.Findings = []Finding{{ID: "same", Status: "affected", Installed: "1.2.5", Severity: "high", AssetIDs: []string{"old"}}, {ID: "same", Status: "not_affected", Installed: "1.2.8", AssetIDs: []string{"new"}}}
	finish(&out, Empty(), inventory.Snapshot{})
	// The service on the fixed version is not part of the affected finding.
	if len(out.Findings) != 1 || out.Findings[0].Status != "affected" || strings.Join(out.Findings[0].AssetIDs, ",") != "old" || out.Findings[0].Installed != "1.2.5" {
		t.Fatal(out.Findings)
	}
	out.Findings = []Finding{{ID: "same", Status: "affected", Installed: "1.2.5", AssetIDs: []string{"old"}}, {ID: "same", Status: "affected", Installed: "1.2.4", AssetIDs: []string{"older"}}}
	finish(&out, Empty(), inventory.Snapshot{})
	if len(out.Findings) != 1 || len(out.Findings[0].AssetIDs) != 2 {
		t.Fatal("two vulnerable versions are one finding on both services", out.Findings)
	}
}
func TestLivePublicTransport(t *testing.T) {
	if os.Getenv("DONGHUANG_TEST_LIVE_FEEDS") != "1" {
		t.Skip("explicit live network test")
	}
	f := Fetcher{Dir: t.TempDir(), Client: NewFeedClient(os.Getenv("DONGHUANG_TEST_DOH_FALLBACK") == "1")}
	defer f.Client.CloseIdleConnections()
	path, src, err := f.Get(context.Background(), "osv", "https://api.osv.dev/v1/vulns/GHSA-xvch-5gv4-984h", 1<<20, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil || validateOSVRecord(b) != nil || src.State != "ready" {
		t.Fatal(src, err)
	}
	t.Log("live HTTPS source", src.URL, src.SHA256)
}

func TestNVDProductFilter(t *testing.T) {
	var env nvdEnvelope
	body := `{"vulnerabilities":[{"cve":{"configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:thirdparty:wordpress_plugin:*:*:*:*:*:*:*:*"}]}]}]}}]}`
	if json.Unmarshal([]byte(body), &env) != nil {
		t.Fatal("fixture")
	}
	has, match := nvdProductMatch(env.Results[0].CVE.Configurations[0].Nodes, "php_fpm")
	if !has || match {
		t.Fatal("PHP mention incorrectly matches third-party plugin")
	}
}
func TestGitHubPublicPageEvidence(t *testing.T) {
	fixture := `<html><head><title>Test advisory · CVE-2099-0001 · GitHub</title></head><body><relative-time datetime="2026-10-28T00:00:00Z"></relative-time><relative-time datetime="2026-10-29T00:00:00Z"></relative-time><div><h2>Package</h2><div><span class="f4 text-bold">example-package</span><a href="/advisories?query=ecosystem%3Anpm">npm</a></div></div><span class="Label">High</span><div class="markdown-body">Synthetic parser evidence, not an actual vulnerability.</div></body></html>`
	p, e := parseGitHubPage([]byte(fixture))
	if e != nil || p.Packages["example-package"] != "npm" || p.CVE != "CVE-2099-0001" || p.Severity != "high" || p.Published == "" {
		t.Fatal(p, e)
	}
	if _, e = parseGitHubPage([]byte(`<html>Login required</html>`)); e == nil {
		t.Fatal("non-advisory page accepted")
	}
	if path := os.Getenv("DONGHUANG_TEST_GHSA_HTML"); path != "" {
		b, e := os.ReadFile(path)
		if e != nil {
			t.Fatal(e)
		}
		p, e = parseGitHubPage(b)
		if e != nil || p.Packages["minimist"] != "npm" || p.CVE != "CVE-2021-44906" {
			t.Fatal(p, e)
		}
		t.Log("official GitHub public page parsed", p.CVE, p.Published, p.Updated)
	}
}

func TestSemverAndBranchSpecificFixes(t *testing.T) {
	sequence := []string{"1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta", "1.0.0-beta.2", "1.0.0-beta.11", "1.0.0-rc.1", "1.0.0"}
	for i := 1; i < len(sequence); i++ {
		if cmp, ok := compareSemver(sequence[i-1], sequence[i]); !ok || cmp >= 0 {
			t.Fatal(sequence[i-1], sequence[i], cmp, ok)
		}
	}
	if cmp, ok := compareSemver("1.2.3+build1", "1.2.3+build2"); !ok || cmp != 0 {
		t.Fatal(cmp, ok)
	}
	if _, ok := compareSemver("1.02.3", "1.2.3"); ok {
		t.Fatal("invalid leading zero accepted")
	}
	for _, tc := range []struct{ version, expression, want string }{{"1.2.5", ">= 1.0.0, < 1.2.6 || < 0.2.4", "affected"}, {"1.2.8", ">= 1.0.0, < 1.2.6 || < 0.2.4", "not_affected"}, {"1.2.8", "^1.0.0", "unknown"}, {"1.2.8", "<= 1.2.8", "affected"}} {
		if actual := npmRangeStatus(tc.version, tc.expression); actual != tc.want {
			t.Fatal(tc, actual)
		}
	}
	var ad osvRecord
	json.Unmarshal([]byte(`{"affected":[{"ranges":[{"type":"SEMVER","events":[{"introduced":"1.0.0"},{"fixed":"1.2.6"}]}]},{"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"0.2.4"}]}]}]}`), &ad)
	fixes := []string{}
	for _, a := range ad.Affected {
		for _, r := range a.Ranges {
			fixes = append(fixes, relevantFixes("1.2.5", r)...)
		}
	}
	if len(fixes) != 1 || fixes[0] != "1.2.6" {
		t.Fatal("wrong release branch remediation", fixes)
	}
}

func TestStandalonePHPGetsRecentAdvisories(t *testing.T) {
	s := inventory.Snapshot{OS: map[string]string{"ID": "ubuntu"}, Assets: []inventory.Asset{{ID: "standalone-php", ObservedType: "unknown", Packages: []inventory.Package{{Name: "php8.3-cli", Version: "8.3.6-0ubuntu0.24.04.1", Source: "php8.3"}}, EvidenceIDs: []string{"dpkg-php"}}}}
	c := recentComponents(s)
	if len(c) != 1 || c[0].Term != "PHP" || c[0].Name != "php" {
		t.Fatal(c)
	}
	if assetComponent(inventory.Asset{ObservedType: "unknown"}) != "unknown" {
		t.Fatal("invented component identity")
	}
	s.Assets = []inventory.Asset{{ID: "apache-php", ObservedType: "apache", Packages: []inventory.Package{{Name: "apache2-bin", Version: "2.4.58", Source: "apache2"}}, RuntimePackages: []inventory.Package{{Name: "libapache2-mod-php8.3", Version: "8.3.6", Source: "php8.3"}}}}
	c = recentComponents(s)
	if len(c) != 2 {
		t.Fatal("mapped PHP runtime omitted", c)
	}
}

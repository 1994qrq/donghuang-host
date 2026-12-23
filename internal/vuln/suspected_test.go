package vuln

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"donghuang/internal/intelligence"
	"donghuang/internal/inventory"
)

func windowFixture() Advisory {
	quote := `{"vulnerable":true,"criteria":"cpe:2.3:a:php:php:*:*:*:*:*:*:*:*","versionStartIncluding":"8.3.0","versionEndExcluding":"8.3.9"}`
	url := "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2099-0001"
	return Advisory{ID: "CVE-2099-0001", Component: "php", Ecosystem: "ubuntu", Severity: "high", KnownStatus: "unknown", DistroReady: true, AssetIDs: []string{"php-listener"}, EvidenceIDs: []string{"dpkg-php"}, Versions: []VersionFact{{Package: "php8.3-fpm", Source: "php8.3", Version: "8.3.6-0ubuntu0.24.04.1", Upstream: "8.3.6", AssetID: "php-listener", EvidenceID: "dpkg-php", Running: true}}, Ranges: []UpstreamRange{{Lower: "8.3.0", Upper: "8.3.9", LowerInclusive: true, URL: url, Quote: quote}}, References: []Reference{{URL: url, Retrieved: time.Now(), SHA256: "synthetic-unit-fixture", Excerpt: quote}}}
}

func TestWindowAssessmentRequiresIndependentFacts(t *testing.T) {
	tests := []struct {
		name       string
		change     func(*Advisory)
		want, code string
	}{
		{"matching running upstream", func(*Advisory) {}, "suspected", "upstream_match"},
		{"lower inclusive", func(a *Advisory) { a.Versions[0].Upstream = "8.3.0" }, "suspected", "upstream_match"},
		{"upper exclusive", func(a *Advisory) { a.Versions[0].Upstream = "8.3.9" }, "unknown", "range_unverified"},
		{"different branch", func(a *Advisory) { a.Versions[0].Upstream = "8.2.1" }, "unknown", "range_unverified"},
		{"source failed", func(a *Advisory) { a.DistroReady = false }, "unknown", "feed_unavailable"},
		{"not running", func(a *Advisory) { a.Versions[0].Running = false }, "unknown", "range_unverified"},
		{"old mapped files", func(a *Advisory) { a.Versions[0].RuntimeStale = true }, "unknown", "runtime_stale"},
		{"version absent", func(a *Advisory) { a.Versions[0].Upstream = "" }, "unknown", "version_missing"},
		{"backport proof", func(a *Advisory) { a.Versions[0].DistroStatus = "not_affected" }, "unknown", "range_unverified"},
		{"fix exists but runtime unclear", func(a *Advisory) { a.Versions[0].DistroFixed = "8.3.6-0ubuntu0.24.04.2" }, "unknown", "range_unverified"},
		{"uncited quote", func(a *Advisory) { a.Ranges[0].Quote = "invented" }, "unknown", "range_unverified"},
		{"unretrieved source", func(a *Advisory) { a.References[0].Retrieved = time.Time{} }, "unknown", "range_unverified"},
		{"inverted bounds", func(a *Advisory) { a.Ranges[0].Lower = "9.0.0" }, "unknown", "range_unverified"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			a := windowFixture()
			tc.change(&a)
			f := recentFinding(a)
			if f.Status != tc.want || f.ReasonCode != tc.code {
				t.Fatalf("%+v", f)
			}
			if tc.want == "suspected" && !NeedsAction(f) {
				t.Fatal("suspected excluded from todo")
			}
		})
	}
}

func TestDistroProofMustMatchExactPackageAndCVE(t *testing.T) {
	base := Finding{Vulnerability: "CVE-2099-0001", Component: "php8.3-fpm", Ecosystem: "ubuntu", Path: "ubuntu", Status: "not_affected", Fixed: "8.3.6-0ubuntu0.24.04.1"}
	for _, tc := range []struct {
		name, component, id string
		ready               bool
		want                string
	}{
		{"backport overrides", "php8.3-fpm", base.Vulnerability, true, "not_affected"},
		{"same asset unrelated package", "nginx", base.Vulnerability, true, "suspected"},
		{"other CVE", "php8.3-fpm", "CVE-2099-0002", true, "suspected"},
		{"failed refresh", "php8.3-fpm", base.Vulnerability, false, "unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := windowFixture()
			f := base
			f.Component, f.Vulnerability = tc.component, tc.id
			attachDistro(&a, []Finding{f}, tc.ready, nil)
			if got := recentFinding(a).Status; got != tc.want {
				t.Fatal(got)
			}
		})
	}
}

func TestAIStatusCannotGrantOrEraseApplicability(t *testing.T) {
	a := windowFixture()
	for _, status := range []string{"affected", "not_affected", "unknown"} {
		v := aiVerdict{Status: status, Summary: "model explanation", VersionRange: "<99.0.0", VersionQuote: "invented"}
		if f := applyVerdict(a, v, "unit-model"); f.Status != "suspected" {
			t.Fatal(f)
		}
		a.Ranges = nil
		if f := applyVerdict(a, v, "unit-model"); f.Status != "unknown" {
			t.Fatal(f)
		}
		a = windowFixture()
	}
}

func TestStructuredNVDRangeUsesActualBytes(t *testing.T) {
	var nodes []nvdNode
	raw := `[{"operator":"OR","cpeMatch":[{"criteria":"cpe:2.3:a:php:php:*:*:*:*:*:*:*:*", "vulnerable":true,"versionStartIncluding":"8.3.0","versionEndExcluding":"8.3.9"}]}]`
	if json.Unmarshal([]byte(raw), &nodes) != nil {
		t.Fatal("fixture")
	}
	r, refs := nvdRanges(nodes, "php", "https://services.nvd.nist.gov/rest/json/cves/2.0", Source{SHA256: "fixture", Retrieved: time.Now()})
	if len(r) != 1 || len(refs) != 1 || !strings.Contains(raw, r[0].Quote) || !r[0].contains("8.3.6") {
		t.Fatal(r, refs)
	}
	nodes[0].Operator = "AND"
	if rr, _ := nvdRanges(nodes, "php", "", Source{}); len(rr) != 0 {
		t.Fatal("platform AND interpreted as unconditional")
	}
	nodes[0].Operator = "OR"
	nodes[0].Negate = true
	if rr, _ := nvdRanges(nodes, "php", "", Source{}); len(rr) != 0 {
		t.Fatal("negated range accepted")
	}
}

func TestPHPWindowBeforeNVDConfiguration(t *testing.T) {
	a := windowFixture()
	a.Ranges = nil
	quote := "In PHP versions 8.1.* before 8.1.30, 8.2.* before 8.2.24, 8.3.* before 8.3.12, an issue exists."
	a.References[0].Excerpt = quote
	if f := recentFinding(a); f.Status != "suspected" {
		t.Fatal(f)
	}
	for _, text := range []string{"Fixed in PHP versions 8.3.* before 8.3.12,", "PHP versions 8.3.* before 8.4.1,", "Other software uses PHP versions 8.3.* before 8.3.12,", "PHP versions before 8.3.12 unless disabled", "PHP versions 8.3.* before 8.3.12, on Windows are affected.", "PHP versions 8.3.* before 8.3.12, are not affected."} {
		a.References[0].Excerpt = text
		if f := recentFinding(a); f.Status != "unknown" {
			t.Fatal(text, f)
		}
	}
}

func TestUpstreamExtractionDoesNotGuess(t *testing.T) {
	for input, want := range map[string]string{"2:8.3.6-0ubuntu0.24.04.1": "8.3.6", "1.24.0-2ubuntu7.1": "1.24.0", "3.12.3+dfsg-1ubuntu1": "3.12.3", "9.6p1-3ubuntu13": "9.6p1", "8.3.6~rc1-1": "", "8.3.6+really8.1.2-1": "", "php=8.3.6": ""} {
		if got := upstreamVersion(input); got != want {
			t.Fatal(input, got, want)
		}
	}
}

func TestRecentDependencyCannotClearStaleRuntime(t *testing.T) {
	a := Advisory{ID: "CVE-2099-0001", Component: "example", Ecosystem: "npm", KnownStatus: "not_affected"}
	attachDistro(&a, []Finding{{Vulnerability: a.ID, Component: a.Component, Ecosystem: a.Ecosystem, Path: "osv", Status: "unknown", RuntimeStale: true}}, true, nil)
	f := recentFinding(a)
	if f.Status != "unknown" || !f.RuntimeStale || f.ReasonCode != "runtime_stale" {
		t.Fatal(f)
	}
}

func TestDoHIsOptInAndTransportIsReplaced(t *testing.T) {
	if DefaultOptions().FeedDoHFallback {
		t.Fatal("DoH must default off")
	}
	r := publicResolver{}
	if _, err := r.lookup(context.Background(), "localhost"); err == nil || !strings.Contains(err.Error(), "feed_doh_fallback") {
		t.Fatal(err)
	}
	e := New(t.TempDir())
	defer e.Close()
	old := e.Fetcher.Client
	o := DefaultOptions()
	o.Enabled = false
	o.FeedDoHFallback = true
	e.Scan(context.Background(), inventory.Snapshot{}, Empty(), o, intelligence.Provider{}, false, &intelligence.Budget{}, func(string) {})
	if old == e.Fetcher.Client {
		t.Fatal("transport not reset on enabling")
	}
	old = e.Fetcher.Client
	o.FeedDoHFallback = false
	e.Scan(context.Background(), inventory.Snapshot{}, Empty(), o, intelligence.Provider{}, false, &intelligence.Budget{}, func(string) {})
	if old == e.Fetcher.Client {
		t.Fatal("transport not reset on disabling")
	}
}

func TestUbuntuDetailedReasonsAndSourceIdentity(t *testing.T) {
	p := inventory.Package{Name: "php8.3-fpm", Version: "8.3.6-1", Source: "php8.3"}
	s := inventory.Snapshot{OS: map[string]string{"ID": "ubuntu", "VERSION_ID": "24.04"}}
	for _, tc := range []struct{ status, desc, want, code string }{{"needed", "", "unknown", "distro_pending"}, {"deferred", "maintenance", "unknown", "distro_pending"}, {"ignored", "end of life", "unknown", "distro_unfixed"}, {"needs-triage", "", "unknown", "distro_triage"}, {"not-affected", "", "not_affected", "distro_confirmed"}, {"released", "8.3.7-1", "affected", "distro_confirmed"}, {"released", "8.3.6-1", "not_affected", "distro_confirmed"}} {
		t.Run(tc.status+tc.desc, func(t *testing.T) {
			var ad ubuntuCVE
			raw := `{"id":"CVE-2099-0001","packages":[{"name":"php8.3","statuses":[{"release_codename":"noble","status":"` + tc.status + `","description":"` + tc.desc + `"}]}]}`
			json.Unmarshal([]byte(raw), &ad)
			f := Finding{Vulnerability: ad.ID, Path: "ubuntu"}
			if !applyUbuntuStatus(&f, ad, Source{}, linkPackages(s, "ubuntu"), p) || f.Status != tc.want || f.ReasonCode != tc.code {
				t.Fatal(f)
			}
			ad.ID = "CVE-2099-0002"
			if applyUbuntuStatus(&f, ad, Source{}, linkPackages(s, "ubuntu"), p) {
				t.Fatal("mismatched CVE applied")
			}
		})
	}
}

func TestUbuntuStatusFailuresDoNotStarveTheQueue(t *testing.T) {
	called := map[string]int{}
	f := Fetcher{Dir: t.TempDir(), Client: &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		called[r.URL.Path]++
		return nil, fmt.Errorf("synthetic unavailable source")
	})}}
	s := inventory.Snapshot{OS: map[string]string{"ID": "ubuntu", "VERSION_ID": "24.04"}}
	findings := []Finding{}
	for i := 0; i < 100; i++ {
		findings = append(findings, Finding{Vulnerability: fmt.Sprintf("CVE-2099-%04d", 1000+i), Path: "ubuntu", Status: "unknown", ReasonCode: "distro_triage"})
	}
	_, pending := f.UbuntuStatuses(context.Background(), s, findings)
	if len(called) != 48 || pending != 100 {
		t.Fatal(len(called), pending)
	}
	f.UbuntuStatuses(context.Background(), s, findings)
	if len(called) != 96 {
		t.Fatal("failed priority items starved the remaining queue", len(called))
	}
	for path, n := range called {
		if n != 1 {
			t.Fatal("retry backoff bypassed", path, n)
		}
	}
}

func TestFailedAIAnalysisDoesNotConsumeEveryRound(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"not valid JSON"}}]}`))
	}))
	defer server.Close()
	t.Setenv("DONGHUANG_TEST_BACKOFF_KEY", "unit-fixture-not-a-real-key")
	p := intelligence.Provider{Enabled: true, Endpoint: server.URL + "/v1", Model: "unit-model", KeyEnv: "DONGHUANG_TEST_BACKOFF_KEY", TimeoutMS: 1000, PerMinute: 6}
	e := New(t.TempDir())
	defer e.Close()
	a := windowFixture()
	budget := &intelligence.Budget{}
	if _, called, err := e.analyse(context.Background(), a, p, budget); !called || err == nil {
		t.Fatal(called, err)
	}
	if _, called, err := e.analyse(context.Background(), a, p, budget); called || err == nil {
		t.Fatal("failed item consumed budget again", called, err)
	}
	a.ID = "CVE-2099-0002"
	if _, called, err := e.analyse(context.Background(), a, p, budget); !called || err == nil {
		t.Fatal("next item did not receive budget", called, err)
	}
	if calls.Load() != 2 {
		t.Fatal(calls.Load())
	}
}

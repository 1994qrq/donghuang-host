package vuln

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestNodeOfficialDecisionDoesNotNegateUnknown(t *testing.T) {
	for _, tc := range []struct{ v, p, version, status, code string }{
		{"22.x", "^22.17.1", "22.16.0", "suspected", "official_upstream_match"},
		{"22.x", "bad", "22.16.0", "unknown", "patched_range_unparsed"},
		{"22.x", "", "22.16.0", "suspected", "official_upstream_match"},
		{"bad", "^22.17.1", "22.17.1", "not_affected", "official_patched"},
		{"24.x", "^24.4.1", "22.17.1", "unknown", "branch_not_assessed"},
	} {
		status, code, _ := nodeOfficialDecision(nodeOfficialRecord{Vulnerable: tc.v, Patched: tc.p}, tc.version)
		if status != tc.status || code != tc.code {
			t.Fatal(tc, status, code)
		}
	}
}

func TestOfficialNodeCatalogUsesRealSubjectProofAndKeepsUnnumberedAdvisories(t *testing.T) {
	body := `{"1":{"cve":["CVE-2099-7411"],"vulnerable":"22.x","patched":"^22.17.1","affectedEnvironments":["all"],"severity":"high"},"2":{"cve":[],"vulnerable":"22.x","patched":"^22.17.1","affectedEnvironments":["all"]}}`
	fetcher := &Fetcher{Dir: t.TempDir(), Client: &http.Client{Transport: runtimeTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.String() != nodeOfficialURL {
			t.Fatal("unexpected URL", r.URL)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
	})}}
	s := languageRuntimeFixture("nodejs", "22.16.0", 101)
	ff, ss, cc := fetcher.RuntimeNodeOfficial(context.Background(), s, nil)
	before := Snapshot{Findings: ff, Sources: ss, Coverage: cc}
	finish(&before, Empty(), s)
	if len(before.Findings) != 2 {
		t.Fatal(before.Findings)
	}
	for _, f := range before.Findings {
		if f.Status != "suspected" || f.RuntimeSubjectKey == "" {
			t.Fatal(f)
		}
	}
	s = languageRuntimeFixture("nodejs", "22.17.1", 202)
	ff, ss, cc = fetcher.RuntimeNodeOfficial(context.Background(), s, before.Findings)
	after := Snapshot{Findings: ff, Sources: ss, Coverage: cc}
	finish(&after, before, s)
	if len(after.Findings) != 2 {
		t.Fatal(after.Findings)
	}
	for _, f := range after.Findings {
		if f.Status != "not_affected" || f.ReasonCode != "official_patched" {
			t.Fatal(f)
		}
	}
}

func TestOfficialNodeAndNVDConflictCannotLowerRiskOrGrantRepair(t *testing.T) {
	for _, tc := range []struct{ nvd, official, want string }{
		{"suspected", "not_affected", "unknown"}, {"not_affected", "suspected", "suspected"}, {"unknown", "suspected", "suspected"}, {"suspected", "unknown", "suspected"}, {"unknown", "not_affected", "not_affected"},
	} {
		a := Finding{ID: "same-subject", Component: "nodejs", Status: tc.nvd, ReasonCode: "upstream_match"}
		b := Finding{ID: "same-subject", Component: "nodejs", Status: tc.official, ReasonCode: "official_patched"}
		out := mergeOfficialRuntimeFindings([]Finding{a}, []Finding{b})
		if len(out) != 1 || out[0].Status != tc.want {
			t.Fatal(tc, out)
		}
		if tc.nvd == "suspected" && tc.official == "not_affected" && out[0].ReasonCode != "advisory_conflict" {
			t.Fatal(out)
		}
	}
	out := mergeOfficialRuntimeFindings([]Finding{{ID: "nvd-only", Component: "nodejs", Status: "not_affected", ReasonCode: "upstream_excluded"}}, nil)
	if out[0].Status != "unknown" {
		t.Fatal("NVD absence became fix proof", out)
	}
}

func TestOfficialNodeURLIsExactAndDoesNotExpandGitHubAccess(t *testing.T) {
	if !AllowedURL(nodeOfficialURL) {
		t.Fatal("official source rejected")
	}
	for _, u := range []string{nodeOfficialURL + "?other=1", nodeOfficialURL + ".bak", strings.Replace(nodeOfficialURL, "nodejs/security-wg", "evil/security-wg", 1)} {
		if AllowedURL(u) {
			t.Fatal("source boundary expanded", u)
		}
	}
}

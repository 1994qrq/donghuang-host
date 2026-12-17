package vuln

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestNodeVersionOnlyExclusionRejectsNegationAndMalformedBounds(t *testing.T) {
	for _, tc := range []struct {
		name, version, lower, upper string
		negate, want                bool
	}{
		{"corrected-lts", "22.16.0", "22.0.0", "22.15.1", false, true},
		{"upgraded-major", "24.0.0", "22.0.0", "22.17.1", false, true},
		{"still-hit", "22.16.0", "22.0.0", "22.17.1", false, false},
		{"negated", "22.16.0", "22.0.0", "22.15.1", true, false},
		{"bad-bound", "22.16.0", "bad", "22.15.1", false, false},
		{"reversed", "22.16.0", "22.18.0", "22.15.1", false, false},
	} {
		var nodes []nvdNode
		b := fmt.Sprintf(`[{"operator":"OR","negate":%t,"cpeMatch":[{"criteria":"cpe:2.3:a:nodejs:node.js:*:*:*:*:lts:*:*:*","vulnerable":true,"versionStartIncluding":%q,"versionEndExcluding":%q}]}]`, tc.negate, tc.lower, tc.upper)
		if err := json.Unmarshal([]byte(b), &nodes); err != nil {
			t.Fatal(err)
		}
		seen, safe := nodeVersionScopeExcluded(nodes, tc.version)
		if seen && safe != tc.want || tc.want && !seen {
			t.Fatal(tc, seen, safe)
		}
	}
}

func TestMalformedPHPHistoryRangeDoesNotCertifyRepair(t *testing.T) {
	body := `{"format":"NVD_CVE","startIndex":0,"totalResults":1,"vulnerabilities":[{"cve":{"id":"CVE-2099-7499","configurations":[{"nodes":[{"operator":"OR","cpeMatch":[{"criteria":"cpe:2.3:a:php:php:*:*:*:*:*:*:*:*","vulnerable":true,"versionStartIncluding":"8.2.0","versionEndExcluding":"unparsed-version"}]}]}]}}]}`
	f := &Fetcher{Dir: t.TempDir(), Client: &http.Client{Transport: runtimeTransport(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
	})}}
	s := runtimeFixture()
	s.Assets[0].Processes[0].SourceRuntime.Version = "8.2.30"
	rows, _, coverage := f.RuntimePHP(context.Background(), s, []Finding{{Vulnerability: "CVE-2099-7499", Component: "php", Path: "upstream_runtime"}})
	if len(coverage) != 1 || coverage[0].Records != 1 {
		t.Fatal("fixture source was not evaluated", coverage)
	}
	for _, row := range rows {
		if row.Status == "not_affected" {
			t.Fatal("malformed range became a negative proof", row)
		}
	}
}

func TestRuntimeInvalidRangeCannotBeUsedAsAnExclusion(t *testing.T) {
	for _, component := range []string{"php", "nodejs", "python"} {
		for _, r := range []UpstreamRange{{Lower: "bad", Upper: "99.0.0"}, {Lower: "3.0.0", Upper: "2.0.0"}, {Lower: "3.0.0", Upper: "3.0.0"}, {Upper: "3.14.0rc1"}} {
			if _, ok := runtimeNVDRange(r, component); ok {
				t.Fatal(component, r)
			}
		}
	}
	r, ok := runtimeNVDRange(UpstreamRange{Lower: "22.0", Upper: "22.1", LowerInclusive: true, UpperInclusive: false}, "nodejs")
	if !ok || !r.contains("22.0.0") || r.contains("22.1.0") {
		t.Fatal("two-part half-open release range changed", r, ok)
	}
}

package vuln

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestNodePositiveEvidenceSurvivesAgreementThenSourceOutage(t *testing.T) {
	for _, variant := range []string{"prior_conflict", "agreement", "stale"} {
		t.Run(variant, func(t *testing.T) {
			s := languageRuntimeFixture("nodejs", "22.16.0", 202)
			previous := Empty()
			phases := []string{"agreement", "outage", "missing", "excluded"}
			if variant == "prior_conflict" {
				phases = append([]string{"conflict"}, phases...)
			}
			for _, phase := range phases {
				s.RuntimeComponents[0].Instances[0].CodeState = "current"
				if variant == "stale" && phase == "agreement" {
					s.RuntimeComponents[0].Instances[0].CodeState = "exe_replaced"
				}
				fetcher := &Fetcher{Dir: t.TempDir(), Client: &http.Client{Transport: runtimeTransport(func(r *http.Request) (*http.Response, error) {
					patch, upper, code := "^22.15.1", "22.17.0", 200
					if phase == "agreement" {
						patch = "^22.17.1"
					}
					body := fmt.Sprintf(`{"1":{"cve":["CVE-2099-7411"],"vulnerable":"22.x","patched":%q,"affectedEnvironments":["all"]}}`, patch)
					if r.URL.String() != nodeOfficialURL {
						if phase == "excluded" {
							upper = "22.15.1"
						}
						body = fmt.Sprintf(`{"format":"NVD_CVE","startIndex":0,"totalResults":1,"vulnerabilities":[{"cve":{"id":"CVE-2099-7411","configurations":[{"nodes":[{"operator":"OR","cpeMatch":[{"criteria":"cpe:2.3:a:nodejs:node.js:*:*:*:*:*:*:*:*","vulnerable":true,"versionStartIncluding":"22.0.0","versionEndExcluding":%q}]}]}]}}]}`, upper)
						if phase == "outage" {
							code, body = 503, "unavailable"
						}
						if phase == "missing" {
							body = `{"format":"NVD_CVE","startIndex":0,"totalResults":0,"vulnerabilities":[]}`
						}
					}
					return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
				})}}
				ff, ss, cc := fetcher.RuntimeUpstreams(context.Background(), s, previous.Findings)
				out := Snapshot{Findings: ff, Sources: ss, Coverage: cc}
				finish(&out, previous, s)
				if len(out.Findings) != 1 {
					t.Fatalf("%s: %#v", phase, out.Findings)
				}
				f := out.Findings[0]
				want := "unknown"
				if phase == "agreement" {
					want = "suspected"
					if variant == "stale" {
						want = "unknown"
					}
				}
				if phase == "excluded" {
					want = "not_affected"
				}
				if f.Status != want {
					t.Fatalf("%s got %s/%s want %s", phase, f.Status, f.ReasonCode, want)
				}
				if phase == "agreement" && variant != "stale" && f.SourceVerification != "cross_checked" {
					t.Fatal("fresh agreement should remain visible", f.SourceVerification)
				}
				previous = out
			}
		})
	}
}

func TestUnparsedNVDVersionRangesRemainVisible(t *testing.T) {
	for _, tc := range []struct{ component, version, lower, upper string }{
		{"nodejs", "22.0.5", "22.0.0", "22.1"}, {"php", "8.2.10", "8.2.0", "8.3.0RC1"}, {"python", "3.12.10", "3.12.0", "3.14.0rc1"},
	} {
		t.Run(tc.component, func(t *testing.T) {
			product := runtimeProducts[tc.component]
			body := fmt.Sprintf(`{"format":"NVD_CVE","startIndex":0,"totalResults":1,"vulnerabilities":[{"cve":{"id":"CVE-2099-7411","configurations":[{"nodes":[{"operator":"OR","cpeMatch":[{"criteria":"cpe:2.3:a:%s:*:*:*:*:*:*:*:*","vulnerable":true,"versionStartIncluding":%q,"versionEndIncluding":%q}]}]}]}}]}`, product, tc.lower, tc.upper)
			fetcher := &Fetcher{Dir: t.TempDir(), Client: &http.Client{Transport: runtimeTransport(func(*http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
			})}}
			s := languageRuntimeFixture(tc.component, tc.version, 202)
			rows, _, coverage := fetcher.runtimeProduct(context.Background(), s, tc.component)
			if len(rows) != 1 || rows[0].Status != "unknown" || rows[0].ReasonCode != "range_unverified" && rows[0].ReasonCode != "version_hit_condition_unverified" {
				t.Fatal("unparsed CVE disappeared", rows)
			}
			if len(coverage) != 1 || coverage[0].State != "checked_with_gaps" || !completeRuntimeQuery(coverage[0]) {
				t.Fatal(coverage)
			}
			if tc.component == "nodejs" {
				if !rows[0].NVDPositiveObserved {
					t.Fatal("definite subset hit lost")
				}
				patched := rows[0]
				patched.Status, patched.ReasonCode, patched.NVDPositiveObserved = "not_affected", "official_patched", false
				merged := mergeOfficialRuntimeFindings(rows, []Finding{patched})
				if len(merged) != 1 || merged[0].Status != "unknown" || merged[0].ReasonCode != "advisory_conflict" {
					t.Fatal("ambiguous upper erased definite conflict", merged)
				}
			}
		})
	}
}

func TestNodeCatalogRejectsUnicodeFieldAliases(t *testing.T) {
	if _, err := decodeNodeCatalog([]byte(`{"1":{"affectedEnvironments":["win32"],"affectedEnvironmentſ":["all"]}}`)); err == nil {
		t.Fatal("encoding/json case-fold alias accepted")
	}
}

func TestNodeInclusivePartialUpperCannotCertifyExclusion(t *testing.T) {
	if _, ok := runtimeNVDRange(UpstreamRange{Lower: "22.0", LowerInclusive: true, Upper: "22.1", UpperInclusive: true}, "nodejs"); ok {
		t.Fatal("ambiguous inclusive partial upper admitted as proof")
	}
}

package vuln

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"donghuang/internal/inventory"
)

func testNodeOfficialCatalog(t *testing.T, body, version string, previous []Finding) []Finding {
	t.Helper()
	f := &Fetcher{Dir: t.TempDir(), Client: &http.Client{Transport: runtimeTransport(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
	})}}
	s := languageRuntimeFixture("nodejs", version, 202)
	ff, ss, cc := f.RuntimeNodeOfficial(context.Background(), s, previous)
	out := Snapshot{Findings: ff, Sources: ss, Coverage: cc}
	finish(&out, Snapshot{Findings: previous}, s)
	return out.Findings
}

func TestNodeIdentifierPromotionKeepsOldProcessObligationAndImmutableHistory(t *testing.T) {
	scan := func(s inventory.Snapshot, prior Snapshot, numbered bool) Snapshot {
		ids := "[]"
		if numbered {
			ids = `["CVE-2099-7411"]`
		}
		body := `{"1":{"cve":` + ids + `,"description":"Stable alias regression entry","vulnerable":"22.x","patched":"^22.17.1","affectedEnvironments":["all"]}}`
		fetcher := &Fetcher{Dir: t.TempDir(), Client: &http.Client{Transport: runtimeTransport(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
		})}}
		ff, ss, cc := fetcher.RuntimeNodeOfficial(context.Background(), s, prior.Findings)
		out := Snapshot{Findings: ff, Sources: ss, Coverage: cc}
		finish(&out, prior, s)
		return out
	}
	before := scan(languageRuntimeFixture("nodejs", "22.16.0", 101), Empty(), false)
	if len(before.Findings) != 1 || before.Findings[0].Vulnerability != "NODE-CORE-1" {
		t.Fatal(before.Findings)
	}
	original, _ := json.Marshal(before)
	next := languageRuntimeFixture("nodejs", "22.17.1", 202)
	next.ProcessLiveness = append(next.ProcessLiveness, before.Findings[0].RuntimeObservations[0].LivenessKey)
	pending := scan(next, before, true)
	if len(pending.Findings) != 1 || pending.Findings[0].Vulnerability != "CVE-2099-7411" || pending.Findings[0].Status != "unknown" || len(pending.Findings[0].PendingRuntimeProcesses) == 0 {
		t.Fatal("identifier promotion hid old code or left a phantom", pending.Findings)
	}
	after := scan(languageRuntimeFixture("nodejs", "22.17.1", 202), pending, true)
	if len(after.Findings) != 1 || after.Findings[0].Status != "not_affected" {
		t.Fatal(after.Findings)
	}
	unchanged, _ := json.Marshal(before)
	if !bytes.Equal(original, unchanged) {
		t.Fatal("original receipt mutated")
	}
}

func TestNodeSourceAvailabilityLabelsDoNotInventPerCVECrossCheck(t *testing.T) {
	base := Finding{ID: "member", Component: "nodejs", Installed: "22.17.1", RuntimeComponentIDs: []string{"component"}, Status: "not_affected", ReasonCode: "official_patched"}
	for _, tc := range []struct {
		state      string
		comparable bool
		want       string
	}{{"unchecked", false, "official_only"}, {"checked", false, "secondary_unmapped"}, {"checked", true, "cross_checked"}} {
		rows := []Finding{base}
		var nvd []Finding
		if tc.comparable {
			nvd = []Finding{{ID: base.ID, ReasonCode: "upstream_excluded"}}
		}
		markNodeCrossSourceEvidence(rows, []Coverage{{Kind: "runtime_query", State: tc.state, Version: base.Installed, RuntimeComponentIDs: base.RuntimeComponentIDs}}, nvd)
		if rows[0].SourceVerification != tc.want || rows[0].Status != "not_affected" {
			t.Fatal(tc, rows)
		}
	}
}

func TestNodeVendorGroupsAreStableAcrossHistoryAndUnrelatedBranches(t *testing.T) {
	body := `{"1":{"cve":["CVE-2099-7411"],"vulnerable":"22.x","patched":"^22.18.0","affectedEnvironments":["all"]},"2":{"cve":["CVE-2099-7411"],"vulnerable":"18.x","patched":"^18.20.5","affectedEnvironments":["all"]}}`
	first := testNodeOfficialCatalog(t, body, "22.16.0", nil)
	second := testNodeOfficialCatalog(t, body, "22.16.0", first)
	for _, rows := range [][]Finding{first, second} {
		if len(rows) != 1 || rows[0].Status != "suspected" {
			t.Fatal("history changed a source decision", rows)
		}
	}
	windows := strings.Replace(body, `"vulnerable":"18.x","patched":"^18.20.5","affectedEnvironments":["all"]`, `"vulnerable":"22.x","patched":"^22.18.0","affectedEnvironments":["win32"]`, 1)
	rows := testNodeOfficialCatalog(t, windows, "22.16.0", first)
	if len(rows) != 1 || rows[0].Status != "suspected" {
		t.Fatal("another platform hid a positive row", rows)
	}
}

func TestNodePartialCatalogCannotCertifyFix(t *testing.T) {
	seed := testNodeOfficialCatalog(t, `{"1":{"cve":["CVE-2099-7411"],"vulnerable":"22.x","patched":"^22.17.1","affectedEnvironments":["all"]}}`, "22.16.0", nil)
	for _, bad := range []string{
		`{"cve":["CVE-2099-7411"],"vulnerable":"22.x","patched":"^22.18.0","affectedEnvironments":"all"}`,
		`{"cve":["CVE-2099-7411"],"vulnerable":"22.x","affectedEnvironments":["all"]}`,
		`{"cve":["not-a-cve"],"vulnerable":"22.x","patched":"^22.18.0","affectedEnvironments":["all"]}`,
	} {
		body := `{"1":{"cve":["CVE-2099-7411"],"vulnerable":"22.x","patched":"^22.17.1","affectedEnvironments":["all"]},"2":` + bad + `}`
		rows := testNodeOfficialCatalog(t, body, "22.17.1", seed)
		found := false
		for _, row := range rows {
			if row.Status == "not_affected" {
				t.Fatal("partial official source granted repair", row)
			}
			if row.Vulnerability == "CVE-2099-7411" {
				found = true
				if row.Status != "unknown" || row.ReasonCode != "official_source_partial" {
					t.Fatal("partial source hid the known target", row)
				}
			}
		}
		if !found {
			t.Fatal("partial source result vanished", rows)
		}
	}
}

func TestNodeObservedConflictSurvivesNVDOutageAndMissingRecord(t *testing.T) {
	s := languageRuntimeFixture("nodejs", "22.16.0", 202)
	prior := Empty()
	for _, phase := range []string{"edition_hit", "both_unavailable", "unavailable", "record_missing", "fresh_exclusion"} {
		fetcher := &Fetcher{Dir: t.TempDir(), Client: &http.Client{Transport: runtimeTransport(func(r *http.Request) (*http.Response, error) {
			body := `{"1":{"cve":["CVE-2099-7411"],"vulnerable":"22.x","patched":"^22.15.1","affectedEnvironments":["all"],"severity":"high"}}`
			code := 200
			if phase == "both_unavailable" {
				return &http.Response{StatusCode: 503, Body: io.NopCloser(strings.NewReader("sources unavailable")), Header: make(http.Header)}, nil
			}
			if r.URL.String() != nodeOfficialURL {
				if phase == "unavailable" {
					code = 503
					body = "source unavailable"
				} else if phase == "record_missing" {
					body = `{"format":"NVD_CVE","startIndex":0,"totalResults":0,"vulnerabilities":[]}`
				} else {
					edition, upper := "lts", "22.17.0"
					if phase == "fresh_exclusion" {
						edition, upper = "lts", "22.15.1"
					}
					body = fmt.Sprintf(`{"format":"NVD_CVE","startIndex":0,"totalResults":1,"vulnerabilities":[{"cve":{"id":"CVE-2099-7411","configurations":[{"nodes":[{"operator":"OR","cpeMatch":[{"criteria":"cpe:2.3:a:nodejs:node.js:*:*:*:*:%s:*:*:*","vulnerable":true,"versionStartIncluding":"22.0.0","versionEndExcluding":"%s"}]}]}]}}]}`, edition, upper)
				}
			}
			return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
		})}}
		ff, ss, cc := fetcher.RuntimeUpstreams(context.Background(), s, prior.Findings)
		out := Snapshot{Findings: ff, Sources: ss, Coverage: cc}
		finish(&out, prior, s)
		if len(out.Findings) != 1 {
			t.Fatal(phase, out.Findings)
		}
		f := out.Findings[0]
		if phase == "fresh_exclusion" {
			if f.Status != "not_affected" || f.SourceConflictKind != "" {
				t.Fatal("fresh comparable exclusion did not clear conflict", f)
			}
		} else {
			if f.Status != "unknown" || f.SourceConflictKind != "cross_source" {
				t.Fatal("observed conflict was erased", phase, f)
			}
			if phase == "edition_hit" && f.ReasonCode != "advisory_conflict" {
				t.Fatal("NVD parser did not reach merge conflict", f)
			}
			if phase == "edition_hit" {
				quoted := false
				for _, ref := range f.References {
					quoted = quoted || strings.Contains(ref.Excerpt, `"versionEndExcluding":"22.17.0"`) && strings.Contains(ref.Excerpt, `:lts:`)
				}
				if !quoted {
					t.Fatal("conflict lost raw NVD range", f.References)
				}
			}
			if phase != "edition_hit" && phase != "both_unavailable" && f.ReasonCode != "conflict_unrecheckable" {
				t.Fatal("historical source conflict missing", phase, f)
			}
		}
		prior = out
	}
}

func TestNodeSourceConflictUsesVersionHitsAndPreservesConditions(t *testing.T) {
	nvd := Finding{ID: "target", Component: "nodejs", Status: "unknown", ReasonCode: "version_hit_condition_unverified", Conditions: []Condition{{Description: "NVD edition unresolved", Status: "unknown"}}}
	patched := Finding{ID: "target", Component: "nodejs", Status: "not_affected", ReasonCode: "official_patched"}
	rows := mergeOfficialRuntimeFindings([]Finding{nvd}, []Finding{patched})
	if len(rows) != 1 || rows[0].Status != "unknown" || rows[0].ReasonCode != "advisory_conflict" || len(rows[0].Conditions) != 1 {
		t.Fatal(rows)
	}
	patched.Status, patched.ReasonCode = "suspected", "official_upstream_match"
	rows = mergeOfficialRuntimeFindings([]Finding{nvd}, []Finding{patched})
	if rows[0].Status != "suspected" || len(rows[0].Conditions) != 1 {
		t.Fatal("source conditions lost", rows)
	}
}

func TestNodeCatalogRejectsDuplicateRecordsAndFields(t *testing.T) {
	for _, body := range []string{`{"1":{},"1":{}}`, `{"1":{"patched":"^22.0.0","patched":""}}`, `{"1":{"patched":"","PATCHED":"^22.0.0"}}`, `{"1":{}} {"2":{}}`} {
		if _, err := decodeNodeCatalog([]byte(body)); err == nil {
			t.Fatal("ambiguous catalog accepted", body)
		}
	}
	if rows, err := decodeNodeCatalog([]byte(`{"1":{"cve":["CVE-2099-7411"],"patched":"^22.0.0"}}`)); err != nil || len(rows) != 1 {
		t.Fatal(rows, err)
	}
}

func TestNodeOtherPlatformDoesNotChangeLinuxPatchOrSeverity(t *testing.T) {
	body := `{"0":{"cve":["CVE-2099-7411"],"vulnerable":"22.x","patched":"^22.99.0","affectedEnvironments":["win32"],"severity":"critical","description":"Windows only"},"1":{"cve":["CVE-2099-7411"],"vulnerable":"22.x","patched":"^22.17.1","affectedEnvironments":["all"],"severity":"low","description":"General patch"}}`
	for _, linux := range []bool{true, false} {
		f := &Fetcher{Dir: t.TempDir(), Client: &http.Client{Transport: runtimeTransport(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
		})}}
		s := languageRuntimeFixture("nodejs", "22.17.1", 202)
		s.ProcessSweep.Clock.Verified = linux
		rows, _, _ := f.RuntimeNodeOfficial(context.Background(), s, []Finding{{Vulnerability: "CVE-2099-7411", Component: "nodejs", Path: "upstream_runtime"}})
		if len(rows) != 1 {
			t.Fatal(rows)
		}
		if linux {
			if rows[0].Status != "not_affected" || rows[0].Severity != "low" || rows[0].Fixed != "" || rows[0].Summary != "General patch" {
				t.Fatal("neutral platform affected Linux result", rows[0])
			}
		} else if rows[0].Status != "unknown" || rows[0].ReasonCode != "official_conditions_unverified" {
			t.Fatal("unproven platform was excluded", rows[0])
		}
	}
}

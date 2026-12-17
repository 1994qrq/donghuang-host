package hostagent

import (
	"fmt"
	"net/http/httptest"
	"net/url"
	"testing"

	"donghuang/internal/vuln"
)

func TestCoverageCountsMatchEveryPageAndReason(t *testing.T) {
	a := &Agent{}
	for _, group := range []struct {
		state string
		n     int
	}{{"checked", 345}, {"unchecked", 41}, {"checked_with_gaps", 39}, {"partial", 1}} {
		for i := 0; i < group.n; i++ {
			a.vulnState.Coverage = append(a.vulnState.Coverage, vuln.Coverage{State: group.state, Component: "common"})
		}
	}
	for i := 0; i < 1506; i++ {
		c := vuln.Coverage{ID: fmt.Sprintf("target-%04d", i), State: "unchecked", Component: "pkg"}
		switch {
		case i < 533:
			c.Kind = "component_gap"
			c.ReasonCode = "no_published_fix_record"
		case i < 577:
			c.Kind = "component_gap"
			c.ReasonCode = "package_provenance_unknown"
		case i < 1131:
			c.Kind = "application_assessment"
		case i < 1499:
			c.Path = "alinux"
		default:
			c.Detail = "不应通过文案猜测 no_published_fix_record"
		}
		a.vulnState.Coverage = append(a.vulnState.Coverage, c)
	}
	summary := coverageBreakdown(a.vulnState.Coverage, true)
	if summary.all["total"] != 1932 || summary.all["unchecked"] != 1547 || summary.general["total"] != 426 || summary.general["unchecked"] != 41 || len(summary.rows) != 426 || summary.targets["total"] != 1506 || summary.targets["unchecked"] != 1506 {
		t.Fatal(summary.all, summary.general, summary.targets)
	}
	if summary.reasons["no_published_fix_record"] != 533 || summary.reasons["application_assessment"] != 554 || summary.reasons["other"] != 7 {
		t.Fatal(summary.reasons)
	}
	ids := map[string]bool{}
	for reason, n := range summary.reasons {
		for page := 1; (page-1)*100 < n; page++ {
			r := httptest.NewRequest("GET", fmt.Sprintf("/?state=unchecked&reason=%s&limit=100&page=%d", reason, page), nil)
			got, err := a.vulnerabilityCoverage(r)
			if err != nil || got["total"] != n {
				t.Fatal(reason, n, got["total"], err)
			}
			for _, row := range got["items"].([]vuln.Coverage) {
				if row.ID == "" || ids[row.ID] {
					t.Fatalf("duplicate or missing id %s", row.ID)
				}
				ids[row.ID] = true
			}
		}
	}
	if len(ids) != 1506 {
		t.Fatal(len(ids))
	}
	a.vulnEvidenceGeneration = 12
	list, err := a.vulnerabilityList(httptest.NewRequest("GET", "/?view=list", nil))
	if err != nil || list["coverage_counts"].(map[string]int)["unchecked"] != 1547 || list["general_coverage_counts"].(map[string]int)["unchecked"] != 41 || list["target_coverage_counts"].(map[string]int)["total"] != 1506 || list["target_review_counts"].(map[string]int)["no_published_fix_record"] != 533 {
		t.Fatal("list and drill-down disagree", err)
	}
	version := url.QueryEscape(list["evidence_version"].(string))
	page, err := a.vulnerabilityCoverage(httptest.NewRequest("GET", "/?version="+version+"&page=16&limit=100", nil))
	if err != nil || page["total"] != 1506 || len(page["items"].([]vuln.Coverage)) != 6 || page["evidence_version"] != list["evidence_version"] {
		t.Fatal("last page is not bound to the same list", err)
	}
	a.vulnEvidenceGeneration++
	if _, err = a.vulnerabilityCoverage(httptest.NewRequest("GET", "/?version="+version+"&reason=other", nil)); err != errVulnerabilityVersionChanged {
		t.Fatal("stale query accepted", err)
	}
}

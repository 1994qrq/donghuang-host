package hostagent

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"testing"

	"donghuang/internal/vuln"
)

func TestVulnerabilityPaginationAndRevision(t *testing.T) {
	a, e := New(DefaultConfig(), t.TempDir(), true)
	if e != nil {
		t.Fatal(e)
	}
	defer a.vulnEngine.Close()
	a.vulnState = vuln.Empty()
	for i := 0; i < 60; i++ {
		a.vulnState.Findings = append(a.vulnState.Findings, vuln.Finding{ID: fmt.Sprintf("%04d", i), Component: "php", Status: "affected", Severity: "high"})
	}
	publishTestReadModels(t, a)
	r := httptest.NewRequest("GET", "/api/v1/vulnerabilities?page=2&limit=25&status=affected", nil)
	w := httptest.NewRecorder()
	a.serveVulnerabilities(w, r, "vulnerabilities")
	var result struct {
		Total int            `json:"total"`
		Items []vuln.Finding `json:"items"`
	}
	if json.Unmarshal(w.Body.Bytes(), &result) != nil || result.Total != 60 || len(result.Items) != 25 || result.Items[0].ID != "0025" {
		t.Fatal(w.Body.String())
	}
	for _, v := range []struct {
		match  string
		status int
	}{{"", 428}, {"999", 409}} {
		r = httptest.NewRequest("POST", "/api/v1/vulnerabilities/scan", nil)
		r.Header.Set("If-Match", v.match)
		w = httptest.NewRecorder()
		a.serveVulnerabilities(w, r, "vulnerabilities/scan")
		if w.Code != v.status {
			t.Fatal(w.Code, w.Body.String())
		}
	}
}

func TestVulnerabilityActionableReasonsAndOverview(t *testing.T) {
	a, err := New(DefaultConfig(), t.TempDir(), true)
	if err != nil {
		t.Fatal(err)
	}
	defer a.vulnEngine.Close()
	a.vulnState = vuln.Empty()
	a.vulnState.Findings = []vuln.Finding{
		{ID: "confirmed", Status: "affected"},
		{ID: "window", Status: "suspected", ReasonCode: "upstream_match"},
		{ID: "pending", Status: "unknown", ReasonCode: "distro_pending", AssetIDs: []string{"listener"}, DirectAssetIDs: []string{"listener"}},
		{ID: "triage", Status: "unknown", ReasonCode: "distro_triage"},
		{ID: "fixed", Status: "not_affected"},
	}
	publishTestReadModels(t, a)
	for _, tc := range []struct {
		query string
		total int
	}{{"status=actionable", 3}, {"status=suspected", 1}, {"status=unknown&reason=distro_pending", 1}, {"status=not_affected&reason=distro_pending", 0}} {
		v, e := a.vulnerabilityList(httptest.NewRequest("GET", "/api/v1/vulnerabilities?"+tc.query, nil))
		if e != nil || v["total"] != tc.total {
			t.Fatal(tc, v, e)
		}
		if v["counts"].(map[string]int)["suspected"] != 1 || v["reason_counts"].(map[string]int)["distro_pending"] != 1 {
			t.Fatal(v)
		}
	}
	summary := a.vulnerabilitySummaryLocked()
	if summary["suspected"] != 1 || len(summary["top"].([]map[string]any)) != 3 {
		t.Fatal(summary)
	}
}

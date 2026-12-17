package vuln

import (
	"bytes"
	"context"
	"donghuang/internal/intelligence"
	"donghuang/internal/inventory"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestOnlineVendorHydrationDoesNotRewriteHistoricalReferences(t *testing.T) {
	now := time.Now().UTC()
	vendor := "https://www.php.net/releases/8_2_29.php"
	if !AllowedURL(vendor) {
		t.Fatal("fixture vendor URL not allowed")
	}
	previous := Snapshot{Version: 1, Findings: []Finding{{ID: "historical-osv", Path: "osv", Component: "fixture", Ecosystem: "npm", Vulnerability: "CVE-2099-2222", Status: "affected", AssetIDs: []string{"app"}, References: []Reference{{URL: "https://api.osv.dev/v1/vulns/GHSA-fixture", Published: now.Format(time.RFC3339), Retrieved: now, SHA256: "original", Excerpt: "original retrieved evidence"}, {URL: vendor, Title: "original uncollected link"}}}}}
	before, _ := json.Marshal(previous)
	e := New(t.TempDir())
	defer e.Close()
	vendorCalls := 0
	e.Fetcher.Client = &http.Client{Transport: runtimeTransport(func(r *http.Request) (*http.Response, error) {
		body := ""
		switch r.URL.Host {
		case "www.php.net":
			vendorCalls++
			body = "<html><p>Harmless fixture vendor advisory.</p></html>"
		case "www.cisa.gov":
			body = `{"count":1,"vulnerabilities":[{"cveID":"CVE-2099-2222"}]}`
		case "api.first.org":
			body = `{"status":"OK","data":[]}`
		default:
			t.Fatalf("unexpected fixture request %s", r.URL)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
	})}
	s := inventory.Snapshot{Status: "ready", CollectedAt: now, OS: map[string]string{"ID": "fixture"}, Assets: []inventory.Asset{{ID: "app", ObservedType: "unknown"}}}
	o := DefaultOptions()
	o.RecentAI = true
	result := e.Scan(context.Background(), s, previous, o, intelligence.Provider{}, false, &intelligence.Budget{}, func(string) {})
	after, _ := json.Marshal(previous)
	if vendorCalls != 1 {
		t.Fatalf("vendor hydration not exercised: %d", vendorCalls)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("vendor retrieval rewrote published historical evidence")
	}
	found := false
	for _, f := range result.Findings {
		if f.Path == "recent_ai" {
			for _, r := range f.References {
				if r.URL == vendor && !r.Retrieved.IsZero() && strings.Contains(r.Excerpt, "Harmless fixture") {
					found = true
				}
			}
		}
	}
	if !found {
		t.Fatal("new advisory did not retain independently retrieved vendor evidence")
	}
}

package vuln

import (
	"bytes"
	"context"
	"donghuang/internal/inventory"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
)

func TestOnlineFetchersKeepPreviousHistoryAndNestedValuesReadOnly(t *testing.T) {
	backing := []string{"CVE-2024-1234", "unchanged-spare-capacity"}
	oldScore := 0.9
	previous := []Finding{
		{ID: "php-before", Path: "upstream_runtime", Component: "php", Vulnerability: "CVE-2024-1234", Status: "suspected"},
		{ID: "osv-before", Path: "osv", Component: "fixture", Ecosystem: "npm", Vulnerability: "GHSA-fixture", Aliases: backing[:1], Installed: "1.0.0", Status: "affected", EPSS: &oldScore, References: []Reference{{Excerpt: "original evidence"}}, RuntimeProcesses: []string{"old-worker"}},
	}
	before, _ := json.Marshal(previous)
	seen := map[string]bool{}
	client := &http.Client{Transport: runtimeTransport(func(r *http.Request) (*http.Response, error) {
		seen[r.URL.Host] = true
		body := ""
		switch r.URL.Host {
		case "services.nvd.nist.gov":
			body = `{"format":"NVD_CVE","startIndex":0,"totalResults":1,"vulnerabilities":[{"cve":{"id":"CVE-2024-1234","descriptions":[{"lang":"en","value":"harmless PHP fixture"}],"configurations":[{"operator":"OR","nodes":[{"operator":"OR","cpeMatch":[{"criteria":"cpe:2.3:a:php:php:*:*:*:*:*:*:*:*","vulnerable":true,"versionStartIncluding":"8.2.0","versionEndExcluding":"8.2.28"}]}]}]}}]}`
		case "api.osv.dev":
			body = `{"results":[{"vulns":[]}]}`
		case "www.cisa.gov":
			body = `{"dateReleased":"2026-11-14T00:00:00Z","count":1,"vulnerabilities":[{"cveID":"CVE-2024-1234"}]}`
		case "api.first.org":
			body = `{"status":"OK","data":[{"cve":"CVE-2024-1234","epss":"0.1","date":"2026-11-14"}]}`
		default:
			t.Fatalf("unexpected fixture URL %s", r.URL)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
	})}
	f := &Fetcher{Dir: t.TempDir(), Client: client}
	s := runtimeFixture()
	s.Status = "ready"
	s.Assets = append(s.Assets, inventory.Asset{ID: "app", Dependencies: []inventory.Dependency{{Name: "fixture", Ecosystem: "npm", Version: "2.0.0", VersionKind: "installed", Evidence: "fixture-manifest"}}, Processes: []inventory.Process{{PID: 99, Executable: "/app/node", StartTicks: "8", RuntimeState: "current"}}})
	stop := make(chan struct{})
	var wg sync.WaitGroup
	var once sync.Once
	wg.Add(1)
	shutdown := func() { once.Do(func() { close(stop) }); wg.Wait() }
	defer shutdown()
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				_, _ = json.Marshal(previous)
			}
		}
	}()
	php, _, _ := f.RuntimePHP(context.Background(), s, previous)
	osv, _, _, _ := f.OSV(context.Background(), s, previous)
	out := append(append(php, osv...), previous[1])
	f.Enrich(context.Background(), out)
	shutdown()
	after, _ := json.Marshal(previous)
	if !bytes.Equal(before, after) || oldScore != 0.9 || backing[1] != "unchanged-spare-capacity" {
		t.Fatal("online paths wrote through published history")
	}
	for _, host := range []string{"services.nvd.nist.gov", "api.osv.dev", "www.cisa.gov", "api.first.org"} {
		if !seen[host] {
			t.Fatalf("fixture did not exercise %s", host)
		}
	}
	if len(php) != 1 || len(osv) != 1 || out[len(out)-1].EPSS == nil || *out[len(out)-1].EPSS != 0.1 {
		t.Fatal("fetcher fixture missed actual result transitions")
	}
	if osv[0].Status != "not_affected" || osv[0].Reason != "本轮 OSV 完整精确版本查询不再返回该漏洞" || osv[0].Installed != "2.0.0" || len(osv[0].References) != 2 {
		t.Fatal("OSV rewrite branch was not exercised")
	}
	if php[0].Status != "not_affected" || php[0].ReasonCode != "upstream_excluded" {
		t.Fatal("PHP exclusion branch was not exercised")
	}
}

func TestDependencyProducerDoesNotShareAppendCapacityAcrossRounds(t *testing.T) {
	s := inventory.Snapshot{}
	for _, id := range []string{"one", "two", "three"} {
		s.Assets = append(s.Assets, inventory.Asset{ID: id, Dependencies: []inventory.Dependency{{Name: "fixture", Version: "1.0.0", Ecosystem: "npm", VersionKind: "installed", Evidence: "manifest"}}})
	}
	groups, _ := exactDependencies(s)
	if len(groups) != 1 {
		t.Fatal("fixture grouping failed")
	}
	first := missingOSV("GHSA-first", groups[0], Source{}, "fixture")
	second := missingOSV("GHSA-second", groups[0], Source{}, "fixture")
	published := Snapshot{Findings: []Finding{first, second}}
	oldFirst := first
	oldFirst.AssetIDs = []string{"extra-first"}
	oldFirst.RuntimeTargetKeys = []string{"old-target"}
	retainMissing(&published, Snapshot{Findings: []Finding{oldFirst}}, s)
	before, _ := json.Marshal(published)
	next := Snapshot{Findings: []Finding{published.Findings[1]}}
	oldSecond := second
	oldSecond.AssetIDs = []string{"extra-second"}
	oldSecond.RuntimeTargetKeys = []string{"other-old-target"}
	retainMissing(&next, Snapshot{Findings: []Finding{oldSecond}}, s)
	after, _ := json.Marshal(published)
	if !bytes.Equal(before, after) {
		t.Fatal("next round appended into another published record")
	}
	if !containsString(published.Findings[0].AssetIDs, "extra-first") || !containsString(next.Findings[0].AssetIDs, "extra-second") {
		t.Fatal("fixture missed append path")
	}
}

func TestDistroAttachmentKeepsPerAdvisoryVersionFactsIndependent(t *testing.T) {
	facts := []VersionFact{{Package: "php", Version: "1", Running: true}}
	a := Advisory{ID: "CVE-2099-0001", Component: "php", Ecosystem: "ubuntu", Versions: facts}
	b := Advisory{ID: "CVE-2099-0002", Component: "php", Ecosystem: "ubuntu", Versions: facts}
	findings := []Finding{{Path: "ubuntu", Ecosystem: "ubuntu", Component: "php", Vulnerability: a.ID, Status: "affected"}, {Path: "ubuntu", Ecosystem: "ubuntu", Component: "php", Vulnerability: b.ID, Status: "not_affected"}}
	attachDistro(&a, findings, true, nil)
	attachDistro(&b, findings, true, nil)
	if a.Versions[0].DistroStatus != "affected" || b.Versions[0].DistroStatus != "not_affected" || facts[0].DistroStatus != "" {
		t.Fatal("one advisory rewrote another advisory's version evidence")
	}
}

func TestKernelRemovalAndAbsorptionFinishKeepHistoryImmutable(t *testing.T) {
	f, previous, s := removalFixture()
	pkg := inventory.Package{Name: "example", Version: "0:1-1.al8", Architecture: "x86_64", SourceRPM: "example-1-1.al8.src.rpm"}
	gap := Coverage{Kind: "component_gap", ScopeKey: "same", Path: "alinux", Component: pkg.Name, Version: pkg.Version, Architecture: pkg.Architecture, AdvisoryIDs: []string{"CVE-2099-1111"}, Facts: map[string]string{"source_rpm": pkg.SourceRPM}}
	previous.Coverage = []Coverage{gap}
	previous.Coverage[0].AbsorbedIDs = []string{"z-original", "a-original"}
	previous.Findings = append(previous.Findings, Finding{ID: "old-unknown", Path: "alinux", Component: pkg.Name, Installed: pkg.Version, Architecture: pkg.Architecture, Vulnerability: "CVE-2099-1111", Status: "unknown", ReasonCode: "repository_membership_unknown", EvidenceIDs: []string{rpmEvidenceID(pkg)}})
	before, _ := json.Marshal(previous)
	out := Snapshot{Findings: []Finding{f}, Coverage: []Coverage{gap}}
	finish(&out, previous, s)
	after, _ := json.Marshal(previous)
	if !bytes.Equal(before, after) {
		t.Fatal("kernel or component lineage altered published history")
	}
	if len(out.Findings) != 1 || out.Findings[0].Status != "removed" || len(out.Coverage[0].AbsorbedIDs) != 3 {
		t.Fatal("fixture did not exercise removal and absorption")
	}
}

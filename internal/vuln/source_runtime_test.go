package vuln

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"donghuang/internal/intelligence"
	"donghuang/internal/inventory"
)

type runtimeTransport func(*http.Request) (*http.Response, error)

func (f runtimeTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func runtimeFixture() inventory.Snapshot {
	return inventory.Snapshot{Assets: []inventory.Asset{{ID: "php-unix", Protocol: "unix", Processes: []inventory.Process{{PID: 42, StartTicks: "7", RuntimeState: "current", SourceRuntime: &inventory.SourceRuntime{Component: "php", Version: "8.2.28", State: "verified", CodeState: "current", EvidenceID: "elf-evidence", SHA256: strings.Repeat("a", 64), PID: 42, StartTicks: "7"}}}}}}
}

func TestRuntimePHPHistoryIndependentOfAIAndRecentDates(t *testing.T) {
	for _, tc := range []struct {
		name, operator, end, state, status string
		total                              int
	}{
		{"old_candidate", "OR", "8.2.29", "checked", "suspected", 1},
		{"conditional", "AND", "8.2.29", "checked", "unknown", 1},
		{"stale_runtime", "OR", "8.2.29", "checked", "unknown", 1},
		{"external_stale", "OR", "8.2.29", "checked", "suspected", 1},
		{"fixed_version", "OR", "8.2.28", "checked", "", 1},
		{"zero", "OR", "8.2.29", "checked", "", 0},
		{"incomplete", "OR", "8.2.29", "unchecked", "suspected", 2000},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := &http.Client{Transport: runtimeTransport(func(r *http.Request) (*http.Response, error) {
				q := r.URL.Query()
				if q.Get("virtualMatchString") != "cpe:2.3:a:php:php:*:*:*:*:*:*:*:*" || q.Get("cpeName") != "" || q.Get("lastModStartDate") != "" {
					t.Fatalf("wrong coverage %s", r.URL)
				}
				body := `{"format":"NVD_CVE","startIndex":0,"totalResults":` + itoaTest(tc.total) + `,"vulnerabilities":[]}`
				if tc.total > 0 {
					body = `{"format":"NVD_CVE","startIndex":0,"totalResults":` + itoaTest(tc.total) + `,"vulnerabilities":[{"cve":{"id":"CVE-2024-1234","published":"2024-01-01T00:00:00Z","descriptions":[{"lang":"en","value":"PHP test advisory"}],"configurations":[{"operator":"` + tc.operator + `","nodes":[{"operator":"OR","cpeMatch":[{"criteria":"cpe:2.3:a:php:php:*:*:*:*:*:*:*:*","vulnerable":true,"versionStartIncluding":"8.2.0","versionEndExcluding":"` + tc.end + `"}]}]}]}}]}`
				}
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
			})}
			f := &Fetcher{Dir: t.TempDir(), Client: client}
			snapshot := runtimeFixture()
			if tc.name == "stale_runtime" {
				snapshot.Assets[0].Processes[0].RuntimeState = "stale"
				snapshot.Assets[0].Processes[0].SourceRuntime.CodeState = "stale"
			}
			if tc.name == "external_stale" {
				snapshot.Assets[0].Processes[0].RuntimeState = "stale"
			}
			findings, _, coverage := f.RuntimePHP(context.Background(), snapshot)
			if len(coverage) != 1 || coverage[0].State != tc.state {
				t.Fatal(coverage)
			}
			if tc.status == "" {
				if len(findings) != 0 {
					t.Fatal(findings)
				}
			} else if len(findings) != 1 || findings[0].Status != tc.status || findings[0].Path != "upstream_runtime" {
				t.Fatal(findings)
			}
			if tc.name == "stale_runtime" && (!findings[0].RuntimeStale || findings[0].ReasonCode != "runtime_stale") {
				t.Fatal("stale runtime not actionable", findings)
			}
			if tc.name == "external_stale" && (findings[0].RuntimeStale || len(findings[0].Conditions) != 2) {
				t.Fatal("external library hid PHP match", findings)
			}
			if tc.status == "suspected" && findings[0].Fixed != tc.end {
				t.Fatal("verified upstream repair boundary omitted", findings)
			}
		})
	}
}

func itoaTest(n int) string { b, _ := json.Marshal(n); return string(b) }

func TestRuntimePHPPositiveExclusionRequiresFullSimpleRanges(t *testing.T) {
	for _, scenario := range []string{"fixed", "stale", "conditional", "partial"} {
		t.Run(scenario, func(t *testing.T) {
			operator, total := "OR", 1
			if scenario == "conditional" {
				operator = "AND"
			}
			if scenario == "partial" {
				total = 2000
			}
			body := `{"format":"NVD_CVE","startIndex":0,"totalResults":` + itoaTest(total) + `,"vulnerabilities":[{"cve":{"id":"CVE-2099-1234","configurations":[{"operator":"` + operator + `","nodes":[{"operator":"OR","cpeMatch":[{"criteria":"cpe:2.3:a:php:php:*:*:*:*:*:*:*:*","vulnerable":true,"versionStartIncluding":"8.2.0","versionEndExcluding":"8.2.29"}]}]}]}}]}`
			f := &Fetcher{Dir: t.TempDir(), Client: &http.Client{Transport: runtimeTransport(func(*http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
			})}}
			s := runtimeFixture()
			s.Status, s.CollectedAt = "ready", time.Now().UTC()
			s.Assets[0].Processes[0].SourceRuntime.Version = "8.2.30"
			if scenario == "stale" {
				s.Assets[0].Processes[0].RuntimeState = "stale"
			}
			previous := []Finding{{ID: "old-version", Path: "upstream_runtime", Component: "php", Ecosystem: "upstream", Installed: "8.2.28", Vulnerability: "CVE-2099-1234", Status: "suspected"}}
			findings, _, _ := f.RuntimePHP(context.Background(), s, previous)
			if scenario == "fixed" {
				if len(findings) != 1 || findings[0].Status != "not_affected" || len(findings[0].References) < 2 {
					t.Fatal(findings)
				}
			} else {
				for _, finding := range findings {
					if finding.Status == "not_affected" {
						t.Fatal("unverified exclusion", scenario, finding)
					}
				}
			}
		})
	}
}

func TestRuntimePHPUnknownIdentityNeverFetches(t *testing.T) {
	s := runtimeFixture()
	s.Assets[0].Processes[0].SourceRuntime.State = "unknown"
	f := &Fetcher{Dir: t.TempDir(), Client: &http.Client{Transport: runtimeTransport(func(*http.Request) (*http.Response, error) { t.Fatal("unknown identity queried"); return nil, nil })}}
	findings, _, coverage := f.RuntimePHP(context.Background(), s)
	if len(findings) != 0 || len(coverage) != 1 || coverage[0].State != "unchecked" {
		t.Fatal(findings, coverage)
	}
}

func TestPHPCandidateWindowsBranchCannotBecomeSuspected(t *testing.T) {
	var nodes []nvdNode
	err := json.Unmarshal([]byte(`[{"operator":"AND","nodes":[{"operator":"OR","cpeMatch":[{"criteria":"cpe:2.3:a:php:php:*:*:*:*:*:*:*:*","vulnerable":true,"versionEndExcluding":"8.2.29"}]},{"operator":"OR","cpeMatch":[{"criteria":"cpe:2.3:o:microsoft:windows_10:*:*:*:*:*:*:*:*","vulnerable":false}]}]}]`), &nodes)
	if err != nil {
		t.Fatal(err)
	}
	hit, _ := phpCandidate(nodes, "8.2.28")
	ranges, _ := nvdRanges(nodes, "php", "", Source{})
	if !hit || len(ranges) != 0 {
		t.Fatal("conditional path granted a verdict", hit, ranges)
	}
}

func TestOfflineRuntimeKeepsPreviousAndShowsCoverage(t *testing.T) {
	s := runtimeFixture()
	s.CollectedAt, s.Status, s.OS = time.Now(), "ready", map[string]string{"ID": "alinux"}
	previous := Empty()
	previous.Findings = []Finding{{ID: "old", Component: "php", Vulnerability: "CVE-2024-1234", Status: "suspected", Path: "upstream_runtime", AssetIDs: []string{"old-socket-id"}}}
	e := New(t.TempDir())
	defer e.Close()
	out := e.Scan(context.Background(), s, previous, Options{Enabled: true, Online: false, IntervalMinutes: 360}, intelligence.Provider{}, false, nil, func(string) {})
	if len(out.Findings) != 1 || out.Findings[0].Status != "unknown" || out.Findings[0].ReasonCode != "feed_unavailable" {
		t.Fatal(out.Findings)
	}
	covered := false
	for _, c := range out.Coverage {
		covered = covered || c.Component == "php" && c.State == "unchecked"
	}
	if !covered {
		t.Fatal("offline PHP looks clean", out.Coverage)
	}
}

func TestRuntimePaginationRejectsChangingTotal(t *testing.T) {
	client := &http.Client{Transport: runtimeTransport(func(r *http.Request) (*http.Response, error) {
		item := `{"cve":{"id":"CVE-2024-1234"}}`
		body := `{"format":"NVD_CVE","startIndex":0,"totalResults":1001,"vulnerabilities":[` + strings.TrimSuffix(strings.Repeat(item+",", 1000), ",") + `]}`
		if r.URL.Query().Get("startIndex") == "1000" {
			body = `{"format":"NVD_CVE","startIndex":1000,"totalResults":1002,"vulnerabilities":[` + item + `]}`
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
	})}
	f := &Fetcher{Dir: t.TempDir(), Client: client}
	_, sources, coverage := f.RuntimePHP(context.Background(), runtimeFixture())
	if len(sources) != 2 || sources[1].State != "error" || len(coverage) != 1 || coverage[0].State != "unchecked" {
		t.Fatal(sources, coverage)
	}
}

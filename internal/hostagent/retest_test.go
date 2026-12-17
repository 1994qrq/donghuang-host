package hostagent

import (
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"donghuang/internal/inventory"
	"donghuang/internal/vuln"
)

func retestAgent(t *testing.T) *Agent {
	t.Helper()
	a, _ := newConfiguredAgent(t)
	t.Cleanup(func() { a.vulnEngine.Close() })
	a.mu.Lock()
	a.inventory.Assets = []inventory.Asset{{ID: "web", Protocol: "tcp", Port: 8080, Processes: []inventory.Process{{PID: 9, Unit: "shop.service", Executable: "/usr/bin/node", StartTicks: "100", RuntimeState: "current"}}}}
	a.vulnState = vuln.Empty()
	a.vulnState.State, a.vulnState.Completed = "ready", time.Now().UTC().Add(-time.Hour)
	a.vulnState.AssetEvidence = map[string]string{"web": inventory.EvidenceHash(a.inventory.Assets[0])}
	a.vulnState.Findings = []vuln.Finding{
		{ID: "dep", Vulnerability: "GHSA-test", Component: "minimist", Ecosystem: "npm", Installed: "1.2.0", Fixed: "1.2.6", Status: "affected", Severity: "critical", Path: "osv", AssetIDs: []string{"web"}},
		{ID: "pkg", Vulnerability: "CVE-2026-1", Component: "openssl", Installed: "3.0.1", Fixed: "3.0.2", Status: "affected", Severity: "high", Path: "osv"},
	}
	a.mu.Unlock()
	publishTestReadModels(t, a)
	return a
}

// rescan stands in for a finished scan with the given findings.
func rescan(t *testing.T, a *Agent, state string, findings ...vuln.Finding) {
	a.mu.Lock()
	observed := time.Now().UTC().Add(time.Second)
	a.vulnState.InventoryTime = observed
	a.vulnState.Coverage = nil
	a.vulnState.Sources = []vuln.Source{{ID: "test-source", State: "ready", SHA256: "fixture-source", Retrieved: observed}}
	for i := range findings {
		f := &findings[i]
		for _, old := range a.vulnState.Findings {
			if old.ID == f.ID {
				if f.Vulnerability == "" {
					f.Vulnerability = old.Vulnerability
				}
				if f.Ecosystem == "" {
					f.Ecosystem = old.Ecosystem
				}
				if len(f.AssetIDs) == 0 {
					f.AssetIDs = old.AssetIDs
				}
			}
		}
		if f.Status == "not_affected" {
			id := "proof-" + f.ID
			f.CoverageIDs = []string{id}
			a.vulnState.Coverage = append(a.vulnState.Coverage, vuln.Coverage{ID: id, Path: f.Path, Ecosystem: f.Ecosystem, Component: f.Component, Version: f.Installed, State: "checked", CollectedAt: observed, EvidenceIDs: []string{"fixture-installed-version"}, SourceHashes: []string{"fixture-source"}, TargetKeys: inventory.TargetKeys(a.inventory, f.AssetIDs)})
		}
	}
	a.vulnState.State, a.vulnState.Completed, a.vulnState.Findings = state, time.Now().UTC().Add(time.Second), findings
	scan := a.vulnState
	a.mu.Unlock()
	publishTestReadModels(t, a)
	a.resolveRetests(scan)
}

func TestRetestAnswersWhetherTheFixWorked(t *testing.T) {
	still := vuln.Finding{ID: "dep", Vulnerability: "GHSA-test", Component: "minimist", Ecosystem: "npm", Installed: "1.2.0", Fixed: "1.2.6", Status: "affected", Path: "osv", AssetIDs: []string{"web"}}
	for name, tc := range map[string]struct {
		state    string
		findings []vuln.Finding
		outcome  string
		says     string
	}{
		"gone from the scan":        {"ready", nil, "unsure", "缺失不能证明修复"},
		"installed version is safe": {"ready", []vuln.Finding{{ID: "dep", Component: "minimist", Installed: "1.2.8", Status: "not_affected", Path: "osv"}}, "fixed", "1.2.8"},
		"still the old version":     {"ready", []vuln.Finding{still}, "still", "需要升级到 1.2.6"},
		"upgraded but not restarted": {"ready", []vuln.Finding{{ID: "dep", Component: "minimist", Installed: "1.2.8", Status: "unknown", RuntimeStale: true, Path: "osv", AssetIDs: []string{"web"}}}, "restart",
			"重启关联服务"},
		"one copy old, another waiting for its restart": {"ready", []vuln.Finding{{ID: "dep", Component: "minimist", Installed: "1.2.0 / 1.2.8", Fixed: "1.2.6", Status: "affected", RuntimeStale: true, Path: "osv", AssetIDs: []string{"web"}}}, "still",
			"需要升级到 1.2.6 或更高"},
		"evidence missing":  {"ready", []vuln.Finding{{ID: "dep", Component: "minimist", Status: "unknown", Reason: "本轮未能读取该依赖的实际安装元数据", Path: "osv"}}, "unsure", "实际安装元数据"},
		"scan did not run":  {"error", []vuln.Finding{still}, "failed", "没有完成"},
		"partial but found": {"partial", []vuln.Finding{still}, "still", "仍然检测到"},
	} {
		a := retestAgent(t)
		a.mu.Lock()
		revision := a.revision
		a.mu.Unlock()
		r, err := a.RequestRetest("dep", revision)
		if err != nil || r.Outcome != "pending" || r.Before != "1.2.0" {
			t.Fatal(name, err, r)
		}
		select {
		case <-a.vulnJobs:
		default:
			t.Fatal(name, "a retest must queue a scan")
		}
		a.mu.Lock()
		pending := a.retestPendingLocked()
		a.mu.Unlock()
		if !pending {
			t.Fatal(name, "the scheduler must see the waiting retest")
		}
		rescan(t, a, tc.state, tc.findings...)
		a.mu.Lock()
		got := a.retestForLocked("dep")
		pending = a.retestPendingLocked()
		a.mu.Unlock()
		if got == nil || got.Outcome != tc.outcome || !strings.Contains(got.Detail, tc.says) || got.Finished.IsZero() || pending {
			t.Fatalf("%s: want %s mentioning %q, got %+v", name, tc.outcome, tc.says, got)
		}
	}
}

func TestRetestIsScopedRecordedAndSurvivesRestart(t *testing.T) {
	a := retestAgent(t)
	a.mu.Lock()
	revision := a.revision
	a.mu.Unlock()
	if _, err := a.RequestRetest("dep", revision+5); err != ErrHostConfigConflict {
		t.Fatal("a stale revision must be refused", err)
	}
	if _, err := a.RequestRetest("missing", revision); err == nil {
		t.Fatal("an unknown vulnerability cannot be retested")
	}
	if _, err := a.RequestRetest("dep", revision); err != nil {
		t.Fatal(err)
	}
	// Asking again replaces the earlier request instead of piling up.
	if _, err := a.RequestRetest("dep", revision); err != nil {
		t.Fatal(err)
	}
	if _, err := a.RequestRetest("pkg", revision); err != nil {
		t.Fatal(err)
	}
	a.mu.Lock()
	count := len(a.retests)
	a.mu.Unlock()
	if count != 2 {
		t.Fatal("one retest per vulnerability", count)
	}
	// A restart before the scan finishes keeps the question open.
	b, err := NewWithConfig(DefaultConfig(), filepath.Dir(a.path), false, a.configPath)
	if err != nil {
		t.Fatal(err)
	}
	defer b.vulnEngine.Close()
	b.mu.Lock()
	waiting := b.retestPendingLocked()
	b.mu.Unlock()
	if !waiting {
		t.Fatal("pending retests must survive a restart")
	}

	// Missing evidence is unsure, while the still-present member stays actionable.
	rescan(t, a, "ready", vuln.Finding{ID: "pkg", Vulnerability: "CVE-2026-1", Component: "openssl", Installed: "3.0.1", Fixed: "3.0.2", Status: "affected", Path: "osv"})
	rec := httptest.NewRecorder()
	a.serveVulnerabilities(rec, httptest.NewRequest("GET", "/api/v1/vulnerabilities?status=affected", nil), "vulnerabilities")
	body := rec.Body.String()
	if !strings.Contains(body, `"outcome":"unsure"`) || !strings.Contains(body, `"outcome":"still"`) {
		t.Fatal("recent retest answers must reach the list", body)
	}
	rec = httptest.NewRecorder()
	a.serveVulnerabilities(rec, httptest.NewRequest("GET", "/api/v1/vulnerabilities/pkg", nil), "vulnerabilities/pkg")
	if !strings.Contains(rec.Body.String(), `"retest":{"finding_id":"pkg"`) || !strings.Contains(rec.Body.String(), `"revision":`) {
		t.Fatal("the detail must carry its retest and the revision to ask again", rec.Body.String())
	}
	// The endpoint needs the revision like every other write.
	for match, status := range map[string]int{"": 428, "999": 409} {
		req := httptest.NewRequest("POST", "/api/v1/vulnerabilities/retest", strings.NewReader(`{"id":"pkg"}`))
		req.Header.Set("If-Match", match)
		rec = httptest.NewRecorder()
		a.serveVulnerabilities(rec, req, "vulnerabilities/retest")
		if rec.Code != status {
			t.Fatal("retest endpoint", match, rec.Code, rec.Body.String())
		}
	}
	a.mu.Lock()
	revision = a.revision
	a.mu.Unlock()
	req := httptest.NewRequest("POST", "/api/v1/vulnerabilities/retest", strings.NewReader(`{"id":"pkg"}`))
	req.Header.Set("If-Match", itoa(int(revision)))
	rec = httptest.NewRecorder()
	a.serveVulnerabilities(rec, req, "vulnerabilities/retest")
	if rec.Code != 202 || !strings.Contains(rec.Body.String(), `"outcome":"pending"`) {
		t.Fatal("retest endpoint", rec.Code, rec.Body.String())
	}
}

package hostagent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"donghuang/internal/vuln"
)

// settledAgent holds one finding of every work class plus two package lines:
// a library that is fixed but still mapped by a service, and kernel headers.
func settledAgent(t *testing.T) *Agent {
	t.Helper()
	a := retestAgent(t)
	a.mu.Lock()
	a.vulnState.Findings = []vuln.Finding{
		{ID: "upgrade", Vulnerability: "CVE-2026-1001", Component: "openssl", Installed: "3.0.1", Fixed: "3.0.2", Status: "affected", Severity: "high", Path: "debian", ReasonCode: "distro_affected", KEV: true},
		{ID: "notice", Vulnerability: "CVE-2026-1002", Component: "nginx", Installed: "1.22", Status: "suspected", Severity: "high", Path: "recent_ai", ReasonCode: "upstream_match"},
		{ID: "waiting", Vulnerability: "CVE-2026-1003", Component: "ffmpeg", Installed: "5.1", Status: "affected", Severity: "high", Path: "debian", ReasonCode: "distro_pending", KEV: true},
		{ID: "unclear", Vulnerability: "CVE-2026-1004", Component: "curl", Installed: "7.88", Status: "unknown", Severity: "low", Path: "debian", ReasonCode: "distro_triage"},
		{ID: "repaired", Vulnerability: "CVE-2026-1005", Component: "bash", Installed: "5.2", Status: "not_affected", Severity: "high", Path: "debian", ReasonCode: "distro_confirmed", KEV: true},
	}
	a.vulnState.Settled = &vuln.SettledPackages{Path: "debian", CheckedAt: time.Now().UTC(), Items: []vuln.SettledPackage{
		{Source: "expat", Version: "2.5.0-1+deb12u2", Kind: vuln.SettledFixed, Packages: []string{"libexpat1"}, PackageCount: 1, Records: 2, Advisories: 2, Runtime: vuln.RuntimeStale, Restart: []string{"dbus.service"}, IDs: "2024:45490,45491"},
		{Source: "linux", Version: "6.1.0-1", Kind: vuln.SettledHeaders, Packages: []string{"linux-libc-dev"}, PackageCount: 1, Records: 1, Advisories: 1, IDs: "2024:1086"},
	}}
	a.vulnState.Coverage = []vuln.Coverage{{Kind: "kernel", Path: "debian", State: "unchecked", ReasonCode: vuln.KernelUnsupported, Detail: "正在运行的内核没有与安全公告比对"}}
	a.mu.Unlock()
	publishTestReadModels(t, a)
	return a
}

func getVulnerabilities(t *testing.T, a *Agent, query string) map[string]any {
	t.Helper()
	token := strings.Repeat("a", 40)
	r := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:18083/api/v1/vulnerabilities"+query, nil)
	r.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	Handler(a, token, "127.0.0.1:18083", nil).ServeHTTP(w, r)
	var result map[string]any
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &result) != nil {
		t.Fatalf("%s: status %d, body %s", query, w.Code, w.Body.String())
	}
	return result
}

// The stored view and the in-memory list filter separately. A page must not
// change its numbers because one of them happened to answer.
func TestStoredAndLiveListsAgreeOnWorkClasses(t *testing.T) {
	t.Setenv("DONGHUANG_EVIDENCE_SHADOW", "1")
	t.Setenv("DONGHUANG_EVIDENCE_READ", "1")
	a := settledAgent(t)
	t.Cleanup(a.coldVulnerability.close)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	digest, err := a.vulnEngine.SaveContextWithDigest(ctx, a.vulnState)
	if err != nil {
		t.Fatal(err)
	}
	a.shadowPublishVulnerabilityEvidence(ctx, a.vulnState, a.inventory, digest, a.groupInputs)

	want := map[string]string{"repair": "upgrade", "suspected": "notice", "awaiting": "waiting", "undetermined": "unclear", "settled": "repaired"}
	check := func(source string) {
		t.Helper()
		for class, id := range want {
			got := getVulnerabilities(t, a, "?work="+class)
			if mode := got["evidence_read"].(map[string]any); mode["source"] != source {
				t.Fatalf("%s: answered by %v, want %s", class, mode, source)
			}
			items := got["items"].([]any)
			if len(items) != 1 || items[0].(map[string]any)["id"] != id || got["work_classes"].(map[string]any)[id] != class {
				t.Fatalf("%s %s: got %v", source, class, items)
			}
			for name, n := range got["work_counts"].(map[string]any) {
				if n != float64(1) {
					t.Fatalf("%s %s: count of %s is %v", source, class, name, n)
				}
			}
			if got["kernel_gap"] == nil {
				t.Fatalf("%s %s: the unchecked kernel is not mentioned", source, class)
			}
			if got["counts"].(map[string]any)["kev"] != float64(2) {
				t.Fatalf("%s %s: a repaired finding still counts as exploited: %v", source, class, got["counts"])
			}
		}
	}
	check("sqlite")
	a.coldVulnerability.mu.Lock()
	defer a.coldVulnerability.mu.Unlock()
	check("legacy")
}

func TestOverviewNamesWhatMustRestart(t *testing.T) {
	a := settledAgent(t)
	a.mu.Lock()
	defer a.mu.Unlock()
	for name, summary := range map[string]map[string]any{"current": a.vulnerabilitySummaryLocked(), "rollback": a.vulnerabilitySummaryLegacyLocked()} {
		raw, err := json.Marshal(summary)
		if err != nil {
			t.Fatal(err)
		}
		for _, part := range []string{`"restart_pending":{"packages":1,"services":["dbus.service"]}`, `"kev_by_work":{"repair":1,"suspected":0,"awaiting":1,"undetermined":0,"settled":1}`} {
			if !strings.Contains(string(raw), part) {
				t.Fatalf("%s summary lacks %s: %s", name, part, raw)
			}
		}
	}
	overview, err := json.Marshal(a.hostOverviewLocked(time.Now(), newAliaser(nil, nil)))
	if err != nil || !strings.Contains(string(overview), "dbus.service") {
		t.Fatalf("the assistant is not told about the restart: %s %v", overview, err)
	}
	a.vulnState.Settled = nil
	if _, shown := a.vulnerabilitySummaryLocked()["restart_pending"]; shown {
		t.Fatal("a host without stale packages must not ask for a restart")
	}
}

func TestSettledPackagesAnswerASearch(t *testing.T) {
	a := settledAgent(t)
	list := getVulnerabilities(t, a, "?q=CVE-2024-45490")
	match := list["settled_match"].(map[string]any)
	if list["total"] != float64(0) || match["total"] != float64(1) || match["complete"] != true {
		t.Fatalf("a covered number must name its package: %v", match)
	}
	if line := match["items"].([]any)[0].(map[string]any); line["source"] != "expat" || line["ids"] != nil {
		t.Fatalf("unexpected package line %v", line)
	}
	if none := getVulnerabilities(t, a, "?q=CVE-2024-99999")["settled_match"].(map[string]any); none["total"] != float64(0) {
		t.Fatalf("an unknown number matched %v", none)
	}

	first := getVulnerabilities(t, a, "/settled?limit=1&page=1")
	second := getVulnerabilities(t, a, "/settled?limit=1&page=2")
	if first["total"] != float64(2) || len(first["items"].([]any)) != 1 || len(second["items"].([]any)) != 1 {
		t.Fatalf("paging: %v / %v", first, second)
	}
	if past := getVulnerabilities(t, a, "/settled?limit=1&page=9"); len(past["items"].([]any)) != 0 {
		t.Fatalf("a page past the end returned %v", past["items"])
	}
	if byName := getVulnerabilities(t, a, "/settled?q=libexpat"); byName["total"] != float64(1) {
		t.Fatalf("package name search returned %v", byName)
	}

	a.mu.Lock()
	a.vulnState.Settled = nil
	a.mu.Unlock()
	publishTestReadModels(t, a)
	if empty := getVulnerabilities(t, a, "/settled"); empty["total"] != float64(0) || empty["summary"] != nil {
		t.Fatalf("a host without package lines returned %v", empty)
	}
	if list := getVulnerabilities(t, a, "?q=CVE-2024-45490"); list["settled_packages"] != nil || list["settled_match"] != nil {
		t.Fatal("a host without package lines must not show the section")
	}
}

// The package line proves the version on disk, not what the retest asked about
// one service. The answer stays open and says where the record went.
func TestRetestOfASettledPackageSaysWhereTheRecordWent(t *testing.T) {
	a := retestAgent(t)
	a.mu.Lock()
	a.vulnState.Findings = append(a.vulnState.Findings, vuln.Finding{ID: "deb", Vulnerability: "CVE-2026-1001", Component: "openssl", Installed: "3.0.1", Fixed: "3.0.2", Status: "affected", Severity: "high", Path: "debian", AssetIDs: []string{"web"}})
	revision := a.revision
	a.mu.Unlock()
	publishTestReadModels(t, a)
	if _, err := a.RequestRetest("deb", revision); err != nil {
		t.Fatal(err)
	}
	a.mu.Lock()
	a.vulnState.Settled = &vuln.SettledPackages{Path: "debian", Items: []vuln.SettledPackage{{Source: "openssl", Version: "3.0.2", Kind: vuln.SettledFixed, Packages: []string{"openssl:amd64"}, PackageCount: 1, Runtime: vuln.RuntimeVerified, IDs: "2026:1001"}}}
	a.mu.Unlock()
	rescan(t, a, "ready")
	a.mu.Lock()
	defer a.mu.Unlock()
	got := a.retestForLocked("deb")
	if got == nil || got.Outcome != "unsure" || len(got.Members) != 1 || !strings.Contains(got.Members[0].Detail, "openssl 3.0.2 已包含该修复") {
		t.Fatalf("retest answer: %+v", got)
	}
}

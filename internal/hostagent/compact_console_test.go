package hostagent

import (
	"encoding/json"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"donghuang/internal/vuln"
)

func TestCompactVulnerabilityPageEvidenceVersion(t *testing.T) {
	a := retestAgent(t)
	a.vulnState.Findings = []vuln.Finding{{ID: "finding", Component: "fixture", Status: "affected", Vulnerability: "CVE-2099-1000"}}
	a.vulnState.Sources = []vuln.Source{{ID: "feed", State: "ready", Detail: strings.Repeat("s", 100<<10)}}
	a.vulnState.Coverage = []vuln.Coverage{{Component: "fixture", Detail: strings.Repeat("c", 160<<10)}}
	publishTestReadModels(t, a)
	get := func(path, query string, want int) (map[string]any, int) {
		t.Helper()
		w := httptest.NewRecorder()
		a.serveVulnerabilities(w, httptest.NewRequest("GET", "/api/v1/"+path+query, nil), path)
		var v map[string]any
		if w.Code != want || json.Unmarshal(w.Body.Bytes(), &v) != nil {
			t.Fatalf("%s: %d", path, w.Code)
		}
		return v, w.Body.Len()
	}
	legacy, oldSize := get("vulnerabilities", "?limit=1", 200)
	list, size := get("vulnerabilities", "?limit=1&view=list", 200)
	if size > 32<<10 || oldSize < 250<<10 {
		t.Fatal(oldSize, size)
	}
	for _, k := range []string{"items", "total", "counts", "record_counts", "coverage_counts"} {
		if !reflect.DeepEqual(legacy[k], list[k]) {
			t.Fatal(k)
		}
	}
	version := url.QueryEscape(list["evidence_version"].(string))
	query := "?version=" + version
	if list["general_unchecked"] != float64(1) {
		t.Fatal("missing general coverage gap in compact list")
	}
	// State-only publications (ordinary alert arrivals) do not invalidate scan evidence.
	a.mu.Lock()
	a.publishStateLocked(a.state, a.attention.Load())
	a.mu.Unlock()
	meta, _ := get("vulnerabilities/metadata", query, 200)
	for _, k := range []string{"coverage", "sources", "kernel", "warnings"} {
		if _, ok := list[k]; ok || !reflect.DeepEqual(meta[k], legacy[k]) {
			t.Fatal(k)
		}
	}
	a.mu.Lock()
	captured := a.copyReadRootsLocked(time.Now(), nil, nil)
	a.mu.Unlock()
	publishTestReadModels(t, a)
	if captured.vulnEvidenceVersion != list["evidence_version"] || captured.vulnEvidenceVersion == a.vulnerabilityMetadataVersion() {
		t.Fatal("captured evidence token must remain pinned across publication")
	}
	get("vulnerabilities/metadata", query, 409)
	get("vulnerabilities/coverage", query, 409)
	t.Logf("limit=1: legacy=%d compact=%d", oldSize, size)
}

func TestHomeAuditCoverageReadsFreshProbeAndDegrades(t *testing.T) {
	a := retestAgent(t)
	root := t.TempDir()
	a.sensorRoot = root
	for _, dir := range []string{"proc/sys/kernel/random", "run"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "proc/sys/kernel/random/boot_id"), []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	check := func(want string) {
		t.Helper()
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", "/api/v1/sensors/audit-status", nil)
		a.serveV1(w, r, nil)
		var v map[string]any
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &v) != nil || v["state"] != want || v["sampled_at"] == nil {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	check("unavailable")
	// State classification is pure once the trusted sensor bytes have been
	// read, so exercise it on every platform rather than skipping it with the
	// root-owned file integration check below.
	now := time.Now()
	for _, tc := range []struct {
		name, state string
		updated     time.Time
	}{
		{"active", "active", now},
		{"error", "error", now},
		{"stale", "active", now.Add(-2 * time.Minute)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, _ := json.Marshal(AuditHealth{State: tc.state, Rules: 1, BootID: "fixture", Updated: tc.updated})
			var health AuditHealth
			if err := json.Unmarshal(b, &health); err != nil {
				t.Fatal(err)
			}
			health = assessAuditHealth(health, []byte("fixture"), nil, now)
			want := tc.state
			if tc.name == "stale" {
				want = "stale"
			}
			if health.State != want {
				t.Fatalf("got %s", health.State)
			}
		})
	}
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		t.Skip("trusted audit status requires a Linux root-owned fixture")
	}
	for _, state := range []string{"active", "error", "stale"} {
		at := time.Now()
		probeState := state
		if state == "stale" {
			at = at.Add(-2 * time.Minute)
			probeState = "active"
		}
		b, _ := json.Marshal(AuditHealth{State: probeState, Rules: 1, BootID: "fixture", Updated: at})
		if err := os.WriteFile(filepath.Join(root, "run/donghuang-sensors.json"), b, 0600); err != nil {
			t.Fatal(err)
		}
		check(state)
	}
}

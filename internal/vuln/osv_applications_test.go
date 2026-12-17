package vuln

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"donghuang/internal/inventory"
)

func applicationFixture() inventory.Snapshot {
	s := inventory.Snapshot{CollectedAt: time.Now().UTC(), Status: "ready", Assets: []inventory.Asset{}, AppCollection: &inventory.AppCollection{Version: 1, State: "complete", Scope: "observed_process_paths_only"}, CollectionStatus: map[string]string{"processes": "complete", "app_environments": "complete"}, ProcessInstances: []string{"worker-a", "worker-b"}, ProcessLiveness: []string{"live-a", "live-b"}}
	for _, v := range []struct{ id, version, worker, live string }{{"a", "1.2.5", "worker-a", "live-a"}, {"b", "1.2.8", "worker-b", "live-b"}} {
		s.AppEnvironments = append(s.AppEnvironments, inventory.AppEnvironment{ID: "env-" + v.id, HostKey: "host", ScopeID: "scope", ScopeKind: "host", Ecosystem: "npm", Path: "/apps/" + v.id + "/node_modules", PositionState: "complete", SearchPathState: "unverified", EvidenceID: "env-proof-" + v.id, Dependencies: []inventory.AppDependency{{ID: "install-" + v.id, Name: "minimist", NormalizedName: "minimist", Version: v.version, Ecosystem: "npm", Path: "/apps/" + v.id + "/node_modules/minimist", MetadataPath: "/apps/" + v.id + "/node_modules/minimist/package.json", Origin: "index_metadata", State: "collected", EvidenceID: "metadata-" + v.id + "-" + v.version}}, Associations: []inventory.AppAssociation{{ProcessKey: v.worker, LivenessKey: v.live, BootID: "boot", PID: 101, Kind: "launch_path_candidate", RuntimeState: "unverified"}}})
	}
	return s
}

func TestApplicationHistoryBudgetReservesFreshHitsAndReportsDetailGaps(t *testing.T) {
	s := applicationFixture()
	s.AppEnvironments = s.AppEnvironments[:1]
	previous := []Finding{}
	for i := 0; i < 258; i++ {
		previous = append(previous, Finding{ID: identity("osv-app-v1", fmt.Sprintf("OLD-%03d", i), "install-a"), Vulnerability: fmt.Sprintf("OLD-%03d", i), Path: "osv", AppInstallationID: "install-a", Status: "affected"})
	}
	f := &Fetcher{Dir: t.TempDir(), Client: &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/v1/querybatch" {
			return jsonResponse(`{"results":[{"vulns":[{"id":"NEW-risk"}]}]}`), nil
		}
		id := strings.TrimPrefix(r.URL.Path, "/v1/vulns/")
		return jsonResponse(fmt.Sprintf(`{"id":%q,"affected":[{"package":{"name":"minimist","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"2.0.0"}]}]}]}`, id)), nil
	})}}
	rows, _, coverage, _, warnings := f.OSVApplications(context.Background(), s, previous)
	fresh, unverified := false, 0
	for _, row := range rows {
		if row.Vulnerability == "NEW-risk" && row.Status == "affected" {
			fresh = true
		}
		if row.ReasonCode == "app_advisory_unverified" {
			unverified++
		}
	}
	if !fresh || unverified != 2 || len(warnings) == 0 || len(rows) != 259 {
		t.Fatalf("fresh=%v unverified=%d rows=%d warnings=%v", fresh, unverified, len(rows), warnings)
	}
	if len(coverage) != 1 || coverage[0].State != "checked_with_gaps" || coverage[0].Facts["query_complete"] != "true" {
		t.Fatal(coverage)
	}
}

func TestOSVApplicationsNeverBorrowSiblingInstallUpgrade(t *testing.T) {
	s := applicationFixture()
	forceEmpty := false
	f := &Fetcher{Dir: t.TempDir(), Client: &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/v1/querybatch" {
			var q struct {
				Queries []osvQuery `json:"queries"`
			}
			if err := json.NewDecoder(r.Body).Decode(&q); err != nil {
				t.Fatal(err)
			}
			results := make([]map[string]any, len(q.Queries))
			for i, query := range q.Queries {
				results[i] = map[string]any{}
				if query.Version == "1.2.5" && !forceEmpty {
					results[i]["vulns"] = []map[string]string{{"id": "TEST-app"}}
				}
			}
			b, _ := json.Marshal(map[string]any{"results": results})
			return jsonResponse(string(b)), nil
		}
		return jsonResponse(`{"id":"TEST-app","summary":"synthetic install-scope regression","database_specific":{"severity":"HIGH"},"affected":[{"package":{"name":"minimist","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"1.0.0"},{"fixed":"1.2.6"}]}]}]}`), nil
	})}}
	previous := Empty()
	for _, phase := range []string{"first", "repeat", "query_disappeared", "disk_upgrade", "restarted"} {
		if phase == "query_disappeared" {
			forceEmpty = true
		}
		if phase == "disk_upgrade" {
			s.AppEnvironments[0].Dependencies[0].Version = "1.2.8"
			s.AppEnvironments[0].Dependencies[0].EvidenceID = "metadata-a-1.2.8"
		}
		if phase == "restarted" {
			s.AppEnvironments[0].Associations[0].ProcessKey = "worker-new"
			s.AppEnvironments[0].Associations[0].LivenessKey = "live-new"
			s.ProcessInstances = []string{"worker-new", "worker-b"}
			s.ProcessLiveness = []string{"live-new", "live-b"}
		}
		rows, sources, _, _ := f.OSV(context.Background(), s, previous.Findings)
		seen := map[string]bool{}
		for _, row := range rows {
			if seen[row.ID] {
				t.Fatal(phase, "duplicate ID before finish", rows)
			}
			seen[row.ID] = true
			if row.AppInstallationID != "install-a" {
				t.Fatal(phase, "unaffected sibling rewrote old finding", row)
			}
		}
		out := Snapshot{Findings: rows, Sources: sources}
		finish(&out, previous, s)
		if len(out.Findings) != 1 {
			t.Fatal(phase, out.Findings)
		}
		row := out.Findings[0]
		if phase == "first" || phase == "repeat" || phase == "query_disappeared" {
			if row.Status != "affected" || row.Installed != "1.2.5" {
				t.Fatal(phase, row)
			}
		} else {
			if row.DiskAssessment != "not_affected" || row.Status != "unknown" {
				t.Fatal(phase, row)
			}
		}
		if phase == "disk_upgrade" && row.RuntimeAssessment != "stale" {
			t.Fatal("old application code was forgotten", row)
		}
		if phase == "restarted" && len(row.PendingRuntimeProcesses) != 0 {
			t.Fatal("exited known instance still pending", row)
		}
		previous = out
	}
}

func TestUnknownFindingStatusDoesNotBeatSafeAsClear(t *testing.T) {
	if statusRank("future_status") < statusRank("unknown") {
		t.Fatal("unknown status sorted as safe")
	}
	out := Snapshot{Findings: []Finding{{ID: "x", Status: "future_status", Component: "x", Path: "osv"}, {ID: "x", Status: "not_affected", Component: "x", Path: "osv"}}}
	finish(&out, Empty(), inventory.Snapshot{})
	if len(out.Findings) != 1 || out.Findings[0].Status != "unknown" {
		t.Fatal(out.Findings)
	}
}

func TestApplicationPresentationCannotBorrowSameVersionListener(t *testing.T) {
	s := applicationFixture()
	s.Assets = []inventory.Asset{{ID: "unrelated-listener", Dependencies: []inventory.Dependency{{Name: "minimist", Version: "1.2.5", Ecosystem: "npm", VersionKind: "installed"}}}}
	f := applicationSubjects(s)[0].finding("TEST-scope")
	f.Installed = "1.2.5"
	f.Status = "suspected"
	groups := GroupFindings([]Finding{f}, s)
	if len(groups) != 1 || groups[0].ID != f.ID || len(groups[0].AssetIDs) != 0 || len(groups[0].DirectAssetIDs) != 0 {
		t.Fatal("same-name/version listener substituted for independent app location", groups)
	}
}

func TestApplicationLocationChangeOnlyLinksSameCollectedRoot(t *testing.T) {
	s := applicationFixture()
	s.AppEnvironments[0].ParentIDs = []string{"root-a"}
	s.AppEnvironments = append(s.AppEnvironments, inventory.AppEnvironment{ID: "root-a", PositionState: "complete"})
	old := Finding{Component: "minimist", Ecosystem: "npm", AppInstallationID: "old-location", AppRootEnvironmentIDs: []string{"root-a"}}
	candidates := appLocationCandidates(old, applicationSubjects(s), s)
	if len(candidates) != 1 || candidates[0].InstallationID != "install-a" {
		t.Fatal(candidates)
	}
	s.AppEnvironments[2].PositionState = "partial"
	if len(appLocationCandidates(old, applicationSubjects(s), s)) != 0 {
		t.Fatal("partial root proved location change")
	}
}

func TestLegacyOSVWithoutAppReceiptCannotClearScopedInstallation(t *testing.T) {
	s := inventory.Snapshot{Assets: []inventory.Asset{{ID: "listener", Dependencies: []inventory.Dependency{{Name: "minimist", Version: "1.2.8", Ecosystem: "npm", VersionKind: "installed"}}}}}
	old := Finding{ID: "scoped", Path: "osv", AppInstallationID: "installed-elsewhere", Component: "minimist", Ecosystem: "npm", Installed: "1.2.5", Status: "affected", Vulnerability: "TEST-old"}
	f := &Fetcher{Dir: t.TempDir(), Client: &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) { return jsonResponse(`{"results":[{}]}`), nil })}}
	rows, _, _, _ := f.OSV(context.Background(), s, []Finding{old})
	found := false
	for _, row := range rows {
		if row.ID == old.ID {
			found = true
			if row.Status != "unknown" || row.Installed != old.Installed || row.ReasonCode != "evidence_missing" {
				t.Fatal(row)
			}
		}
	}
	if !found {
		t.Fatal("independent application history lost")
	}
}

func TestApplicationDeletedMappingLivenessSurvivesAssociationCap(t *testing.T) {
	s := applicationFixture()
	e := &s.AppEnvironments[0]
	e.Associations = nil
	e.StaleProcesses = []inventory.AppStaleProcess{{ProcessKey: "deleted-process", LivenessKey: "deleted-live", BootID: "boot", PID: 123}}
	observed := appRuntimeObservations(applicationSubjects(s)[0], s)
	if len(observed) != 1 || observed[0].LivenessKey != "deleted-live" {
		t.Fatal(observed)
	}
}

func TestOSVApplicationRangeSemantics(t *testing.T) {
	var mixed osvRecord
	if err := json.Unmarshal([]byte(`{"id":"PYSEC-test","affected":[{"package":{"name":"demo","ecosystem":"PyPI"},"ranges":[{"type":"GIT","events":[{"introduced":"0"},{"fixed":"abc123"}]},{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2.0"}]}]}]}`), &mixed); err != nil {
		t.Fatal(err)
	}
	if state, _ := osvAppStatus(mixed, "PyPI", "demo", "2.1"); state != "not_affected" {
		t.Fatal("parallel commit metadata overrode explicit package version range", state)
	}
	for _, tc := range []struct{ ecosystem, version, raw, want string }{
		{"npm", "1.2.5", `{"type":"SEMVER","events":[{"introduced":"1.0.0"},{"fixed":"1.2.6"}]}`, "affected"},
		{"npm", "1.2.6", `{"type":"SEMVER","events":[{"introduced":"1.0.0"},{"fixed":"1.2.6"}]}`, "not_affected"},
		{"npm", "1.2.6", `{"type":"SEMVER","events":[{"introduced":"0"},{"last_affected":"1.2.6"}]}`, "affected"},
		{"npm", "1.3.0", `{"type":"SEMVER","events":[{"introduced":"0"},{"limit":"1.3.0"}]}`, "not_affected"},
		{"PyPI", "1.0rc1", `{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1.0"}]}`, "affected"},
		{"PyPI", "1.0.post1", `{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1.0"}]}`, "not_affected"},
		{"PyPI", "2!1.0", `{"type":"ECOSYSTEM","events":[{"introduced":"1!1.0"},{"fixed":"1!99.0"}]}`, "not_affected"},
		{"PyPI", "1.0", `{"type":"GIT","events":[{"introduced":"0"},{"fixed":"abc123"}]}`, "unknown"},
	} {
		var r osvRange
		if err := json.Unmarshal([]byte(tc.raw), &r); err != nil {
			t.Fatal(err)
		}
		got, _ := osvAppRangeStatus(tc.ecosystem, tc.version, r)
		if got != tc.want {
			t.Fatal(tc, got)
		}
	}
	for _, raw := range []string{`{"introduced":"0","fixed":"1.0"}`, `{"introduced":"0","introduced":"1.0"}`, `{"unsupported":"1.0"}`, `{"fixed":""}`} {
		var e osvEvent
		if json.Unmarshal([]byte(raw), &e) == nil {
			t.Fatal("invalid event accepted", raw)
		}
	}
}

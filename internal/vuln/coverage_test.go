package vuln

import (
	"context"
	"donghuang/internal/inventory"
	"fmt"
	"net/http"
	"testing"
	"time"
)

func TestCoverageOSVHealthyReplacementClearsOnlyAfterOldProcessExit(t *testing.T) {
	p := inventory.Process{PID: 18, StartTicks: "200", Executable: "/usr/bin/node", RuntimeState: "current", ExecutionScope: testHostScope()}
	newKey := inventory.RuntimeProcessKey(p)
	oldKey := inventory.RuntimeProcessKey(inventory.Process{PID: 17, StartTicks: "100", Executable: p.Executable})
	s := inventory.Snapshot{Status: "ready", CollectedAt: time.Now().UTC(), ProcessInstances: []string{oldKey, newKey}, Assets: []inventory.Asset{{ID: "web", Protocol: "tcp", Port: 8000, Processes: []inventory.Process{p}, Dependencies: []inventory.Dependency{{Name: "minimist", Version: "1.2.8", Ecosystem: "npm", VersionKind: "installed", Evidence: "installed-metadata"}}}}}
	s.Assets[0].Processes[0].DependencySetID = "fixture-deps"
	s.Assets[0].Processes[0].DependencyState = "complete"
	s.DependencySets = []inventory.DependencySet{{ID: "fixture-deps", ScopeID: p.ExecutionScope.ID, Dependencies: s.Assets[0].Dependencies}}
	fetcher := Fetcher{Dir: t.TempDir(), Client: &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) { return jsonResponse(`{"results":[{}]}`), nil })}}
	previous := Snapshot{Findings: []Finding{{ID: "issue", Vulnerability: "test", Path: "osv", Component: "minimist", Ecosystem: "npm", Installed: "1.2.8", Status: "unknown", RuntimeStale: true, AssetIDs: []string{"web"}, RuntimeProcesses: []string{newKey}, PendingRuntimeProcesses: []RuntimeObservation{{Process: oldKey, Version: "1.2.0"}}, RuntimeObservations: []RuntimeObservation{{Process: newKey, Version: "1.2.8"}}}}}
	previous.Findings[0].RuntimeObservations = runtimeObservations(s, previous.Findings[0])
	previous.AssetEvidence = map[string]string{"web": inventory.EvidenceHash(s.Assets[0])}
	for round := 0; round < 3; round++ {
		if round == 2 {
			s.ProcessInstances = []string{newKey}
		}
		findings, sources, _, _ := fetcher.OSV(context.Background(), s, previous.Findings)
		out := Snapshot{Findings: findings, Sources: sources, AssetEvidence: map[string]string{"web": inventory.EvidenceHash(s.Assets[0])}}
		finish(&out, previous, s)
		if len(out.Findings) != 1 || (out.Findings[0].Status == "not_affected") != (round == 2) {
			t.Fatalf("round %d: %+v", round, out.Findings)
		}
		previous = out
	}
}

func TestCoverageRejectsInvalidWorkerAndBindsFullEvidence(t *testing.T) {
	for _, mode := range []string{"valid", "other_version", "wrong_pid", "wrong_ticks", "missing_exe", "missing_hash"} {
		t.Run(mode, func(t *testing.T) {
			now := time.Now().UTC()
			p := inventory.Process{PID: 10, Executable: "/opt/php/sbin/php-fpm", StartTicks: "100", RuntimeState: "current", SourceRuntime: &inventory.SourceRuntime{PID: 10, StartTicks: "100", Component: "php", Version: "8.2.30", State: "verified", CodeState: "current", EvidenceID: "worker-1", SHA256: "binary-sha"}}
			p.ExecutionScope = testHostScope()
			worker := p
			fact := *p.SourceRuntime
			worker.PID = 11
			fact.PID = 11
			worker.SourceRuntime = &fact
			switch mode {
			case "other_version":
				fact.Version = "8.2.0"
			case "wrong_pid":
				fact.PID = 12
			case "wrong_ticks":
				fact.StartTicks = "99"
			case "missing_exe":
				worker.Executable = ""
			case "missing_hash":
				fact.SHA256 = ""
			}
			s := inventory.Snapshot{Status: "ready", CollectedAt: now, Assets: []inventory.Asset{{ID: "pool", Protocol: "tcp", Port: 9000, Processes: []inventory.Process{p, worker}}}}
			f := Finding{ID: "php", Path: "upstream_runtime", Ecosystem: "upstream", Component: "php", Installed: "8.2.30", Status: "not_affected", AssetIDs: []string{"pool"}, References: []Reference{{SHA256: "feed", Retrieved: now}}}
			for i := 0; i < 100; i++ {
				f.EvidenceIDs = append(f.EvidenceIDs, fmt.Sprintf("evidence-%03d", i))
			}
			out := Snapshot{Findings: []Finding{f}, Sources: []Source{{SHA256: "feed", State: "ready"}}}
			attachCoverage(&out, s)
			if (out.Findings[0].Status == "not_affected") != (mode == "valid") {
				t.Fatal(mode, out.Findings, out.Coverage)
			}
			c := out.Coverage[0]
			if len(c.EvidenceIDs) != 64 || c.EvidenceCount != 101 || c.EvidenceDigest == "" || len(c.ScopeEvidenceIDs) != 1 {
				t.Fatal("unbounded or unauditable evidence", c)
			}
			f.EvidenceIDs[99] = "changed-outside-sample"
			other := Snapshot{Findings: []Finding{f}, Sources: out.Sources}
			attachCoverage(&other, s)
			if c.ID == other.Coverage[0].ID {
				t.Fatal("full evidence change not bound to receipt")
			}
		})
	}
}

func TestGroupedDistroFixCannotClearSeparateRuntime(t *testing.T) {
	distro := Finding{ID: "distro", Path: "ubuntu", Ecosystem: "ubuntu", Component: "php8.3-fpm", SourcePackage: "php8.3", Vulnerability: "CVE-2099-1234", Status: "not_affected", AssetIDs: []string{"distro-pool"}}
	for _, mode := range []string{"same", "separate", "missing"} {
		t.Run(mode, func(t *testing.T) {
			recent := Finding{ID: "recent", Path: "recent_ai", Ecosystem: "ubuntu", Component: "php8.3", SourcePackage: "php8.3", Vulnerability: distro.Vulnerability, Status: "suspected", AssetIDs: []string{"distro-pool"}}
			if mode == "separate" {
				recent.AssetIDs = append(recent.AssetIDs, "source-pool")
			} else if mode == "missing" {
				recent.AssetIDs = nil
			}
			got := GroupFindings([]Finding{recent, distro}, inventory.Snapshot{})
			if len(got) != 1 || (got[0].Status == "not_affected") != (mode == "same") {
				t.Fatal(mode, got)
			}
		})
	}
}

func TestCoverageCannotSubstituteAnotherRuntimeOrForgetLegacyScope(t *testing.T) {
	for _, legacy := range []bool{false, true} {
		t.Run(map[bool]string{false: "bound", true: "legacy"}[legacy], func(t *testing.T) {
			beforeInventory := inventory.Snapshot{Status: "ready", CollectedAt: time.Now().UTC(), Assets: []inventory.Asset{{ID: "old", Protocol: "unix", Processes: []inventory.Process{{Executable: "/opt/php/sbin/php-fpm", Unit: "original.service", StartTicks: "100", RuntimeState: "current"}}}}}
			current := inventory.Snapshot{Status: "ready", CollectedAt: time.Now().UTC(), Assets: []inventory.Asset{{ID: "other", Protocol: "unix", Processes: []inventory.Process{{Executable: "/opt/php/sbin/php-fpm", Unit: "different.service", StartTicks: "200", RuntimeState: "current"}}}}}
			old := Finding{ID: "old-version", Path: "upstream_runtime", Ecosystem: "upstream", Component: "php", Vulnerability: "CVE-2099-1234", Installed: "8.2.0", Status: "suspected", AssetIDs: []string{"old"}}
			if !legacy {
				old.RuntimeTargetKeys = inventory.TargetKeys(beforeInventory, old.AssetIDs)
			}
			previous := Snapshot{Findings: []Finding{old}}
			candidate := Finding{ID: "new-version", Path: old.Path, Ecosystem: old.Ecosystem, Component: old.Component, Vulnerability: old.Vulnerability, Installed: "8.2.30", Status: "not_affected", AssetIDs: []string{"other"}}
			for round := 0; round < 3; round++ {
				previous = BindPreviousTargets(previous, current)
				out := Snapshot{Findings: []Finding{candidate}}
				retainMissing(&out, previous, current)
				found := false
				for _, f := range out.Findings {
					found = found || f.ID == old.ID && f.Status == "unknown"
				}
				if !found {
					t.Fatalf("round %d lost original target: %+v", round, out.Findings)
				}
				// The next snapshot's global inventory belongs to NOW, not the retained
				// unresolved finding. It must not launder that old missing identity.
				out.AssetEvidence = map[string]string{"other": inventory.EvidenceHash(current.Assets[0])}
				previous = out
			}
		})
	}
}

func TestCoverageAllowsSameServiceAfterSocketAndPIDReplacement(t *testing.T) {
	oldAsset := inventory.Asset{ID: "socket-old", Protocol: "tcp", Port: 8080, Processes: []inventory.Process{{PID: 100, Executable: "/opt/php/sbin/php-fpm", Unit: "web.service", StartTicks: "100"}}}
	newAsset := oldAsset
	newAsset.ID = "socket-new"
	newAsset.Processes = append([]inventory.Process{}, oldAsset.Processes...)
	newAsset.Processes[0].PID = 200
	newAsset.Processes[0].StartTicks = "200"
	oldSnapshot := inventory.Snapshot{Assets: []inventory.Asset{oldAsset}}
	old := Finding{ID: "old-version", Path: "upstream_runtime", Ecosystem: "upstream", Component: "php", Vulnerability: "CVE-2099-1234", Status: "suspected", AssetIDs: []string{oldAsset.ID}, RuntimeTargetKeys: inventory.TargetKeys(oldSnapshot, []string{oldAsset.ID})}
	current := inventory.Snapshot{Assets: []inventory.Asset{newAsset}}
	updated := old
	updated.ID = "new-version"
	updated.Status = "not_affected"
	updated.AssetIDs = []string{newAsset.ID}
	updated.RuntimeTargetKeys = nil
	out := Snapshot{Findings: []Finding{updated}}
	retainMissing(&out, Snapshot{Findings: []Finding{old}}, current)
	if len(out.Findings) != 1 {
		t.Fatal("old socket identity prevented a comparable current service", out.Findings)
	}
}

func TestCoverageOldProcessStillAliveWithoutListener(t *testing.T) {
	oldProcess := inventory.Process{PID: 17, StartTicks: "100", Executable: "/usr/bin/node"}
	key := inventory.RuntimeProcessKey(oldProcess)
	if key != identity("17", "100", "/usr/bin/node") {
		t.Fatal("execution identity incompatible with prior records")
	}
	before := Finding{ID: "dependency", Path: "osv", Component: "example", Installed: "1.0.0", Status: "affected", RuntimeProcesses: []string{key}}
	for _, mode := range []string{"alive", "ended", "unknown"} {
		t.Run(mode, func(t *testing.T) {
			now := before
			now.Installed, now.Status = "2.0.0", "not_affected"
			now.RuntimeProcesses = nil
			out := Snapshot{Findings: []Finding{now}}
			s := inventory.Snapshot{Status: "ready", ProcessInstances: []string{}}
			if mode == "alive" {
				s.ProcessInstances = []string{key}
			} else if mode == "unknown" {
				s.ProcessInstances = nil
			}
			guardRunningInstances(&out, Snapshot{Findings: []Finding{before}}, s)
			if mode == "ended" {
				if out.Findings[0].Status != "not_affected" {
					t.Fatal(out.Findings)
				}
			} else if out.Findings[0].Status == "not_affected" {
				t.Fatal("listener disappearance certified the still-live or unobserved old process", out.Findings)
			}
		})
	}
}

func TestCoverageOldInstanceSurvivesIntermediateScans(t *testing.T) {
	key := inventory.RuntimeProcessKey(inventory.Process{PID: 17, StartTicks: "100", Executable: "/usr/bin/node"})
	newKey := inventory.RuntimeProcessKey(inventory.Process{PID: 18, StartTicks: "200", Executable: "/usr/bin/node"})
	for _, mode := range []string{"unknown_census", "not_listening"} {
		t.Run(mode, func(t *testing.T) {
			previous := Snapshot{Findings: []Finding{{ID: "dependency", Path: "osv", Component: "example", Installed: "1.0.0", Status: "affected", RuntimeProcesses: []string{key}}}}
			for round := 0; round < 4; round++ {
				current := Snapshot{Findings: []Finding{{ID: "dependency", Path: "osv", Component: "example", Installed: "2.0.0", Status: "not_affected", RuntimeProcesses: []string{newKey}}}}
				s := inventory.Snapshot{Status: "ready", ProcessInstances: []string{key, newKey}}
				if round == 0 && mode == "unknown_census" {
					s.ProcessInstances = nil
				}
				if round == 3 {
					s.ProcessInstances = []string{newKey}
				}
				guardRunningInstances(&current, previous, s)
				if (current.Findings[0].Status == "not_affected") != (round == 3) {
					t.Fatalf("%s round %d: %+v", mode, round, current.Findings)
				}
				previous = current
			}
		})
	}
}

func TestCoverageConcurrentVersionsDoNotInventStaleProcesses(t *testing.T) {
	for _, path := range []string{"osv", "upstream_runtime"} {
		t.Run(path, func(t *testing.T) {
			s := inventory.Snapshot{Status: "ready", ProcessInstances: []string{}}
			before := Snapshot{}
			for i, version := range []string{"1.2.0", "1.3.0"} {
				p := inventory.Process{PID: 10 + i, StartTicks: fmt.Sprint(100 + i), Executable: "/opt/runtime", RuntimeState: "current"}
				p.SourceRuntime = &inventory.SourceRuntime{PID: p.PID, StartTicks: p.StartTicks, Component: "php", Version: version}
				asset := inventory.Asset{ID: fmt.Sprint(i), Protocol: "tcp", Port: uint16(8000 + i), Processes: []inventory.Process{p}, Dependencies: []inventory.Dependency{{Name: "php", Version: version, VersionKind: "installed", Ecosystem: "test"}}}
				s.Assets = append(s.Assets, asset)
				s.ProcessInstances = append(s.ProcessInstances, inventory.RuntimeProcessKey(p))
				f := Finding{ID: "same-member", Path: path, Ecosystem: "test", Component: "php", Vulnerability: "test", Installed: version, Status: "affected", AssetIDs: []string{asset.ID}, RuntimeProcesses: []string{inventory.RuntimeProcessKey(p)}}
				f.RuntimeObservations = runtimeObservations(s, f)
				f.RuntimeTargetKeys = inventory.TargetKeys(s, f.AssetIDs)
				if path == "upstream_runtime" {
					f.ID = "runtime-" + version
				}
				before.Findings = append(before.Findings, f)
			}
			for round := 0; round < 3; round++ {
				out := Snapshot{Findings: append([]Finding{}, before.Findings...)}
				for i := range out.Findings {
					out.Findings[i].Status = "not_affected"
				}
				guardRunningInstances(&out, before, s)
				for _, f := range out.Findings {
					if f.Status != "not_affected" || len(f.PendingRuntimeProcesses) > 0 {
						t.Fatal("unchanged parallel installation treated as upgrade", f)
					}
				}
			}
			// A merged multi-version record retains per-process versions, not the
			// presentation string, so removing one instance does not age the other.
			merged := before.Findings[0]
			merged.Installed = "1.2.0 / 1.3.0"
			merged.RuntimeObservations = append(merged.RuntimeObservations, before.Findings[1].RuntimeObservations...)
			current := Snapshot{Findings: append([]Finding{}, before.Findings...)}
			for i := range current.Findings {
				current.Findings[i].Status = "not_affected"
			}
			guardRunningInstances(&current, Snapshot{Findings: []Finding{merged}}, s)
			for _, f := range current.Findings {
				if f.Status != "not_affected" {
					t.Fatal("merged versions aged healthy processes", f)
				}
			}
			if path == "upstream_runtime" {
				before.Findings[0].PendingRuntimeProcesses = append([]RuntimeObservation{}, before.Findings[0].RuntimeObservations...)
				before.Findings[0].RuntimeStale = true
				p := &s.Assets[0].Processes[0]
				p.PID += 100
				p.StartTicks = "999"
				p.SourceRuntime.PID = p.PID
				p.SourceRuntime.StartTicks = p.StartTicks
				p.SourceRuntime.Version = "1.2.30"
				s.ProcessInstances = append(s.ProcessInstances, inventory.RuntimeProcessKey(*p))
				current.Findings[0].ID = "runtime-1.2.30"
				current.Findings[0].Installed = "1.2.30"
				guardRunningInstances(&current, before, s)
				if current.Findings[0].Status != "unknown" || current.Findings[1].Status != "not_affected" || len(current.Findings[1].PendingRuntimeProcesses) > 0 {
					t.Fatal("one service's old process tainted another healthy service", current.Findings)
				}
			}
		})
	}
}

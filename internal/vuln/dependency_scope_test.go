package vuln

import (
	"donghuang/internal/inventory"
	"testing"
	"time"
)

func TestDependencyCoverageCannotBorrowSiblingWorkerEvidence(t *testing.T) {
	now := time.Now()
	good := inventory.Dependency{Name: "example", Version: "2.0", Ecosystem: "npm", VersionKind: "installed", Evidence: "good"}
	bad := good
	bad.Version = "1.0"
	bad.Evidence = "old"
	p := inventory.Process{PID: 1, StartTicks: "100", Executable: "/usr/bin/node", RuntimeState: "current", ExecutionScope: testHostScope(), DependencyState: "complete", DependencySetID: "new-set"}
	old := p
	old.PID = 2
	old.StartTicks = "101"
	old.DependencySetID = "old-set"
	a := inventory.Asset{ID: "socket", Protocol: "tcp", Port: 8000, Processes: []inventory.Process{p, old}, Dependencies: []inventory.Dependency{good, bad}, DependencyConflict: true}
	s := inventory.Snapshot{Status: "ready", CollectedAt: now, Assets: []inventory.Asset{a}, DependencySets: []inventory.DependencySet{{ID: "new-set", ScopeID: p.ExecutionScope.ID, Dependencies: []inventory.Dependency{good}}, {ID: "old-set", ScopeID: p.ExecutionScope.ID, Dependencies: []inventory.Dependency{bad}}}}
	f := Finding{ID: "f", Path: "osv", Ecosystem: "npm", Component: "example", Installed: "2.0", Status: "not_affected", AssetIDs: []string{"socket"}, EvidenceIDs: []string{"good"}, References: []Reference{{SHA256: "src", Retrieved: now}}}
	observations := runtimeObservations(s, f)
	versions := map[string]string{}
	for _, o := range observations {
		versions[o.Process] = o.Version
	}
	if versions[inventory.RuntimeProcessKey(p)] != "2.0" || versions[inventory.RuntimeProcessKey(old)] != "1.0" {
		t.Fatal(observations)
	}
	out := Snapshot{Findings: []Finding{f}, Sources: []Source{{State: "ready", SHA256: "src"}}}
	attachCoverage(&out, s)
	if out.Findings[0].Status != "unknown" || out.Coverage[0].State != "unchecked" {
		t.Fatal("mixed workers certified repair", out)
	}
}

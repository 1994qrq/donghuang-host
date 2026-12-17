package vuln

import (
	"donghuang/internal/inventory"
	"testing"
	"time"
)

func testHostScope() *inventory.ExecutionScope {
	return &inventory.ExecutionScope{ID: "fixture-host-scope", Kind: "host", EvidenceID: "fixture-scope-evidence"}
}

func TestDistroFixRequiresWholeProcessAndHostScope(t *testing.T) {
	for _, mode := range []string{"complete", "legacy", "foreign", "stale_background", "unattributed_background", "unreadable"} {
		t.Run(mode, func(t *testing.T) {
			now := time.Now()
			pkg := inventory.Package{Name: "liba", Version: "2", Architecture: "amd64"}
			p := inventory.Process{PID: 8, StartTicks: "12", Executable: "/usr/bin/worker", RuntimeState: "current", ExecutionScope: testHostScope(), HostExecutable: true}
			s := inventory.Snapshot{Status: "ready", CollectedAt: now, CollectionStatus: map[string]string{"runtime_maps": "complete", "scope_identity": "complete"}, Packages: []inventory.Package{pkg}, ProcessSweep: &inventory.ProcessSweep{Version: 1, State: "complete", StartedAt: now.Add(-time.Second), EndedAt: now, EvidenceID: "sweep"}, Assets: []inventory.Asset{{ID: "a", Protocol: "tcp", Port: 8080, Processes: []inventory.Process{p}, RuntimePackages: []inventory.Package{pkg}}}}
			s.PackageDBIdentity = "fixture-package-generation"
			switch mode {
			case "legacy":
				s.Assets[0].Processes[0].ExecutionScope = nil
			case "foreign":
				s.Assets[0].Processes[0].ExecutionScope = &inventory.ExecutionScope{ID: "foreign", Kind: "foreign", EvidenceID: "f"}
			case "stale_background":
				s.RuntimeUses = []inventory.RuntimeUse{{Package: "liba", Architecture: "amd64", State: "stale"}}
			case "unattributed_background":
				s.RuntimeUses = []inventory.RuntimeUse{{State: "unattributed_stale"}}
			case "unreadable":
				s.CollectionStatus["runtime_maps"] = "partial"
			}
			out := Snapshot{Sources: []Source{{State: "ready", SHA256: "source"}}, Findings: []Finding{{ID: "issue", Path: "ubuntu", Component: "liba", Architecture: "amd64", Installed: "2", Status: "not_affected", AssetIDs: []string{"a"}, EvidenceIDs: []string{"package"}, References: []Reference{{SHA256: "source", Retrieved: now}}}}}
			attachCoverage(&out, s)
			if (out.Findings[0].Status == "not_affected") != (mode == "complete") {
				t.Fatal(out.Findings[0], out.Coverage)
			}
		})
	}
}

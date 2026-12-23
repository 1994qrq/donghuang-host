package vuln

import (
	"encoding/json"
	"strings"
	"testing"

	"donghuang/internal/inventory"
)

func TestSourceGroupingPreservesBinaryFactsAndDirectExposure(t *testing.T) {
	s := inventory.Snapshot{Packages: []inventory.Package{{Name: "python-minimal", Version: "3.12.3-1", Source: "python3.12"}, {Name: "libpython", Version: "3.12.3-1", Source: "python3.12"}, {Name: "libpam0g", Version: "1.5.3-1", Source: "pam"}}, Assets: []inventory.Asset{{ID: "python", Protocol: "tcp", BindScope: "all_interfaces", Packages: []inventory.Package{{Name: "python-minimal"}}, RuntimePackages: []inventory.Package{{Name: "libpython"}, {Name: "libpam0g"}}}, {ID: "ssh", Protocol: "tcp", BindScope: "all_interfaces", Packages: []inventory.Package{{Name: "openssh-server"}}, RuntimePackages: []inventory.Package{{Name: "libpam0g"}}}}}
	raw := []Finding{{ID: "one", Vulnerability: "CVE-2099-0001", Component: "python-minimal", Ecosystem: "ubuntu", Installed: "3.12.3-1", Path: "ubuntu", Status: "unknown", ReasonCode: "distro_pending", Severity: "high", AssetIDs: []string{"python"}}, {ID: "two", Vulnerability: "CVE-2099-0001", Component: "libpython", Ecosystem: "ubuntu", Installed: "3.12.3-1", Path: "ubuntu", Status: "not_affected", Severity: "high", AssetIDs: []string{"python"}}, {ID: "pam", Vulnerability: "CVE-2099-0002", Component: "libpam0g", Ecosystem: "ubuntu", Path: "ubuntu", Status: "unknown", ReasonCode: "distro_pending", Severity: "high", AssetIDs: []string{"python", "ssh"}}}
	before, _ := json.Marshal(raw)
	groups := GroupFindings(raw, s)
	after, _ := json.Marshal(raw)
	if string(before) != string(after) {
		t.Fatal("group view mutated raw evidence")
	}
	if len(groups) != 2 {
		t.Fatal(groups)
	}
	for _, g := range groups {
		if g.Component == "python3.12" && (len(g.Packages) != 2 || len(g.MemberIDs) != 2 || g.Status != "unknown" || len(g.DirectAssetIDs) != 1 || g.NextAction == "") {
			t.Fatal(g)
		}
		if g.Component == "pam" && (len(g.DirectAssetIDs) != 0 || len(g.IndirectAssetIDs) != 2 || g.Priority != 40-awaitingDiscount) {
			t.Fatal("indirect library inflated exposure", g)
		}
	}
}

func TestDependencyFindingFollowsARestartedService(t *testing.T) {
	// The scan saw the service on its old socket; it has restarted since.
	s := inventory.Snapshot{Assets: []inventory.Asset{
		{ID: "after-restart", Protocol: "tcp", BindScope: "all_interfaces", Dependencies: []inventory.Dependency{{Name: "minimist", Version: "1.2.0", Ecosystem: "npm", VersionKind: "installed"}}},
		{ID: "patched", Protocol: "tcp", BindScope: "all_interfaces", Dependencies: []inventory.Dependency{{Name: "minimist", Version: "1.2.8", Ecosystem: "npm", VersionKind: "installed"}}},
		{ID: "declared-only", Protocol: "tcp", Dependencies: []inventory.Dependency{{Name: "minimist", Version: "1.2.0", Ecosystem: "npm", VersionKind: "declared_pin"}}},
	}}
	raw := []Finding{
		{ID: "dep", Vulnerability: "GHSA-test", Component: "minimist", Ecosystem: "npm", Installed: "1.2.0", Path: "osv", Status: "affected", Severity: "critical", AssetIDs: []string{"before-restart"}},
		{ID: "gone", Vulnerability: "GHSA-gone", Component: "left-pad", Ecosystem: "npm", Installed: "1.0.0", Path: "osv", Status: "affected", Severity: "high", AssetIDs: []string{"before-restart"}},
	}
	for _, g := range GroupFindings(raw, s) {
		ids := strings.Join(g.AssetIDs, ",") + "|" + strings.Join(g.DirectAssetIDs, ",")
		if g.ID == "dep" && ids != "after-restart|after-restart" {
			t.Fatal("the finding must point at the service that carries the dependency now", ids)
		}
		if g.ID == "gone" && ids != "before-restart|before-restart" {
			t.Fatal("with no current carrier the scan's own evidence stands", ids)
		}
	}
}

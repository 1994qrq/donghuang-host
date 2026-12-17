package vuln

import (
	"donghuang/internal/inventory"
	"testing"
	"time"
)

func removalFixture() (Finding, Snapshot, inventory.Snapshot) {
	f := Finding{ID: "old-kernel-finding", Path: "alinux", SubjectKind: "installed_package", HostSubjectKey: "host-A", SourcePackage: "kernel", Component: "kernel-core", Installed: "0:5.10.134-19.8.al8", Architecture: "x86_64", Vulnerability: "CVE-fixture", Status: "affected", Severity: "high", EvidenceIDs: []string{"original-local-evidence"}}
	k := inventory.Kernel{SubjectKey: "host-A", State: "verified", DefaultState: "verified", BootState: "complete", Release: "5.10.134-19.10.al8.x86_64", DefaultRelease: "5.10.134-19.10.al8.x86_64", EvidenceID: "kernel-observation", BootAudit: &inventory.KernelBootAudit{Version: 1, State: "complete", EvidenceID: "boot-audit", Exclusions: []string{"rescue-unverified"}}}
	s := inventory.Snapshot{CollectedAt: time.Now().UTC(), Status: "ready", PackageDBIdentity: "stable-package-db", Kernel: &k, CollectionStatus: map[string]string{"packages": "complete", "owners": "complete", "kernel": "complete", "os": "complete"}}
	prior := k
	return f, Snapshot{Kernel: &prior, Findings: []Finding{f}}, s
}

func TestKernelRemovalRequiresCompleteSameHostProof(t *testing.T) {
	for _, name := range []string{"removed", "source_outage", "userland_remains", "current", "default", "residual", "mount_unknown", "db_unknown", "packages_partial", "changed_host", "legacy_host", "module_installed", "not_boot_component"} {
		t.Run(name, func(t *testing.T) {
			f, previous, s := removalFixture()
			switch name {
			case "source_outage":
				f.Status, f.ReasonCode = "unknown", "feed_unavailable"
			case "current":
				s.Kernel.Release = "5.10.134-19.8.al8.x86_64"
			case "default":
				s.Kernel.DefaultRelease = "5.10.134-19.8.al8.x86_64"
			case "residual":
				s.Kernel.BootAudit.Artifacts = []string{"/boot/initramfs-5.10.134-19.8.al8.x86_64kdump.img"}
			case "mount_unknown":
				s.Kernel.BootAudit.State = "unknown"
			case "db_unknown":
				s.PackageDBIdentity = ""
			case "packages_partial":
				s.CollectionStatus["packages"] = "partial"
			case "changed_host":
				s.Kernel.SubjectKey = "host-B"
			case "legacy_host":
				previous.Findings[0].HostSubjectKey = ""
			case "module_installed":
				s.Packages = []inventory.Package{{Name: "kernel-modules", Version: f.Installed, Architecture: f.Architecture}}
			case "userland_remains":
				s.Packages = []inventory.Package{{Name: "kernel-tools", Source: "kernel", Version: f.Installed, Architecture: f.Architecture}, {Name: "perf", Source: "kernel", Version: f.Installed, Architecture: f.Architecture}}
			case "not_boot_component":
				f.Component = "perf"
			}
			out := Snapshot{Findings: []Finding{f}}
			assessKernelRemovals(&out, previous, s)
			got := out.Findings[0]
			want := name == "removed" || name == "source_outage" || name == "userland_remains"
			if (got.Status == "removed") != want || got.Status == "not_affected" {
				t.Fatalf("bad removal: %+v", got)
			}
			if name == "residual" && got.ReasonCode != "kernel_boot_residual" {
				t.Fatal(got.Reason)
			}
			if want && (got.LastRemoval == nil || got.LastRemoval.PreviousEvidenceIDs[0] != "original-local-evidence" || NeedsAction(got)) {
				t.Fatalf("missing history/proof: %+v", got)
			}
		})
	}
}

func TestKernelRemovalRevalidatedEveryRound(t *testing.T) {
	f, previous, s := removalFixture()
	out := Snapshot{Kernel: s.Kernel, Findings: []Finding{f}}
	finish(&out, previous, s)
	if len(out.Findings) != 1 || out.Findings[0].Status != "removed" || out.Findings[0].Priority != 0 || out.Findings[0].LastConfirmedStatus != "affected" {
		t.Fatalf("first round: %+v", out.Findings)
	}
	if len(out.Coverage) != 1 || out.Coverage[0].Kind != "kernel_removal" || out.Coverage[0].Conclusion != "removed" {
		t.Fatalf("proof: %+v", out.Coverage)
	}
	next := Snapshot{Kernel: s.Kernel}
	finish(&next, out, s)
	if next.Findings[0].Status != "removed" || next.Findings[0].LastRemoval.PreviousEvidenceIDs[0] != "original-local-evidence" {
		t.Fatal("lost removal lineage")
	}
	s.PackageDBIdentity = ""
	broken := Snapshot{Kernel: s.Kernel}
	finish(&broken, next, s)
	if broken.Findings[0].Status != "unknown" || !broken.Findings[0].NeedsRevalidation || broken.Findings[0].LastRemoval == nil || broken.Findings[0].LastRemoval.ProofID != next.Findings[0].LastRemoval.ProofID {
		t.Fatalf("missing proof concealed risk: %+v", broken.Findings)
	}
	s.PackageDBIdentity = "restored-generation"
	recovered := Snapshot{Kernel: s.Kernel}
	finish(&recovered, broken, s)
	if recovered.Findings[0].Status != "removed" || recovered.Findings[0].LastRemoval.PreviousEvidenceIDs[0] != "original-local-evidence" {
		t.Fatal("evidence gap lost original risk lineage")
	}
}

func TestKernelRemovedDoesNotHideReinstalledGroup(t *testing.T) {
	f, previous, s := removalFixture()
	out := Snapshot{Findings: []Finding{f}}
	assessKernelRemovals(&out, previous, s)
	active := f
	active.ID = "different-version"
	active.Installed = "0:5.10.134-19.9.al8"
	groups := GroupFindings(append(out.Findings, active), s)
	if len(groups) != 2 || groups[0].Status != "affected" || groups[1].Status != "removed" || groups[1].Priority != 0 || groups[1].Command != "" {
		t.Fatalf("groups: %+v", groups)
	}
}

package vuln

import (
	"context"
	"donghuang/internal/inventory"
	"strings"
	"testing"
	"time"
)

func alinuxFixture() (inventory.Snapshot, []AlinuxAdvisory, Source, map[string]AlinuxOrigin) {
	p := inventory.Package{Name: "NetworkManager", Version: "0:1.0-1.al8", Architecture: "x86_64", Source: "NetworkManager", SourceRPM: "NetworkManager-1.0-1.al8.src.rpm", Vendor: "Alibaba Cloud", Signature: "RSA/SHA256, Key ID 53fe0598cac33616", BuildTime: 100, InstalledSize: 1000}
	s := inventory.Snapshot{OS: map[string]string{"ID": "alinux", "VERSION_ID": "3"}, Packages: []inventory.Package{p}}
	a := AlinuxAdvisory{ID: "ALINUX3-SA-2099:0001", Type: "security", Release: "Alibaba Cloud Linux 3", Severity: "Important", CVEs: []string{"CVE-2099-1234"}, Packages: []AlinuxPackage{{Name: p.Name, Arch: p.Architecture, Epoch: "0", Version: "1.0", Release: "2.al8"}}}
	src := Source{ID: "alinux:updates", URL: alinuxUpdatesBase + "repodata/test-updateinfo.xml.gz", State: "ready", SHA256: strings.Repeat("a", 64), Retrieved: time.Now()}
	origins := map[string]AlinuxOrigin{alinuxPackageKey(p): {PackageSHA256: strings.Repeat("b", 64), SourceHashes: []string{strings.Repeat("c", 64)}, Repositories: []string{"updates"}}}
	return s, []AlinuxAdvisory{a}, src, origins
}

func TestAlinuxPublishedFixVerdictsAndScope(t *testing.T) {
	for _, tt := range []struct{ name, status, reason string }{
		{"old", "affected", "vendor_fix_available"}, {"fixed", "not_affected", "vendor_fix_installed"}, {"between", "unknown", "fix_branch_ambiguous"},
		{"missing_epoch", "unknown", "version_unverified"}, {"module", "unknown", "module_unverified"}, {"advisory_module", "unknown", "module_unverified"},
		{"foreign_vendor", "unknown", "package_provenance_unknown"}, {"foreign_signer", "unknown", "package_provenance_unknown"}, {"no_membership", "unknown", "repository_membership_unknown"},
		{"stale_feed", "unknown", "feed_unavailable"}, {"changed_build", "unknown", "repository_membership_unknown"}, {"conflicting_origin", "unknown", "repository_identity_conflict"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s, rows, src, origins := alinuxFixture()
			p := &s.Packages[0]
			switch tt.name {
			case "fixed":
				rows[0].Packages[0].Release = "1.al8"
			case "between":
				extra := rows[0]
				extra.ID = "second"
				extra.Packages = append([]AlinuxPackage{}, extra.Packages...)
				extra.Packages[0].Release = "1.al8"
				rows = append(rows, extra)
			case "missing_epoch":
				rows[0].Packages[0].Epoch = ""
			case "module":
				p.Module = "NetworkManager:1:123:x86_64"
			case "advisory_module":
				rows[0].Packages[0].Modular = true
			case "foreign_vendor":
				p.Vendor = "other"
			case "foreign_signer":
				p.Signature = "RSA/SHA256, Key ID 0000000000000000"
			case "no_membership":
				origins = nil
			case "stale_feed":
				src.State = "stale"
			case "changed_build":
				p.BuildTime++
			case "conflicting_origin":
				o := origins[alinuxPackageKey(*p)]
				o.Ambiguous = true
				origins[alinuxPackageKey(*p)] = o
			}
			got, coverage, err := Alinux(context.Background(), rows, src, s, origins)
			gap := tt.name == "module" || tt.name == "foreign_vendor" || tt.name == "foreign_signer" || tt.name == "no_membership" || tt.name == "stale_feed" || tt.name == "changed_build" || tt.name == "conflicting_origin"
			if gap {
				found := false
				for _, c := range coverage {
					if c.ReasonCode == tt.reason && c.State == "unchecked" {
						found = true
					}
				}
				if err != nil || len(got) != 0 || !found {
					t.Fatal("unverified component expanded into findings", got, coverage, err)
				}
				return
			}
			if err != nil || len(got) != 1 || got[0].Status != tt.status || got[0].ReasonCode != tt.reason {
				t.Fatal(got, err)
			}
			if got[0].Severity != "high" || strings.Contains(got[0].Command, "apt-get") {
				t.Fatal("wrong distro/severity", got[0])
			}
		})
	}
}

func TestAlinuxArchitectureAndAdvisoryOnlyAreNotInventedCVEs(t *testing.T) {
	s, rows, src, origins := alinuxFixture()
	rows[0].Packages[0].Arch = "i686"
	f, coverage, err := Alinux(context.Background(), rows, src, s, origins)
	if err != nil || len(f) != 0 || len(coverage) == 0 {
		t.Fatal(f, coverage, err)
	}
	rows[0].Packages[0].Arch = "x86_64"
	rows[0].CVEs = nil
	f, _, err = Alinux(context.Background(), rows, src, s, origins)
	if err != nil || len(f) != 1 || f[0].RecordKind != "advisory" || f[0].Vulnerability != rows[0].ID {
		t.Fatal(f, err)
	}
}

func TestAlinuxRunningKernelDoesNotFollowDiskUpgrade(t *testing.T) {
	s, rows, src, origins := alinuxFixture()
	p := s.Packages[0]
	p.Name, p.Source, p.SourceRPM = "kernel", "kernel", "kernel-1.0-1.al8.src.rpm"
	p.Version = "0:1.0-1.al8"
	newer := p
	newer.Version = "0:1.0-2.al8"
	newer.SourceRPM = "kernel-1.0-2.al8.src.rpm"
	s.Packages = []inventory.Package{p, newer}
	s.Kernel = &inventory.Kernel{SubjectKey: "stable-kernel", State: "verified", Package: &p, EvidenceID: "boot-one", DefaultState: "verified", DefaultPackage: &newer}
	rows[0].Packages[0].Name = "kernel"
	origin := AlinuxOrigin{PackageSHA256: strings.Repeat("b", 64), SourceHashes: []string{strings.Repeat("c", 64)}}
	origins = map[string]AlinuxOrigin{alinuxPackageKey(p): origin, alinuxPackageKey(newer): origin}
	get := func() []Finding {
		f, _, err := Alinux(context.Background(), rows, src, s, origins)
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	f := get()
	if len(f) != 3 {
		t.Fatal(f)
	}
	groups := GroupFindings(f, s)
	if len(groups) != 2 {
		t.Fatal("running and disk kernel subjects were merged", groups)
	}
	for _, g := range groups {
		if g.Path == "alinux" && len(g.Packages) != 2 {
			t.Fatal("installed kernel generations lost", g)
		}
	}
	runID := ""
	ids := map[string]bool{}
	for _, v := range f {
		if ids[v.ID] {
			t.Fatal("multiple kernels collided")
		}
		ids[v.ID] = true
		if v.Path == "alinux_kernel" {
			runID = v.ID
			if v.Status != "affected" {
				t.Fatal("disk update fixed running kernel", v)
			}
		}
	}
	s.Kernel.Package = &newer
	s.Kernel.EvidenceID = "boot-two"
	for _, v := range get() {
		if v.Path == "alinux_kernel" && (v.ID != runID || v.Status != "not_affected") {
			t.Fatal("reboot lost subject", v)
		}
		if v.SubjectKind == "installed_package" && v.Installed == p.Version && v.Status != "affected" {
			t.Fatal("old installed kernel disappeared", v)
		}
	}
	s.Kernel.Package = &p
	s.Kernel.EvidenceID = "boot-three"
	for _, v := range get() {
		if v.Path == "alinux_kernel" && (v.ID != runID || v.Status != "affected") {
			t.Fatal("rollback did not reopen risk", v)
		}
	}
}

func TestAlinuxKernelProofRequiresCurrentOwnedRuntimeAndOrigin(t *testing.T) {
	s, rows, src, origins := alinuxFixture()
	p := s.Packages[0]
	p.Name, p.Source, p.SourceRPM = "kernel", "kernel", "kernel-1.0-1.al8.src.rpm"
	s.Packages = []inventory.Package{p}
	s.Status = "ready"
	s.CollectedAt = time.Now().UTC()
	s.CollectionStatus = map[string]string{"kernel": "complete", "packages": "complete", "owners": "complete", "processes": "complete", "listeners": "complete", "os": "complete"}
	s.Kernel = &inventory.Kernel{SubjectKey: "kernel-subject", State: "verified", Package: &p, EvidenceID: "kernel-observation"}
	rows[0].Packages[0].Name = "kernel"
	rows[0].Packages[0].Release = "1.al8"
	origins = map[string]AlinuxOrigin{alinuxPackageKey(p): {PackageSHA256: strings.Repeat("b", 64), SourceHashes: []string{strings.Repeat("c", 64)}}}
	findings, coverage, err := Alinux(context.Background(), rows, src, s, origins)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"none", "kernel_unknown", "origin_missing"} {
		t.Run(bad, func(t *testing.T) {
			current := s
			kernel := *s.Kernel
			current.Kernel = &kernel
			out := Snapshot{Findings: append([]Finding{}, findings...), Coverage: append([]Coverage{}, coverage...), Sources: []Source{src, {ID: "origin", State: "ready", SHA256: strings.Repeat("c", 64)}}}
			if bad == "kernel_unknown" {
				kernel.State = "unknown"
			}
			if bad == "origin_missing" {
				out.Sources = out.Sources[:1]
			}
			finish(&out, Empty(), current)
			found := false
			for _, f := range out.Findings {
				if f.Path != "alinux_kernel" {
					if f.Status == "not_affected" {
						t.Fatal("disk-only package certified runtime", f)
					}
					continue
				}
				found = true
				if (f.Status == "not_affected") != (bad == "none") {
					t.Fatal("wrong kernel proof", bad, f)
				}
			}
			if !found {
				t.Fatal("kernel finding missing")
			}
		})
	}
}

func TestAlinuxInstalledFixIsPendingRebootNotFixed(t *testing.T) {
	s, rows, src, _ := alinuxFixture()
	p := s.Packages[0]
	p.Name, p.Source, p.SourceRPM = "kernel-core", "kernel", "kernel-1.0-1.al8.src.rpm"
	newer := p
	newer.Version = "0:1.0-2.al8"
	newer.SourceRPM = "kernel-1.0-2.al8.src.rpm"
	s.Status = "ready"
	s.Packages = []inventory.Package{p, newer}
	s.Kernel = &inventory.Kernel{SubjectKey: "stable", State: "verified", Package: &p, EvidenceID: "boot", DefaultState: "verified", DefaultPackage: &newer, Images: []inventory.KernelImage{{Release: "1.0-2.al8.x86_64", Package: &newer, BootEntry: true}}}
	rows[0].Packages[0].Name = p.Name
	origin := AlinuxOrigin{PackageSHA256: strings.Repeat("b", 64), SourceHashes: []string{strings.Repeat("c", 64)}}
	origins := map[string]AlinuxOrigin{alinuxPackageKey(p): origin, alinuxPackageKey(newer): origin}
	for _, ready := range []bool{true, false} {
		if !ready {
			s.Kernel.DefaultPackage = &p
		}
		f, _, err := Alinux(context.Background(), rows, src, s, origins)
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, v := range f {
			if v.Path == "alinux_kernel" {
				found = true
				if v.Status != "affected" || v.PendingKernelVersion != newer.Version || v.KernelRestartReady != ready || v.Command != "" {
					t.Fatal("disk update incorrectly cleared running risk or skipped boot check", v)
				}
			}
		}
		if !found {
			t.Fatal("running kernel missing")
		}
	}
}

// A new kernel does not replace the old one, so no upgrade settles the record of
// the old build. What is left is a reboot, then removing it.
func TestAnOldKernelBesideTheFixIsRemovedNotUpgraded(t *testing.T) {
	base, rows, src, _ := alinuxFixture()
	origin := AlinuxOrigin{PackageSHA256: strings.Repeat("b", 64), SourceHashes: []string{strings.Repeat("c", 64)}}
	build := func(name, version string) inventory.Package {
		p := base.Packages[0]
		p.Name, p.Source, p.Version, p.SourceRPM = name, "kernel", version, "kernel-1.0-1.al8.src.rpm"
		return p
	}
	const was, fix = "0:1.0-1.al8", "0:1.0-2.al8"
	rows[0].Packages = nil
	for _, name := range []string{"kernel-core", "kernel-modules", "perf"} {
		rows[0].Packages = append(rows[0].Packages, AlinuxPackage{Name: name, Arch: "x86_64", Epoch: "0", Version: "1.0", Release: "2.al8"})
	}
	pair := []inventory.Package{build("kernel-core", was), build("kernel-core", fix), build("kernel-modules", was), build("kernel-modules", fix)}
	for name, c := range map[string]struct {
		packages      []inventory.Package
		running       inventory.Package
		command, says string
		pending       bool
	}{
		"fix not installed":          {pair[:1], pair[0], "kernel-core", "升级内核并重启主机", false},
		"fix waits for a reboot":     {pair, pair[0], "", "安排整机重启", true},
		"fix runs":                   {pair, pair[1], "", "移除旧内核包", false},
		"fix runs, a tool is behind": {append([]inventory.Package{build("perf", was)}, pair...), pair[1], "perf", "升级到发行版修复版本", false},
	} {
		s := base
		s.Status, s.Packages = "ready", c.packages
		s.Kernel = &inventory.Kernel{SubjectKey: "stable", State: "verified", Package: &c.running, EvidenceID: "boot", DefaultState: "verified", DefaultPackage: &c.running}
		origins := map[string]AlinuxOrigin{}
		for _, p := range c.packages {
			origins[alinuxPackageKey(p)] = origin
		}
		findings, _, err := Alinux(context.Background(), rows, src, s, origins)
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, g := range GroupFindings(findings, s) {
			if g.Path != "alinux" {
				continue
			}
			found = true
			command := ""
			if c.command != "" {
				command = "sudo dnf upgrade --security " + c.command
			}
			if g.Command != command || !strings.Contains(g.NextAction, c.says) || (g.PendingKernelVersion != "") != c.pending {
				t.Errorf("%s: command %q, next %q, pending %q", name, g.Command, g.NextAction, g.PendingKernelVersion)
			}
			if strings.Contains(c.says, "移除") && g.Priority != 40-awaitingDiscount {
				t.Errorf("%s: an old build nobody runs has priority %d", name, g.Priority)
			}
		}
		if !found {
			t.Fatalf("%s: no record of the installed kernel", name)
		}
	}
}

package vuln

import (
	"reflect"
	"testing"
)

func softwareOf(findings ...Finding) []SoftwareWork {
	return GroupSoftware(func(yield func(int, Finding) bool) {
		for i, f := range findings {
			if !yield(i, f) {
				return
			}
		}
	}, NeedsAction, map[string]string{"fpm": "/www/server/php/74/sbin/php-fpm"})
}

func panelPackage(id, name, installed, fixed, severity string, priority int) Finding {
	return Finding{ID: id, Vulnerability: id, Component: name, Ecosystem: "PyPI", Installed: installed, Fixed: fixed, Status: "suspected", Severity: severity, Priority: priority, Path: "osv", AppInstallationID: "app-" + name, AppInstallationPath: "/srv/shop/lib/python3.13/site-packages"}
}

// Ninety rows of one library are one upgrade. The owner sees the environment
// once, with the release that settles everything in it.
func TestOneEnvironmentIsOnePieceOfWork(t *testing.T) {
	got := softwareOf(
		panelPackage("a", "pillow", "12.2.0", "12.3.0", "critical", 60),
		panelPackage("b", "pillow", "12.2.0", "11.9.1 / 12.10.0", "high", 50),
		panelPackage("c", "pillow", "12.2.0", "", "high", 50),
		panelPackage("d", "urllib3", "2.7.0", "2.8.0", "medium", 35),
	)
	if len(got) != 1 {
		t.Fatalf("%d entries for one environment", len(got))
	}
	w := got[0]
	if w.Kind != SoftwareEnvironment || w.Findings != 4 || w.Covers != 3 || w.Severity != "critical" || w.Priority != 60 || w.Paths[0] != "/srv/shop/lib/python3.13/site-packages" {
		t.Fatalf("%+v", w)
	}
	want := []SoftwareItem{
		{Name: "pillow", Installed: "12.2.0", Target: "12.10.0", Covers: 2, Findings: 3, Severity: "critical", priority: 60},
		{Name: "urllib3", Installed: "2.7.0", Target: "2.8.0", Covers: 1, Findings: 1, Severity: "medium", priority: 35},
	}
	if !reflect.DeepEqual(w.Packages, want) {
		t.Fatalf("%+v", w.Packages)
	}
}

// A nested npm package is installed by the same application as its parent.
func TestNestedPackagesBelongToTheirApplication(t *testing.T) {
	outer := panelPackage("a", "ws", "7.0.0", "7.5.10", "high", 50)
	outer.Ecosystem, outer.AppInstallationPath = "npm", "/srv/app/node_modules/ws"
	inner := outer
	inner.ID, inner.AppInstallationPath = "b", "/srv/app/node_modules/engine.io/node_modules/ws"
	other := outer
	other.ID, other.AppInstallationPath = "c", "/srv/other/node_modules/ws"
	got := softwareOf(outer, inner, other)
	if len(got) != 2 || got[0].Findings != 2 || got[0].Paths[0] != "/srv/app" || got[1].Paths[0] != "/srv/other" {
		t.Fatalf("%+v", got)
	}
}

func TestRuntimeWorkNamesTheReleaseThatSettlesIt(t *testing.T) {
	php := func(id, installed, fixed string) Finding {
		return Finding{ID: id, Vulnerability: id, Component: "php", Ecosystem: "upstream", Path: "upstream_runtime", Installed: installed, Fixed: fixed, Status: "suspected", Severity: "high", Priority: 50, RuntimeComponentIDs: []string{"fpm"}}
	}
	for _, tc := range []struct {
		name   string
		rows   []Finding
		target string
		covers int
	}{
		{"highest release of its branch", []Finding{php("a", "8.3.1", "8.3.8"), php("b", "8.3.1", "8.3.20")}, "8.3.20", 2},
		{"one fix is outside the branch", []Finding{php("a", "8.1.1", "8.1.9"), php("b", "8.1.1", "8.2.4 / 8.3.8"), php("c", "8.1.1", "8.2.35 / 8.4.27")}, "8.2.35", 2},
		{"no fix", []Finding{php("a", "7.4.34", "")}, "", 0},
	} {
		got := softwareOf(tc.rows...)
		if len(got) != 1 || got[0].Target != tc.target || got[0].Covers != tc.covers || got[0].Paths[0] != "/www/server/php/74/sbin/php-fpm" {
			t.Fatalf("%s: %+v", tc.name, got)
		}
	}
	two := softwareOf(php("a", "7.4.34 / 8.0.30", "8.2.35"))
	if len(two) != 2 || two[0].Key == two[1].Key {
		t.Fatalf("two installed versions are two updates: %+v", two)
	}
}

// Two versions of one language are two packages, an architecture is not.
func TestAMergedCommandNamesEachPackageOnce(t *testing.T) {
	const dnf = "sudo dnf upgrade --security "
	for _, tc := range [][3]string{
		{"", dnf + "openssl.x86_64", dnf + "openssl.x86_64"},
		{dnf + "kernel kernel-core", dnf + "kernel-core.x86_64", dnf + "kernel kernel-core"},
		{dnf + "python3.noarch", dnf + "python3 python3.11", dnf + "python3 python3.11"},
	} {
		if got := joinCommand(tc[0], tc[1]); got != tc[2] {
			t.Errorf("%q + %q = %q", tc[0], tc[1], got)
		}
	}
}

// The installed kernel and the running one are settled by the same upgrade.
func TestPackageWorkMergesVersionsAndCommands(t *testing.T) {
	kernel := Finding{ID: "a", Vulnerability: "CVE-2099-1", Component: "kernel", Ecosystem: "alinux", Path: "alinux", Installed: "0:5.10.134-20.3.al8", Fixed: "0:5.10.134-20.9.al8", Status: "affected", Severity: "high", Priority: 40, Command: "sudo dnf upgrade --security kernel.x86_64"}
	running := kernel
	running.ID, running.Path, running.Command = "b", "alinux_kernel", ""
	later := kernel
	later.ID, later.Fixed, later.Command = "c", "0:5.10.134-20.10.al8", "sudo dnf upgrade --security kernel kernel-core.x86_64"
	got := softwareOf(kernel, running, later)
	if len(got) != 1 {
		t.Fatalf("%+v", got)
	}
	w := got[0]
	if w.Kind != SoftwarePackage || w.Target != "0:5.10.134-20.10.al8" || w.Covers != 3 || w.Command != "sudo dnf upgrade --security kernel kernel-core.x86_64" || len(w.Versions) != 1 {
		t.Fatalf("%+v", w)
	}
}

func TestAMergedAptCommandStillInstalls(t *testing.T) {
	const apt = "sudo apt-get update && sudo apt-get install --only-upgrade "
	for _, tc := range [][3]string{
		{"", apt + "openssl", apt + "openssl"},
		{apt + "openssl", "", apt + "openssl"},
		{apt + "libssl3 openssl", apt + "openssl", apt + "libssl3 openssl"},
		{apt + "libssl3", apt + "openssl", apt + "libssl3 openssl"},
	} {
		if got := joinCommand(tc[0], tc[1]); got != tc[2] {
			t.Errorf("%q + %q = %q", tc[0], tc[1], got)
		}
	}
}

// One PHP repaired and one not: the repaired one needs nothing, least of all
// the older release that repairs the other.
func TestARepairedRuntimeIsNoWork(t *testing.T) {
	f := Finding{ID: "a", Vulnerability: "CVE-2099-1", Component: "php", Ecosystem: "upstream", Path: "upstream_runtime", Installed: "8.1.29 / 8.2.28", Fixed: "8.1.30 / 8.2.24", Status: "suspected", Severity: "high", Priority: 50, RuntimeMembers: []RuntimeMemberAssessment{
		{ID: "x", Version: "8.1.29", Status: "suspected"}, {ID: "y", Version: "8.2.28", Status: "not_affected"}}}
	got := softwareOf(f)
	if len(got) != 1 || got[0].Versions[0] != "8.1.29" || got[0].Target != "8.1.30" || got[0].Covers != 1 {
		t.Fatalf("%+v", got)
	}
	if keys := SoftwareKeys(f); len(keys) != 1 || keys[0] != got[0].Key {
		t.Fatal(keys)
	}
	// The same version in two places stays while one of them is open.
	f.RuntimeMembers = append(f.RuntimeMembers, RuntimeMemberAssessment{ID: "z", Version: "8.2.28", Status: "suspected"})
	f.Fixed = "8.1.30"
	for _, w := range softwareOf(f) {
		if w.Versions[0] == "8.2.28" && w.Target != "" {
			t.Fatalf("an older version offered as the fix: %+v", w)
		}
	}
}

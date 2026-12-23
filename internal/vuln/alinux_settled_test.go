package vuln

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"donghuang/internal/inventory"
)

// alinuxHost runs one kernel build and has newer kernel tools installed. A
// long-running service may still map the tools' library from before the upgrade.
type alinuxHost struct {
	t        *testing.T
	previous Snapshot
	tools    string // installed version of the kernel tools
	stale    bool   // tuned still maps the version before
	advisory []AlinuxAdvisory
}

const alinuxRunning = "0:5.10.134-19.1.al8"

func newAlinuxHost(t *testing.T) *alinuxHost {
	return &alinuxHost{t: t, previous: Empty(), tools: "0:5.10.134-20.al8", advisory: []AlinuxAdvisory{
		alinuxNotice("CVE-2099-0001", "19.al8", "kernel-core", "python3-perf", "perf"),
		alinuxNotice("CVE-2099-0002", "19.5.al8", "kernel-core", "python3-perf", "perf"),
	}}
}

func alinuxNotice(id, release string, names ...string) AlinuxAdvisory {
	a := AlinuxAdvisory{ID: "ALINUX3-SA-2099:" + id[len(id)-4:], Type: "security", Release: "Alibaba Cloud Linux 3", Severity: "Important"}
	if strings.HasPrefix(id, "CVE-") {
		a.CVEs = []string{id}
	}
	for _, name := range names {
		a.Packages = append(a.Packages, AlinuxPackage{Name: name, Arch: "x86_64", Epoch: "0", Version: "5.10.134", Release: release})
	}
	return a
}

func alinuxPackage(name, version string) inventory.Package {
	return inventory.Package{Name: name, Version: version, Architecture: "x86_64", Source: "kernel", SourceRPM: "kernel-" + strings.TrimPrefix(version, "0:") + ".src.rpm", Vendor: "Alibaba Cloud", Signature: "RSA/SHA256, Key ID 53fe0598cac33616", BuildTime: 100, InstallTime: 200, CodeKind: "elf_only"}
}

func (h *alinuxHost) inventory() inventory.Snapshot {
	now := time.Now().UTC()
	core := alinuxPackage("kernel-core", alinuxRunning)
	p := inventory.Process{PID: 679, StartTicks: "1", Executable: "/usr/libexec/platform-python", Unit: "tuned.service", RuntimeState: "current", ExecutionScope: &inventory.ExecutionScope{ID: "host-scope", Kind: "host", EvidenceID: "scope"}}
	use := inventory.RuntimeUse{ScopeKind: "host", Package: "python3-perf", Architecture: "x86_64", State: "current", ProcessCount: 1, EvidenceID: "use"}
	if h.stale {
		p.RuntimeState, use.State, use.Users = "stale", "stale", []string{"tuned.service"}
	}
	use.Processes = []string{inventory.RuntimeProcessKey(p)}
	complete := map[string]string{}
	for _, scope := range []string{"packages", "owners", "processes", "listeners", "os", "kernel", "runtime_maps", "scope_identity"} {
		complete[scope] = "complete"
	}
	return inventory.Snapshot{Status: "ready", CollectedAt: now, OS: map[string]string{"ID": "alinux", "VERSION_ID": "3"}, CollectionStatus: complete, PackageDBIdentity: "db-" + h.tools,
		Packages:    []inventory.Package{core, alinuxPackage("python3-perf", h.tools), alinuxPackage("perf", h.tools)},
		RuntimeUses: []inventory.RuntimeUse{use}, ProcessInstances: use.Processes,
		ProcessSweep: &inventory.ProcessSweep{Version: 1, State: "complete", StartedAt: now.Add(-time.Second), EndedAt: now, Enumerated: 1, Inspected: 1, HostProcesses: 1, EvidenceID: "sweep"},
		Kernel:       &inventory.Kernel{SubjectKey: "host-a", State: "verified", Package: &core, Release: "5.10.134-19.1.al8.x86_64", Architecture: "x86_64", EvidenceID: "boot"}}
}

func (h *alinuxHost) scan() Snapshot {
	h.t.Helper()
	return h.scanWith(h.inventory())
}

func (h *alinuxHost) scanWith(s inventory.Snapshot) Snapshot {
	h.t.Helper()
	src := Source{ID: "alinux:updates", State: "ready", SHA256: strings.Repeat("a", 64), Retrieved: time.Now()}
	origins := map[string]AlinuxOrigin{}
	for i, p := range s.Packages {
		origins[alinuxPackageKey(p)] = AlinuxOrigin{PackageSHA256: fmt.Sprintf("%064x", i+1), SourceHashes: []string{strings.Repeat("c", 64)}, Repositories: []string{"updates"}}
	}
	previous := h.previous
	lines := newDistroMatch("alinux", src, s, previous.Findings)
	findings, coverage, err := Alinux(context.Background(), h.advisory, src, s, origins, AlinuxMatchOptions{OriginComplete: true, KernelCatalogComplete: true, Lines: lines})
	if err != nil {
		h.t.Fatal(err)
	}
	out := Snapshot{Version: 1, Findings: findings, Coverage: coverage, Sources: []Source{src}, Settled: lines.Settled(), Kernel: s.Kernel}
	previous.Findings = lines.unsettled(previous.Findings)
	finish(&out, previous, s)
	h.previous = out
	return out
}

func alinuxRecord(s Snapshot, id, component, version string) *Finding {
	for i := range s.Findings {
		if f := &s.Findings[i]; f.Path == "alinux" && f.Vulnerability == id && f.Component == component && f.Installed == version {
			return f
		}
	}
	return nil
}

// One service holding one replaced library is one restart, not one task for
// every advisory the kernel source ever received.
func TestAlinuxStaleKernelToolIsOneLine(t *testing.T) {
	h := newAlinuxHost(t)
	h.stale = true
	out := h.scan()
	for _, f := range out.Findings {
		if f.Component != "kernel-core" || f.RuntimeStale {
			t.Fatalf("a settled advisory kept its own record: %+v", f)
		}
	}
	line := lineFor(t, out, "CVE-2099-0002")
	if line == nil || line.Runtime != RuntimeStale || line.StalePackages != 1 || line.PackageCount != 2 || !slices.Equal(line.Restart, []string{"tuned.service"}) {
		t.Fatalf("%+v", line)
	}
	if summary := out.Settled.Summary(); summary.Stale != 1 || !slices.Equal(summary.Restart, []string{"tuned.service"}) {
		t.Fatalf("%+v", summary)
	}
	if f := alinuxRecord(out, "CVE-2099-0002", "kernel-core", alinuxRunning); f == nil || f.Status != "affected" {
		t.Fatalf("the tools' version answered for the running kernel: %+v", f)
	}
}

func TestAlinuxKernelIsSettledOnlyWhenItRuns(t *testing.T) {
	h := newAlinuxHost(t)
	out := h.scan()
	if f := alinuxRecord(out, "CVE-2099-0001", "kernel-core", alinuxRunning); f != nil {
		t.Fatalf("the running build contains the fix: %+v", f)
	}
	next := "0:5.10.134-20.al8"
	waiting := h.inventory()
	waiting.Packages = append(waiting.Packages, alinuxPackage("kernel-core", next))
	out = h.scanWith(waiting)
	if f := alinuxRecord(out, "CVE-2099-0002", "kernel-core", next); f == nil || f.Status == "not_affected" {
		t.Fatalf("a kernel nobody booted was settled: %+v", f)
	}
	unknown := h.inventory()
	unknown.Kernel.State = "unknown"
	h.previous = Empty()
	if f := alinuxRecord(h.scanWith(unknown), "CVE-2099-0001", "kernel-core", alinuxRunning); f == nil {
		t.Fatal("a kernel of unknown state was settled")
	}
}

func TestAlinuxReplacedToolBuildLeavesTheList(t *testing.T) {
	h := newAlinuxHost(t)
	h.tools = alinuxRunning
	if f := alinuxRecord(h.scan(), "CVE-2099-0002", "python3-perf", alinuxRunning); f == nil || f.Status != "affected" {
		t.Fatalf("%+v", f)
	}
	h.tools, h.stale = "0:5.10.134-20.al8", true
	if f := alinuxRecord(h.scan(), "CVE-2099-0002", "python3-perf", alinuxRunning); f == nil || f.Status != "unknown" || !NeedsAction(*f) {
		t.Fatalf("an upgrade without a restart closed the problem: %+v", f)
	}
	h.stale = false
	out := h.scan()
	for _, name := range []string{"python3-perf", "perf"} {
		if f := alinuxRecord(out, "CVE-2099-0002", name, alinuxRunning); f == nil || f.Status != "removed" || f.LastRemoval == nil || NeedsAction(*f) || !strings.Contains(f.Reason, "旧版本") {
			t.Fatalf("%s: %+v", name, f)
		}
	}
	if f := alinuxRecord(out, "CVE-2099-0002", "kernel-core", alinuxRunning); f == nil || f.Status != "affected" {
		t.Fatalf("a receipt for the tools reached the running kernel: %+v", f)
	}
	for i := range h.previous.Findings {
		if r := h.previous.Findings[i].LastRemoval; r != nil {
			r.CollectedAt = r.CollectedAt.Add(-removalHistory - time.Hour)
		}
	}
	if f := alinuxRecord(h.scan(), "CVE-2099-0002", "perf", alinuxRunning); f != nil {
		t.Fatalf("an old receipt stayed: %+v", f)
	}
}

// The scan before this rule left a record for each pair. They must not come
// back as problems whose evidence went missing.
func TestAlinuxRecordsOfEarlierVersionsJoinTheLine(t *testing.T) {
	h := newAlinuxHost(t)
	s := h.inventory()
	for _, reason := range []string{"coverage_incomplete", "runtime_stale"} {
		f := Finding{ID: packageFindingID(s.Packages[1], "CVE-2099-0001", "alinux"), Vulnerability: "CVE-2099-0001", Component: "python3-perf", Architecture: "x86_64", SourcePackage: "kernel", Installed: h.tools, Path: "alinux", Ecosystem: "alinux", Status: "unknown", ReasonCode: reason, RuntimeStale: reason == "runtime_stale"}
		h.previous = Snapshot{Findings: []Finding{f}}
		if kept := alinuxRecord(h.scan(), "CVE-2099-0001", "python3-perf", h.tools); kept != nil {
			t.Fatalf("%s: %+v", reason, kept)
		}
	}
}

func TestAlinuxBudgetCountsOnlyRecords(t *testing.T) {
	h := newAlinuxHost(t)
	h.advisory = nil
	for i := 0; i < 26000; i++ {
		h.advisory = append(h.advisory, alinuxNotice("CVE-2099-"+strconv.Itoa(10000+i), "19.al8", "python3-perf", "perf"))
	}
	if out := h.scan(); len(out.Findings) != 0 || out.Settled.Summary().Advisories != 26000 {
		t.Fatal(len(out.Findings), out.Settled.Summary())
	}
}

func TestAlinuxAdvisoryNumberIsFoundOnItsLine(t *testing.T) {
	h := newAlinuxHost(t)
	h.advisory = []AlinuxAdvisory{alinuxNotice("notice-0007", "19.al8", "perf")}
	out := h.scan()
	if items, complete := out.Settled.Search("alinux3-sa-2099:0007"); len(items) != 1 || !complete {
		t.Fatal(items, complete, out.Settled.Items)
	}
	if items, _ := out.Settled.Search("ALINUX3-SA-2099:0008"); len(items) != 0 {
		t.Fatal(items)
	}
}

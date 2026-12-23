package inventory

import (
	"fmt"
	"strings"
	"testing"
)

func staleFixture() (Process, Process, map[string][]Package) {
	host := &ExecutionScope{ID: "host", Kind: "host", EvidenceID: "scope"}
	bus := Process{PID: 7, StartTicks: "10", Executable: "/usr/bin/dbus-daemon", Unit: "dbus.service", ExecutionScope: host, MapsState: "complete", RuntimeState: "stale", mappings: []runtimeMapping{
		{Path: "/usr/lib/libexpat.so.1", Deleted: true, HostStale: true},
		{Path: "/usr/lib/libsystemd.so.0", HostMatch: true},
	}}
	init := Process{PID: 1, StartTicks: "1", Executable: "/usr/lib/systemd/systemd", ExecutionScope: host, MapsState: "complete", RuntimeState: "current", mappings: []runtimeMapping{{Path: "/usr/lib/libsystemd.so.0", HostMatch: true}}}
	owners := map[string][]Package{
		"/usr/lib/libexpat.so.1":   {{Name: "libexpat1", Version: "2.5.0-1+deb12u2", Architecture: "amd64"}},
		"/usr/lib/libsystemd.so.0": {{Name: "libsystemd0", Version: "252.39-1", Architecture: "amd64"}},
	}
	return bus, init, owners
}

func staleSnapshot(owners map[string][]Package, processes ...Process) Snapshot {
	rows := []collectedProcess{}
	for _, p := range processes {
		rows = append(rows, collectedProcess{Process: p})
	}
	return Snapshot{RuntimeUses: runtimeUses(rows, owners), Assets: []Asset{{ID: "socket", Processes: processes}}}
}

func TestOneReplacedLibraryMakesOnePackageStale(t *testing.T) {
	bus, init, owners := staleFixture()
	got := NewPackageStaleness(staleSnapshot(owners, bus, init))
	if !got.Package("libexpat1", "amd64") || got.Package("libsystemd0", "amd64") || got.Package("libexpat1", "i386") {
		t.Fatalf("%+v", got)
	}
	if got.Unowned(bus) || got.Unowned(init) {
		t.Fatal("a replaced file with a known owner put every package of the service in doubt")
	}
	if names := got.Users("libexpat1", "amd64"); len(names) != 1 || names[0] != "dbus.service" {
		t.Fatal(names)
	}
}

func TestUnknownOwnerKeepsTheWholeServiceInDoubt(t *testing.T) {
	bus, init, owners := staleFixture()
	bus.mappings = append(bus.mappings, runtimeMapping{Path: "/opt/plugin.so", Deleted: true, HostStale: true})
	if got := NewPackageStaleness(staleSnapshot(owners, bus, init)); !got.Unowned(bus) {
		t.Fatal("an unowned replaced file was attributed to another package")
	}
	bus, _, owners = staleFixture()
	if got := NewPackageStaleness(Snapshot{}); !got.Unowned(bus) {
		t.Fatal("no survey at all counted as an attribution")
	}
	bus.Executable += " (deleted)"
	if got := NewPackageStaleness(staleSnapshot(owners, bus)); !got.Unowned(bus) {
		t.Fatal("a replaced executable without an owner was ignored")
	}
}

func TestLongProcessListsStayConservative(t *testing.T) {
	bus, _, owners := staleFixture()
	pool := []Process{}
	for i := 0; i < 70; i++ {
		p := bus
		p.PID = 100 + i
		pool = append(pool, p)
	}
	got := NewPackageStaleness(staleSnapshot(owners, pool...))
	for _, p := range pool {
		if got.Unowned(p) {
			t.Fatal("a worker past the list limit lost its attribution")
		}
	}
	for i := range pool {
		pool[i].mappings = append([]runtimeMapping{{Path: "/opt/plugin.so", Deleted: true}}, pool[i].mappings...)
	}
	got = NewPackageStaleness(staleSnapshot(owners, pool...))
	for _, p := range pool {
		if !got.Unowned(p) {
			t.Fatal("a worker past the list limit counted as attributed")
		}
	}
}

// Per-package staleness must not turn an unchecked file of the same process
// into proof for the package that file belongs to.
func TestUncheckedFileOfAStaleProcessBlocksProof(t *testing.T) {
	bus, _, owners := staleFixture()
	bus.mappings = append(bus.mappings, runtimeMapping{Path: "/usr/lib/libz.so.1", Unverified: true})
	for _, use := range runtimeUses([]collectedProcess{{Process: bus}}, owners) {
		if use.State == "unknown" && use.Package == "" {
			return
		}
	}
	t.Fatal("the unchecked file left no trace")
}

func TestPHPWorkerWithManyLibrariesIsReadCompletely(t *testing.T) {
	var b strings.Builder
	for i := 0; i < 400; i++ {
		fmt.Fprintf(&b, "%x-%x r-xp 00000000 08:01 %d                 /usr/lib/x86_64-linux-gnu/lib%d.so.1\n", 0x1000+i*0x1000, 0x2000+i*0x1000, 100+i, i)
	}
	m, truncated, err := parseRuntimeMappings([]byte(b.String()), processMappingLimit)
	if err != nil || truncated || len(m) != 400 {
		t.Fatal(len(m), truncated, err)
	}
}

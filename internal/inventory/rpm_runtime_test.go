package inventory

import (
	"encoding/binary"
	"testing"
	"time"
)

func TestRPMRuntimeClassifiesCodeConservatively(t *testing.T) {
	for _, tc := range []struct{ files, want string }{
		{"2\t0\t33188\n0\t2\t33188\n0\t128\t33188\n", "elf_only"},
		{"2\t0\t33188\n0\t0\t33188\n", "mixed"},
		{"0\t0\t33261\n", "mixed"},
		{"0\t1\t33188\n", "mixed"},
		{"", "unknown"},
		{"(none)\t0\t33188\n", "unknown"},
	} {
		m, err := parseRPMRuntimeMetadata("example\t0:1-1.al8\tx86_64\t1700000000\n" + tc.files + "\x1e")
		if err != nil || m["example\x000:1-1.al8\x00x86_64"].CodeKind != tc.want {
			t.Fatal(tc, m, err)
		}
	}
	if _, err := parseRPMRuntimeMetadata("example\t0:1-1.al8\tx86_64\tbad\n\x1e"); err == nil {
		t.Fatal("invalid installation time accepted")
	}
}

func TestRuntimeClockUsesAuxvInsteadOfAssuming100Hz(t *testing.T) {
	for _, width := range []int{4, 8} {
		b := make([]byte, 4*width)
		if width == 4 {
			binary.NativeEndian.PutUint32(b, 17)
			binary.NativeEndian.PutUint32(b[width:], 250)
		} else {
			binary.NativeEndian.PutUint64(b, 17)
			binary.NativeEndian.PutUint64(b[width:], 250)
		}
		if got := parseClockTickRate(b, width); got != 250 {
			t.Fatal(got, width)
		}
		if got := parseClockTickRate(b[:len(b)-1], width); got != 0 {
			t.Fatal("truncation accepted", got)
		}
	}
	c := ProcessClock{BootUnix: 1000, TickHz: 250, Verified: true}
	if processStartUnix(c, "500") != 1002 {
		t.Fatal("wrong clock conversion")
	}
}

func TestMixedRPMPackageCannotBeFixedWhileEarlierHostProcessesSurvive(t *testing.T) {
	now := time.Now()
	s := Snapshot{OS: map[string]string{"ID": "alinux"}, PackageDBIdentity: "db", Packages: []Package{{Name: "script-package", Architecture: "x86_64", CodeKind: "mixed", InstallTime: 2000}}, CollectionStatus: map[string]string{"runtime_maps": "complete", "scope_identity": "complete"}, ProcessSweep: &ProcessSweep{Version: 1, StartedAt: now, EndedAt: now, EvidenceID: "sweep", State: "complete", Enumerated: 1, Inspected: 1, HostProcesses: 1, OldestHostStart: 1000, Clock: ProcessClock{Verified: true}}}
	if PackageRuntimeComplete(s, "script-package", "x86_64") {
		t.Fatal("earlier interpreter ignored")
	}
	s.ProcessSweep.OldestHostStart = 2005
	if PackageRuntimeComplete(s, "script-package", "x86_64") {
		t.Fatal("clock tolerance accepted")
	}
	s.ProcessSweep.OldestHostStart = 2010
	if !PackageRuntimeComplete(s, "script-package", "x86_64") {
		t.Fatal("later process set rejected")
	}
	s.ProcessSweep.Clock.Verified = false
	if PackageRuntimeComplete(s, "script-package", "x86_64") {
		t.Fatal("missing clock proof accepted")
	}
	s.Packages[0].CodeKind = "elf_only"
	if !PackageRuntimeComplete(s, "script-package", "x86_64") {
		t.Fatal("ELF proof incorrectly required wall clock")
	}
}

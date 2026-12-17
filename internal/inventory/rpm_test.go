package inventory

import (
	"context"
	"os"
	"runtime"
	"testing"
)

func TestRPMPackagesPreserveEpochAndSourceName(t *testing.T) {
	rows := "libgcc\t0:10.2.1-3.8.al8\tx86_64\tgcc-10.2.1-3.8.al8.src.rpm\n" +
		"python3-libs\t1:3.6.8-1.al8\tx86_64\tpython3-3.6.8-1.al8.src.rpm\n" +
		"standalone\t0:1.0-2\tnoarch\t(none)\n" +
		"not owned by any package\n"
	p := parseRPMPackages(rows + rows)
	if len(p) != 3 || p[0].Source != "gcc" || p[1].Source != "python3" || p[1].Version != "1:3.6.8-1.al8" || p[2].Source != "standalone" {
		t.Fatalf("unexpected RPM metadata: %+v", p)
	}
}

func TestRPMPackagesPreserveSourceHintsAndModule(t *testing.T) {
	rows := parseRPMPackages("php\t0:7.4.33-1.module+al8.6.0+1+abcd\tx86_64\tphp-7.4.33-1.module+al8.6.0+1+abcd.src.rpm\tAlibaba Cloud\tRSA/SHA256, Key ID 53fe0598cac33616\tphp:7.4:123:x86_64\n")
	if len(rows) != 1 || rows[0].Vendor != "Alibaba Cloud" || rows[0].Signature == "" || rows[0].Module == "" || rows[0].Source != "php" {
		t.Fatalf("source hints lost: %+v", rows)
	}
	legacy := parseRPMPackages("php\t0:7.4.33-1.al8\tx86_64\tphp-7.4.33-1.al8.src.rpm\n")
	if len(legacy) != 1 || legacy[0].Vendor != "" || legacy[0].Signature != "" {
		t.Fatal("legacy row invented provenance")
	}
}

func TestNativeRPMInventory(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("native Linux RPM database required")
	}
	if _, err := os.Stat("/usr/bin/rpm"); err != nil {
		t.Skip("RPM not installed")
	}
	if _, err := os.Stat("/var/lib/dpkg/status"); err == nil {
		t.Skip("this host uses dpkg; an installed rpm utility is not a native RPM database")
	}
	packages, owners, err := rpmInventory(context.Background(), "/", map[string]bool{"/usr/bin/rpm": true})
	if err != nil || len(packages) == 0 || len(owners["/usr/bin/rpm"]) == 0 || owners["/usr/bin/rpm"][0].Name != "rpm" {
		t.Fatalf("native RPM collection failed: packages=%d owners=%v error=%v", len(packages), owners, err)
	}
}

func TestRPMFixtureDoesNotQueryHostDatabase(t *testing.T) {
	p, owners, err := rpmInventory(context.Background(), t.TempDir(), map[string]bool{"/usr/bin/sshd": true})
	if err == nil || len(p) != 0 || len(owners) != 0 {
		t.Fatal("a fixture must never query the real host RPM database")
	}
}

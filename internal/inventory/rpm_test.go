package inventory

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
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

// fakeRPM answers like rpm -qf: a line per owner in argument order, a line for
// an unowned file, nothing on stdout for a missing one, and the number of
// files without an owner as the exit code.
type fakeRPM struct {
	owners map[string][]string
	calls  int
}

func (f *fakeRPM) run(_ context.Context, args ...string) (string, int, error) {
	f.calls++
	var out strings.Builder
	failed := 0
	for _, path := range args[4:] {
		names, exists := f.owners[path]
		if len(names) == 0 {
			failed++
			if exists {
				fmt.Fprintf(&out, "file %s is not owned by any package\n", path)
			}
			continue
		}
		for _, name := range names {
			fmt.Fprintf(&out, "%s\t0:1.0-1\tx86_64\t%s-1.0-1.src.rpm\t(none)\t(none)\t(none)\t1700000000\t10\n", name, name)
		}
	}
	if failed > 0 {
		return out.String(), failed, errors.New("exit status")
	}
	return out.String(), 0, nil
}

func ownerNames(owners map[string][]Package) map[string]string {
	out := map[string]string{}
	for path, packages := range owners {
		names := []string{}
		for _, p := range packages {
			names = append(names, p.Name)
		}
		out[path] = strings.Join(names, ",")
	}
	return out
}

func TestRPMFileOwnersInOneQuery(t *testing.T) {
	rpm := &fakeRPM{owners: map[string][]string{"/a": {"alpha"}, "/b": {}, "/c": {"gamma"}, "/d": {}}}
	owners := map[string][]Package{}
	err := rpmFileOwners(context.Background(), []string{"/a", "/b", "/c", "/d"}, rpm.run, owners)
	want := map[string]string{"/a": "alpha", "/b": "", "/c": "gamma", "/d": ""}
	if err != nil || rpm.calls != 1 || !reflect.DeepEqual(ownerNames(owners), want) {
		t.Fatalf("calls=%d owners=%v err=%v", rpm.calls, ownerNames(owners), err)
	}
}

// /b has two owners and /c is gone: as many lines as paths, but shifted.
func TestRPMFileOwnersAreNeverShifted(t *testing.T) {
	rpm := &fakeRPM{owners: map[string][]string{"/a": {"alpha"}, "/b": {"beta", "beta-compat"}, "/d": {"delta"}}}
	owners := map[string][]Package{}
	err := rpmFileOwners(context.Background(), []string{"/a", "/b", "/c", "/d"}, rpm.run, owners)
	want := map[string]string{"/a": "alpha", "/b": "beta,beta-compat", "/d": "delta"}
	if err == nil || !reflect.DeepEqual(ownerNames(owners), want) {
		t.Fatalf("owners=%v err=%v", ownerNames(owners), err)
	}
}

func TestRPMFileOwnersStopWithTheScan(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	calls, owners := 0, map[string][]Package{}
	err := rpmFileOwners(ctx, []string{"/a", "/b", "/c", "/d"}, func(context.Context, ...string) (string, int, error) {
		calls++
		cancel()
		return "", -1, errors.New("signal: killed")
	}, owners)
	if !errors.Is(err, context.Canceled) || calls != 1 || len(owners) != 0 {
		t.Fatalf("calls=%d owners=%v err=%v", calls, owners, err)
	}
}

// The order of the answers and the meaning of the exit code are rpm's, not ours.
func TestNativeRPMBatchEqualsSingleQueries(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("native Linux RPM database required")
	}
	if _, err := os.Stat("/usr/bin/rpm"); err != nil {
		t.Skip("RPM not installed")
	}
	if _, err := os.Stat("/var/lib/dpkg/status"); err == nil {
		t.Skip("this host uses dpkg; an installed rpm utility is not a native RPM database")
	}
	paths := []string{}
	for _, pattern := range []string{"/usr/bin/*", "/usr/lib64/*.so*", "/usr/share/licenses/*"} {
		found, err := filepath.Glob(pattern)
		if err != nil {
			t.Fatal(err)
		}
		paths = append(paths, found[:min(len(found), 60)]...)
	}
	for n := 0; n < 5; n++ {
		path := filepath.Join(t.TempDir(), "unowned file")
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		at := n * len(paths) / 5
		paths = append(paths[:at:at], append([]string{path}, paths[at:]...)...)
	}
	single := map[string][]Package{}
	for _, path := range paths {
		found, err := rpmQuery(context.Background(), "-qf", "--qf", rpmFormat, "--", path)
		if err != nil {
			t.Fatal(path, err)
		}
		single[path] = found
	}
	calls, batch := 0, map[string][]Package{}
	count := func(ctx context.Context, args ...string) (string, int, error) { calls++; return rpmRun(ctx, args...) }
	if err := rpmFileOwners(context.Background(), paths, count, batch); err != nil || !reflect.DeepEqual(single, batch) {
		t.Fatalf("batch differs from single queries: %d of %d, %v", len(batch), len(single), err)
	}
	t.Logf("paths=%d rpm processes=%d", len(paths), calls)
	missing := append([]string{"/nonexistent/donghuang"}, paths[:3]...)
	batch = map[string][]Package{}
	if err := rpmFileOwners(context.Background(), missing, rpmRun, batch); err == nil || len(batch) != 3 {
		t.Fatalf("a missing file must stay unanswered: %v %v", ownerNames(batch), err)
	}
}

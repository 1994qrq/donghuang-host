package inventory

import (
	"context"
	"os"
	"strings"
	"testing"
)

func TestNativeAlinuxRPMColdAndWarmEvidence(t *testing.T) {
	if os.Getenv("DONGHUANG_TEST_ALINUX_NATIVE") != "1" {
		t.Skip("explicit isolated Alinux lab required")
	}
	b, err := os.ReadFile("/etc/os-release")
	if err != nil || !strings.Contains(string(b), `ID="alinux"`) {
		t.Fatal("not an Alinux lab")
	}
	b, err = os.ReadFile("/proc/sys/kernel/osrelease")
	if err != nil {
		t.Fatal(err)
	}
	image := "/boot/vmlinuz-" + strings.TrimSpace(string(b))
	files := map[string]bool{"/usr/bin/rpm": true, image: true}
	count := 0
	for n := 0; n < 2; n++ {
		cache := &scanCache{}
		pkgs, owners, err := rpmInventoryCached(context.Background(), "/", files, cache)
		if err != nil || len(pkgs) < 100 || len(owners[image]) == 0 || cache.rpmKey == "" || cache.rpmAt.IsZero() {
			t.Fatalf("cold=%d packages=%d owners=%v err=%v", n, len(pkgs), owners[image], err)
		}
		if count != 0 && count != len(pkgs) {
			t.Fatal("cold inventories differ")
		}
		count = len(pkgs)
		at := cache.rpmAt
		warm, warmOwners, err := rpmInventoryCached(context.Background(), "/", files, cache)
		if err != nil || len(warm) != len(pkgs) || !cache.rpmAt.Equal(at) || len(warmOwners[image]) != len(owners[image]) {
			t.Fatalf("warm evidence changed: %d %v", len(warm), err)
		}
		t.Logf("native cold=%d packages=%d running_image_owners=%d warm_reused=true", n, len(pkgs), len(owners[image]))
	}
}

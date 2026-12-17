package inventory

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func kernelFixture(t *testing.T) (string, *os.Root, map[string][]Package) {
	t.Helper()
	dir := t.TempDir()
	files := map[string]string{
		"etc/machine-id":                           "12345678123456781234567812345678",
		"proc/sys/kernel/random/boot_id":           "12345678-1234-5678-1234-567812345678",
		"proc/sys/kernel/osrelease":                "5.10.134-18.al8.x86_64",
		"boot/vmlinuz-5.10.134-18.al8.x86_64":      "fixture image",
		"boot/grub2/grubenv":                       "# GRUB Environment Block\nsaved_entry=fixture-current\n",
		"boot/grub2/grub.cfg":                      "set default=\"${saved_entry}\"\nblscfg\n",
		"boot/loader/entries/fixture-current.conf": "linux /boot/vmlinuz-5.10.134-18.al8.x86_64\n",
	}
	for _, name := range []string{"sys/kernel", "lib/modules/5.10.134-18.al8.x86_64"} {
		if err := os.MkdirAll(filepath.Join(dir, filepath.FromSlash(name)), 0700); err != nil {
			t.Fatal(err)
		}
	}
	for name, value := range files {
		path := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	owners := map[string][]Package{"/boot/vmlinuz-5.10.134-18.al8.x86_64": {{Name: "kernel", Version: "7:5.10.134-18.al8", Architecture: "x86_64", Source: "kernel"}}}
	return dir, root, owners
}

func TestKernelIdentityPreservesRPMEpochAndSurvivesReboot(t *testing.T) {
	dir, root, owners := kernelFixture(t)
	k := beginKernelCollection(context.Background(), root, false)
	if k.Architecture != "" {
		t.Fatal("fixture must not query host architecture")
	}
	k.Architecture = "x86_64"
	k.DefaultRelease = k.Release
	finishKernelCollection(root, k, owners)
	if k.State != "verified" || k.Package == nil || k.Package.Version != "7:5.10.134-18.al8" || k.DefaultState != "verified" {
		t.Fatalf("bad owned kernel: %+v", k)
	}
	before := k.SubjectKey
	if err := os.WriteFile(filepath.Join(dir, "proc/sys/kernel/random/boot_id"), []byte("12345678-1234-5678-1234-567812345679"), 0600); err != nil {
		t.Fatal(err)
	}
	finishKernelCollection(root, k, owners)
	if k.State != "unknown" || k.Package != nil {
		t.Fatal("boot transition must invalidate in-flight evidence")
	}
	next := beginKernelCollection(context.Background(), root, false)
	if before == "" || next.SubjectKey != before {
		t.Fatal("reboot changed stable subject")
	}
}

func TestKernelRequiresExactImageOwnership(t *testing.T) {
	for _, test := range []string{"unowned", "architecture", "version", "missing_image", "ambiguous", "not_kernel"} {
		t.Run(test, func(t *testing.T) {
			dir, root, owners := kernelFixture(t)
			path := "/boot/vmlinuz-5.10.134-18.al8.x86_64"
			p := owners[path][0]
			switch test {
			case "unowned":
				delete(owners, path)
			case "architecture":
				p.Architecture = "aarch64"
				owners[path] = []Package{p}
			case "version":
				p.Version = "0:5.10.134-19.al8"
				owners[path] = []Package{p}
			case "missing_image":
				if err := os.Remove(filepath.Join(dir, filepath.FromSlash(path[1:]))); err != nil {
					t.Fatal(err)
				}
			case "ambiguous":
				owners[path] = append(owners[path], p)
			case "not_kernel":
				p.Name = "third-party"
				owners[path] = []Package{p}
			}
			k := beginKernelCollection(context.Background(), root, false)
			k.Architecture = "x86_64"
			finishKernelCollection(root, k, owners)
			if k.State != "unknown" || k.Package != nil {
				t.Fatalf("unverified identity accepted: %+v", k)
			}
		})
	}
}

func TestKernelLivepatchDoesNotChangeVersionOrGrantFix(t *testing.T) {
	dir, root, owners := kernelFixture(t)
	if err := os.MkdirAll(filepath.Join(dir, "sys/kernel/livepatch/sample"), 0700); err != nil {
		t.Fatal(err)
	}
	k := beginKernelCollection(context.Background(), root, false)
	k.Architecture = "x86_64"
	finishKernelCollection(root, k, owners)
	if k.Livepatch != "present_unverified" || k.Package == nil || k.Package.Version != "7:5.10.134-18.al8" {
		t.Fatalf("unexpected livepatch evidence: %+v", k)
	}
}

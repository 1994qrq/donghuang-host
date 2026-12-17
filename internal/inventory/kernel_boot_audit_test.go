package inventory

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func bootAuditFixture(t *testing.T) (string, *os.Root, map[string][]Package) {
	t.Helper()
	dir, root, owners := kernelFixture(t)
	files := map[string]string{
		"etc/fstab":           "/dev/sda1 / ext4 defaults 0 1\n",
		"dev/sda1":            "test block identity",
		"proc/self/mountinfo": "1 0 8:1 / / rw - ext4 /dev/sda1 rw\n",
		"boot/grub2/grub.cfg": "set default=\"${saved_entry}\"\nset tuned_initrd=\"\"\nblscfg\n",
		"boot/initramfs-5.10.134-18.al8.x86_64.img": "fixture initrd",
		"boot/loader/entries/fixture-current.conf":  "linux /boot/vmlinuz-5.10.134-18.al8.x86_64\nversion 5.10.134-18.al8.x86_64\ninitrd /boot/initramfs-5.10.134-18.al8.x86_64.img $tuned_initrd\noptions $kernelopts\n",
	}
	for name, value := range files {
		writeBootTest(t, dir, name, value)
	}
	return dir, root, owners
}

func writeBootTest(t *testing.T, dir, name, value string) {
	t.Helper()
	p := filepath.Join(dir, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(value), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestKernelBootAuditVersionReferencesAndBoundaries(t *testing.T) {
	for _, name := range []string{"complete", "initrd_only", "bls_version_only", "missing_mount", "different_mount", "custom_config", "custom_include", "other_disk", "relative_include", "efi_runtime", "dynamic_initrd", "missing_initrd", "unknown_bls", "unreadable_mounts", "unified_image", "over_budget"} {
		t.Run(name, func(t *testing.T) {
			dir, root, _ := bootAuditFixture(t)
			old := "5.10.134-17.al8.x86_64"
			switch name {
			case "initrd_only":
				writeBootTest(t, dir, "boot/initramfs-"+old+"kdump.img", "leftover harmless fixture")
			case "bls_version_only":
				writeBootTest(t, dir, "boot/loader/entries/reference.conf", "linux /boot/vmlinuz-5.10.134-18.al8.x86_64\nversion "+old+"\n")
			case "missing_mount":
				writeBootTest(t, dir, "etc/fstab", "/dev/sda1 / ext4 defaults 0 1\n/dev/sda2 /boot ext4 defaults 0 2\n")
			case "different_mount":
				writeBootTest(t, dir, "dev/sda2", "other")
				writeBootTest(t, dir, "proc/self/mountinfo", "1 0 8:2 / / rw - ext4 /dev/sda2 rw\n")
			case "custom_config":
				writeBootTest(t, dir, "boot/grub2/custom.cfg", "menuentry old {\n linux /other/image\n}\n")
			case "custom_include":
				writeBootTest(t, dir, "boot/grub2/grub.cfg", "set default=\"${saved_entry}\"\nblscfg\nsource /opt/private.cfg\n")
			case "other_disk":
				writeBootTest(t, dir, "boot/grub2/grub.cfg", "set default=\"${saved_entry}\"\nset root='hd1,gpt2'\nblscfg\n")
			case "relative_include":
				writeBootTest(t, dir, "boot/grub2/grub.cfg", "set default=\"${saved_entry}\"\nblscfg\nsource user.cfg\n")
			case "efi_runtime":
				if err := os.MkdirAll(filepath.Join(dir, "sys/firmware/efi"), 0700); err != nil {
					t.Fatal(err)
				}
			case "dynamic_initrd":
				writeBootTest(t, dir, "boot/loader/entries/reference.conf", "linux /boot/vmlinuz-5.10.134-18.al8.x86_64\ninitrd $private_image\n")
			case "missing_initrd":
				if err := os.Remove(filepath.Join(dir, "boot/initramfs-5.10.134-18.al8.x86_64.img")); err != nil {
					t.Fatal(err)
				}
			case "unknown_bls":
				writeBootTest(t, dir, "boot/loader/entries/reference.conf", "efi /EFI/Linux/other.efi\n")
			case "unreadable_mounts":
				writeBootTest(t, dir, "proc/self/mountinfo", "bad mountinfo")
			case "unified_image":
				writeBootTest(t, dir, "boot/efi/EFI/Linux/unversioned.efi", "fixture")
			case "over_budget":
				writeBootTest(t, dir, "boot/grub2/custom.cfg", strings.Repeat("#", (1<<20)+1))
			}
			a := collectKernelBootAudit(root)
			wantComplete := name == "complete" || name == "initrd_only" || name == "bls_version_only"
			if (a.State == "complete") != wantComplete || a.EvidenceID == "" {
				t.Fatalf("audit: %+v", a)
			}
			residual := KernelReleaseResiduals(&Kernel{BootAudit: a}, old)
			if (len(residual) > 0) != (name == "initrd_only" || name == "bls_version_only") {
				t.Fatalf("residuals: %v", residual)
			}
		})
	}
}

func TestKernelBootAuditChangesInvalidateRemovalOnly(t *testing.T) {
	dir, root, owners := bootAuditFixture(t)
	k := beginKernelCollection(context.Background(), root, false)
	k.Architecture = "x86_64"
	writeBootTest(t, dir, "boot/initramfs-5.10.134-17.al8.x86_64.img", "arrived during collection")
	finishKernelCollection(root, k, owners)
	if k.State != "verified" || k.BootAudit.State != "unknown" || !strings.Contains(k.BootAudit.Detail, "采集期间") {
		t.Fatalf("transition: %+v", k)
	}
}

func TestKernelBootAuditNormalOptionalIncludes(t *testing.T) {
	dir, root, _ := bootAuditFixture(t)
	writeBootTest(t, dir, "boot/grub2/grub.cfg", "set default=\"${saved_entry}\"\nset tuned_initrd=\"\"\nblscfg\nfunction savedefault {\nsaved_entry=\"${chosen}\"\n}\nif [ -f ${prefix}/user.cfg ]; then\nsource ${prefix}/user.cfg\nfi\nsource $prefix/custom.cfg;\n")
	writeBootTest(t, dir, "boot/grub2/user.cfg", "GRUB2_PASSWORD=grub.pbkdf2.fixture\n")
	a := collectKernelBootAudit(root)
	if a.State != "complete" {
		t.Fatalf("optional includes: %+v", a)
	}
}

func TestKernelBootAuditProtectSystemVersusHiddenSubtree(t *testing.T) {
	for _, name := range []string{"/usr", "/different"} {
		t.Run(name, func(t *testing.T) {
			dir, root, _ := bootAuditFixture(t)
			writeBootTest(t, dir, "proc/self/mountinfo", "1 0 8:1 / / rw - ext4 /dev/sda1 rw\n2 1 8:1 "+name+" /usr ro - ext4 /dev/sda1 ro\n")
			a := collectKernelBootAudit(root)
			if (a.State == "complete") != (name == "/usr") {
				t.Fatalf("mount scope: %+v", a)
			}
		})
	}
}

func TestKernelBootAuditDoesNotCertifyUnownedRenamedImage(t *testing.T) {
	dir, root, owners := bootAuditFixture(t)
	writeBootTest(t, dir, "boot/vmlinuz-renamed-copy", "unknown harmless image fixture")
	k := beginKernelCollection(context.Background(), root, false)
	k.Architecture = "x86_64"
	finishKernelCollection(root, k, owners)
	if k.State != "verified" || k.BootAudit.State != "unknown" || !strings.Contains(k.BootAudit.Detail, "未核验启动镜像") {
		t.Fatalf("unknown copy hidden by missing version name: %+v", k)
	}
}

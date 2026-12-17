package inventory

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"
)

// Kernel keeps the running subject separate from installed (possibly dormant)
// RPMs. Its key survives reboot and upgrade; boot/release are evidence, not keys.
type Kernel struct {
	SubjectKey     string           `json:"subject_key,omitempty"`
	Release        string           `json:"release,omitempty"`
	Architecture   string           `json:"architecture,omitempty"`
	BootID         string           `json:"boot_id,omitempty"`
	State          string           `json:"state"`
	Detail         string           `json:"detail"`
	Package        *Package         `json:"package,omitempty"`
	DefaultRelease string           `json:"default_release,omitempty"`
	DefaultState   string           `json:"default_state"`
	DefaultPackage *Package         `json:"default_package,omitempty"`
	Livepatch      string           `json:"livepatch"`
	EvidenceID     string           `json:"evidence_id,omitempty"`
	BootState      string           `json:"boot_state"`
	BootDetail     string           `json:"boot_detail"`
	Images         []KernelImage    `json:"images,omitempty"`
	ModuleReleases []string         `json:"module_releases,omitempty"`
	BootAudit      *KernelBootAudit `json:"boot_audit,omitempty"`
}

type KernelImage struct {
	Release   string   `json:"release"`
	Package   *Package `json:"package,omitempty"`
	BootEntry bool     `json:"boot_entry"`
}

var kernelRelease = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.+~-]{0,199}$`)
var machineIdentity = regexp.MustCompile(`^[0-9a-f]{32}$`)
var bootIdentity = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

func kernelText(root *os.Root, name string) string {
	b, err := read(root, name, 4096)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func kernelCommand(parent context.Context, program string, args ...string) string {
	ctx, cancel := context.WithTimeout(parent, 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, program, args...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C", "LC_ALL=C"}
	var output rpmOutput
	cmd.Stdout = &output
	if cmd.Run() != nil || output.Len() > 4096 {
		return ""
	}
	return strings.TrimSpace(output.String())
}

func beginKernelCollection(ctx context.Context, root *os.Root, native bool) *Kernel {
	k := &Kernel{State: "unknown", Detail: "运行内核身份或 RPM 归属尚未核验", DefaultState: "unknown", Livepatch: "unknown"}
	k.Release = kernelText(root, "proc/sys/kernel/osrelease")
	k.BootID = kernelText(root, "proc/sys/kernel/random/boot_id")
	machine := kernelText(root, "etc/machine-id")
	if machineIdentity.MatchString(machine) && machine != strings.Repeat("0", 32) {
		k.SubjectKey = digest("host", machine, "running-kernel")
	}
	if native && runtime.GOOS == "linux" {
		k.Architecture = kernelCommand(ctx, "/usr/bin/uname", "-m")
	}
	if !kernelRelease.MatchString(k.Release) {
		k.Release = ""
	}
	if !bootIdentity.MatchString(k.BootID) {
		k.BootID = ""
	}
	if k.Architecture != "x86_64" && k.Architecture != "aarch64" {
		k.Architecture = ""
	}
	if dir, err := root.Open("sys/kernel/livepatch"); err == nil {
		entries, e := dir.ReadDir(65)
		dir.Close()
		if e == nil || e == io.EOF {
			k.Livepatch = "none_observed"
			if len(entries) > 0 {
				k.Livepatch = "present_unverified"
			}
			if len(entries) > 64 {
				k.Livepatch = "unknown"
			}
		}
	} else if _, parentErr := root.Stat("sys/kernel"); os.IsNotExist(err) && parentErr == nil {
		k.Livepatch = "none_observed"
	}
	collectKernelBoot(root, k)
	k.BootAudit = collectKernelBootAudit(root)
	return k
}

// Read GRUB's saved BLS selection without invoking grubby (a shell wrapper on
// Alinux). This describes configured boot targets; it never executes config.
func collectKernelBoot(root *os.Root, k *Kernel) {
	k.BootState, k.BootDetail = "complete", "已读取启动镜像、模块目录和 BLS 配置"
	fail := func(detail string) { k.BootState, k.BootDetail = "unknown", detail }
	list := func(path string) ([]os.DirEntry, bool) {
		d, err := root.Open(path)
		if err != nil {
			fail("启动目录无法读取：" + path)
			return nil, false
		}
		defer d.Close()
		entries, err := d.ReadDir(257)
		if err != nil && err != io.EOF || len(entries) > 256 {
			fail("启动目录读取失败或超过256项预算：" + path)
			return nil, false
		}
		return entries, true
	}
	entries, ok := list("boot")
	if ok {
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), "vmlinuz-") {
				release := strings.TrimPrefix(e.Name(), "vmlinuz-")
				if !kernelRelease.MatchString(release) {
					fail("启动镜像名称无法核验")
					continue
				}
				info, err := root.Stat("boot/" + e.Name())
				if err != nil || !info.Mode().IsRegular() {
					fail("启动镜像无法读取")
					continue
				}
				k.Images = append(k.Images, KernelImage{Release: release})
			}
		}
	}
	modules, ok := list("lib/modules")
	if ok {
		for _, e := range modules {
			if e.IsDir() && kernelRelease.MatchString(e.Name()) {
				k.ModuleReleases = append(k.ModuleReleases, e.Name())
			}
		}
	}
	entries, ok = list("boot/loader/entries")
	byID := map[string]string{}
	if ok {
		for _, e := range entries {
			if !strings.HasSuffix(e.Name(), ".conf") {
				continue
			}
			data, err := read(root, "boot/loader/entries/"+e.Name(), 32<<10)
			if err != nil {
				fail("BLS启动项无法读取")
				continue
			}
			count, release := 0, ""
			for _, line := range strings.Split(string(data), "\n") {
				fields := strings.Fields(line)
				if len(fields) == 0 || fields[0] != "linux" {
					continue
				}
				count++
				if len(fields) != 2 {
					continue
				}
				value := strings.TrimPrefix(fields[1], "/boot")
				if strings.HasPrefix(value, "/vmlinuz-") && kernelRelease.MatchString(strings.TrimPrefix(value, "/vmlinuz-")) {
					release = strings.TrimPrefix(value, "/vmlinuz-")
				}
			}
			if count != 1 || release == "" {
				fail("BLS启动项格式无法核验")
				continue
			}
			byID[strings.TrimSuffix(e.Name(), ".conf")] = release
			found := false
			for i := range k.Images {
				if k.Images[i].Release == release {
					k.Images[i].BootEntry = true
					found = true
				}
			}
			if !found {
				fail("BLS引用的启动镜像缺失")
			}
		}
	}
	env, err := read(root, "boot/grub2/grubenv", 64<<10)
	if err != nil || !strings.HasPrefix(string(env), "# GRUB Environment Block\n") {
		fail("GRUB环境块无法核验")
		return
	}
	values := map[string]string{}
	for _, line := range strings.Split(string(env), "\n") {
		if strings.HasPrefix(line, "#") {
			continue
		}
		name, value, found := strings.Cut(line, "=")
		if !found {
			continue
		}
		if _, dup := values[name]; dup {
			fail("GRUB环境块含有重复值")
			return
		}
		values[name] = value
	}
	config, err := read(root, "boot/grub2/grub.cfg", 1<<20)
	if err != nil || !strings.Contains(string(config), `set default="${saved_entry}"`) || !strings.Contains(string(config), "\nblscfg\n") {
		fail("尚未支持此启动配置")
		return
	}
	if values["next_entry"] != "" || values["blsdir"] != "" && values["blsdir"] != "/boot/loader/entries" && values["blsdir"] != "/loader/entries" {
		fail("一次性启动项或自定义BLS路径尚未核验")
		return
	}
	k.DefaultRelease = byID[values["saved_entry"]]
	if k.DefaultRelease == "" {
		fail("默认启动项缺失或不是明确的BLS条目")
	}
	sort.Slice(k.Images, func(i, j int) bool { return k.Images[i].Release < k.Images[j].Release })
	sort.Strings(k.ModuleReleases)
}

func kernelOwner(root *os.Root, release, arch string, owners map[string][]Package) *Package {
	if !kernelRelease.MatchString(release) || arch == "" {
		return nil
	}
	path := "/boot/vmlinuz-" + release
	info, err := root.Stat(strings.TrimPrefix(path, "/"))
	if err != nil || !info.Mode().IsRegular() {
		return nil
	}
	var result *Package
	for _, p := range owners[path] {
		if !KernelPackage(p) || p.Architecture != arch {
			continue
		}
		_, version, ok := strings.Cut(p.Version, ":")
		// This is an identity check, not an EVR reconstructed from uname.
		if !ok || version+"."+p.Architecture != release || result != nil {
			return nil
		}
		copy := p
		result = &copy
	}
	return result
}

func KernelPackage(p Package) bool {
	return p.Name == "kernel" || p.Name == "kernel-core" || p.Name == "kernel-rt" || p.Name == "kernel-rt-core"
}

func finishKernelCollection(root *os.Root, k *Kernel, owners map[string][]Package) {
	if k == nil {
		return
	}
	k.State, k.DefaultState, k.EvidenceID = "unknown", "unknown", ""
	if k.BootID == "" || k.BootID != kernelText(root, "proc/sys/kernel/random/boot_id") || k.Release != kernelText(root, "proc/sys/kernel/osrelease") {
		k.State, k.Detail = "unknown", "采集期间启动身份变化或缺失，运行内核需重新采集"
		k.Package, k.DefaultPackage = nil, nil
		return
	}
	k.Package = kernelOwner(root, k.Release, k.Architecture, owners)
	switch {
	case k.SubjectKey == "":
		k.Detail = "主机稳定身份缺失，运行内核无法建立可比较目标"
	case k.Architecture == "":
		k.Detail = "运行内核架构未核验"
	case k.Package == nil:
		k.Detail = "运行内核镜像缺失、无唯一RPM归属，或版本与架构不一致"
	}
	if k.Package != nil && k.SubjectKey != "" {
		k.State, k.Detail = "verified", "运行版本、启动身份和内核镜像 RPM 归属一致；livepatch 效果不作为已修复证据"
	}
	k.DefaultPackage = kernelOwner(root, k.DefaultRelease, k.Architecture, owners)
	if k.DefaultPackage != nil && k.BootState == "complete" {
		k.DefaultState = "verified"
	}
	for i := range k.Images {
		k.Images[i].Package = kernelOwner(root, k.Images[i].Release, k.Architecture, owners)
	}
	audit := collectKernelBootAudit(root)
	if k.BootAudit == nil || k.BootAudit.EvidenceID != audit.EvidenceID {
		audit.State = "unknown"
		audit.Detail = "采集期间启动目录、配置或挂载身份变化，不能证明旧版本已移除"
	}
	for _, image := range k.Images {
		if image.Package == nil && !strings.HasPrefix(image.Release, "0-rescue-") {
			audit.State = "unknown"
			audit.Detail = "存在非救援的未核验启动镜像，不能证明旧内核已移除"
			break
		}
	}
	k.BootAudit = audit
	data, _ := json.Marshal(k)
	k.EvidenceID = digest(string(data))
}

func kernelPaths(root *os.Root, k *Kernel) []string {
	if k == nil {
		return nil
	}
	out := []string{}
	releases := []string{k.Release, k.DefaultRelease}
	for _, image := range k.Images {
		releases = append(releases, image.Release)
	}
	for _, release := range releases {
		if kernelRelease.MatchString(release) {
			path := filepath.ToSlash("/boot/vmlinuz-" + release)
			info, err := root.Stat(strings.TrimPrefix(path, "/"))
			if err == nil && info.Mode().IsRegular() && !contains(out, path) {
				out = append(out, path)
			}
		}
	}
	return out
}

package inventory

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path"
	"regexp"
	"sort"
	"strings"
)

// This is an absence proof for explicit versioned local boot objects, not a
// GRUB interpreter, a rescue-image attestation or a firmware/network-boot audit.
// Unknown boot formats fail closed. Never execute boot configuration to inspect it.
type KernelBootAudit struct {
	Version    int                   `json:"version"`
	State      string                `json:"state"`
	Detail     string                `json:"detail"`
	EvidenceID string                `json:"evidence_id"`
	Entries    int                   `json:"entries"`
	Artifacts  []string              `json:"artifacts,omitempty"`
	References []KernelBootReference `json:"references,omitempty"`
	Exclusions []string              `json:"exclusions"`
}

type KernelBootReference struct {
	Path  string `json:"path"`
	Value string `json:"value"`
}

type bootMount struct{ Point, Device, Root, Source string }

var bootEscape = strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`)
var bootUUID = regexp.MustCompile(`^[a-zA-Z0-9-]{4,80}$`)

func bootRelevantMount(p string) bool {
	return p == "/" || p == "/usr" || p == "/usr/lib" || p == "/lib" || p == "/lib/modules" || p == "/usr/lib/modules" || p == "/boot" || strings.HasPrefix(p, "/boot/")
}

func bootDevice(root *os.Root, source string) (os.FileInfo, error) {
	if strings.HasPrefix(source, "UUID=") {
		id := strings.TrimPrefix(source, "UUID=")
		if !bootUUID.MatchString(id) {
			return nil, fmt.Errorf("invalid mount UUID")
		}
		source = "/dev/disk/by-uuid/" + id
	}
	if !strings.HasPrefix(source, "/dev/") || path.Clean(source) != source {
		return nil, fmt.Errorf("unsupported boot mount source")
	}
	return root.Stat(strings.TrimPrefix(source, "/"))
}

func kernelBootMounts(root *os.Root) ([]bootMount, string, error) {
	b, err := read(root, "proc/self/mountinfo", 2<<20)
	if err != nil {
		return nil, "", fmt.Errorf("无法读取启动范围的实际挂载")
	}
	mounts := map[string]bootMount{}
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		left, right, ok := strings.Cut(line, " - ")
		f, extra := strings.Fields(left), strings.Fields(right)
		if !ok || len(f) < 6 || len(extra) < 3 {
			return nil, "", fmt.Errorf("挂载信息格式不完整")
		}
		point := bootEscape.Replace(f[4])
		if !bootRelevantMount(point) {
			continue
		}
		m := bootMount{point, f[2], bootEscape.Replace(f[3]), bootEscape.Replace(extra[1])}
		if prior, ok := mounts[point]; ok && prior != m {
			return nil, "", fmt.Errorf("启动范围存在无法消歧的叠加挂载")
		}
		mounts[point] = m
	}
	if _, ok := mounts["/"]; !ok {
		return nil, "", fmt.Errorf("根挂载未核验")
	}
	fstab, err := read(root, "etc/fstab", 128<<10)
	if err != nil {
		return nil, "", fmt.Errorf("启动范围的预期挂载不可读")
	}
	for _, line := range strings.Split(string(fstab), "\n") {
		f := strings.Fields(strings.SplitN(line, "#", 2)[0])
		if len(f) == 0 {
			continue
		}
		if len(f) < 4 {
			return nil, "", fmt.Errorf("预期挂载格式不完整")
		}
		point := bootEscape.Replace(f[1])
		if !bootRelevantMount(point) {
			continue
		}
		m, ok := mounts[point]
		a, ae := bootDevice(root, bootEscape.Replace(f[0]))
		b, be := bootDevice(root, m.Source)
		if !ok || m.Root != "/" || ae != nil || be != nil || !os.SameFile(a, b) {
			return nil, "", fmt.Errorf("预期启动挂载缺失或设备身份不符：%s", point)
		}
	}
	values := make([]bootMount, 0, len(mounts))
	for _, m := range mounts {
		if _, err := bootDevice(root, m.Source); err != nil {
			return nil, "", fmt.Errorf("启动范围的存储来源未核验：%s", m.Point)
		}
		// An extra subtree bind can hide old boot/module files even if fstab is fine.
		if m.Root != "/" {
			// ProtectSystem can remount the same /usr subtree read-only in a
			// private namespace. Only that identical path on the same parent
			// filesystem is acceptable; a different subtree remains unknown.
			parent := mounts["/"]
			for _, candidate := range mounts {
				if candidate.Point != m.Point && strings.HasPrefix(m.Point, candidate.Point+"/") && len(candidate.Point) > len(parent.Point) {
					parent = candidate
				}
			}
			if m.Root != m.Point || parent.Root != "/" || m.Device != parent.Device || m.Source != parent.Source {
				return nil, "", fmt.Errorf("启动或模块范围存在未核验的子树挂载：%s", m.Point)
			}
		}
		values = append(values, m)
	}
	sort.Slice(values, func(i, j int) bool { return values[i].Point < values[j].Point })
	encoded, _ := json.Marshal(values)
	return values, digest(string(encoded), string(fstab)), nil
}

func bootSourceFor(mounts []bootMount, file string) string {
	best, source := -1, ""
	for _, m := range mounts {
		if (m.Point == "/" || file == m.Point || strings.HasPrefix(file, m.Point+"/")) && len(m.Point) > best {
			best, source = len(m.Point), m.Source
		}
	}
	return source
}

func collectKernelBootAudit(root *os.Root) *KernelBootAudit {
	a := &KernelBootAudit{Version: 1, State: "complete", Detail: "已核对明确版本的本地启动文件、模块目录、BLS引用与挂载身份", Exclusions: []string{"救援镜像内部版本未核验", "固件、外部设备及网络启动不在本次本地移除证明内"}}
	issues, manifest := []string{}, []string{}
	fail := func(s string) {
		a.State = "unknown"
		if len(issues) < 8 && !contains(issues, s) {
			issues = append(issues, s)
		}
	}
	mounts, mountID, err := kernelBootMounts(root)
	if err != nil {
		a.State, a.Detail = "unknown", err.Error()
		a.EvidenceID = digest("local-boot-audit-v1-incomplete", a.Detail)
		return a
	}
	manifest = append(manifest, mountID)
	configs := map[string]string{}
	configBytes := 0
	var walk func(string, int)
	walk = func(dir string, depth int) {
		if depth > 6 || a.Entries >= 4096 {
			fail("启动目录超过读取预算")
			return
		}
		d, err := root.Open(dir)
		if err != nil {
			fail("启动目录不可读：" + dir)
			return
		}
		entries, err := d.ReadDir(4097 - a.Entries)
		d.Close()
		if err != nil && err != io.EOF {
			fail("启动目录读取失败：" + dir)
			return
		}
		for _, e := range entries {
			a.Entries++
			if a.Entries > 4096 {
				fail("启动目录超过读取预算")
				return
			}
			name := dir + "/" + e.Name()
			info, err := root.Lstat(name)
			if err != nil {
				fail("启动对象无法核验：" + name)
				continue
			}
			manifest = append(manifest, name+":"+runtimeIdentity(info))
			a.Artifacts = append(a.Artifacts, "/"+name)
			if strings.Contains(name, "/EFI/Linux/") {
				fail("存在未核验的统一内核镜像目录")
			}
			if info.IsDir() {
				walk(name, depth+1)
				continue
			}
			if info.Mode()&os.ModeSymlink != 0 {
				target, e := root.Readlink(name)
				manifest = append(manifest, name+"->"+target)
				a.References = append(a.References, KernelBootReference{"/" + name, target})
				resolved := path.Clean(path.Join(path.Dir(name), target))
				if strings.HasPrefix(target, "/") {
					resolved = strings.TrimPrefix(path.Clean(target), "/")
				}
				info, err = root.Stat(resolved)
				if e != nil || err != nil || !info.Mode().IsRegular() {
					fail("启动符号链接目标未核验：" + name)
					continue
				}
			} else if !info.Mode().IsRegular() {
				fail("启动对象类型未支持：" + name)
				continue
			}
			if strings.HasSuffix(name, ".cfg") || strings.HasSuffix(name, ".conf") || strings.HasSuffix(name, "/grubenv") {
				if len(configs) >= 128 {
					fail("启动配置数量超过预算")
					continue
				}
				b, err := read(root, name, 1<<20)
				if err != nil {
					fail("启动配置不可读：" + name)
					continue
				}
				configBytes += len(b)
				if configBytes > 2<<20 {
					fail("启动配置总读取超过2MiB预算")
					return
				}
				configs[name] = string(b)
				manifest = append(manifest, name+":"+digest(string(b)))
			}
		}
	}
	walk("boot", 0)
	if d, err := root.Open("lib/modules"); err != nil {
		fail("模块目录不可读")
	} else {
		entries, err := d.ReadDir(257)
		d.Close()
		if err != nil && err != io.EOF || len(entries) > 256 {
			fail("模块目录读取失败或超过预算")
		} else {
			for _, e := range entries {
				a.Artifacts = append(a.Artifacts, "/lib/modules/"+e.Name())
				if !e.IsDir() || !kernelRelease.MatchString(e.Name()) {
					fail("模块目录存在无法核验的对象")
				}
			}
		}
	}
	main := configs["boot/grub2/grub.cfg"]
	if !strings.Contains(main, `set default="${saved_entry}"`) || !strings.Contains(main, "\nblscfg\n") {
		fail("尚未核验该本地启动器配置")
	}
	// Only the known empty tuned expansion is accepted; arbitrary initrd variables
	// are not evaluated and cannot disappear from absence evidence.
	tunedEmpty := strings.Count(main, "set tuned_initrd=") == 1 && strings.Contains(main, `set tuned_initrd=""`)
	for name, config := range configs {
		switch {
		case strings.HasPrefix(name, "boot/loader/entries/") && strings.HasSuffix(name, ".conf"):
			for _, line := range strings.Split(config, "\n") {
				f := strings.Fields(strings.SplitN(line, "#", 2)[0])
				if len(f) == 0 {
					continue
				}
				switch f[0] {
				case "linux", "initrd", "version":
					if len(f) < 2 {
						fail("BLS引用不完整：" + name)
						continue
					}
					for _, v := range f[1:] {
						if v == "$tuned_initrd" && tunedEmpty {
							continue
						}
						a.References = append(a.References, KernelBootReference{"/" + name, v})
						if strings.ContainsAny(v, "$`\\") {
							fail("BLS引用包含未核验的动态值：" + name)
						}
						if f[0] == "linux" || f[0] == "initrd" {
							base := path.Base(v)
							valid := strings.HasPrefix(base, "vmlinuz-") && f[0] == "linux" || strings.HasPrefix(base, "initramfs-") && strings.HasSuffix(base, ".img") && f[0] == "initrd"
							if !valid || !strings.HasPrefix(v, "/") || path.Clean(v) != v || path.Dir(v) != "/" && path.Dir(v) != "/boot" {
								fail("BLS启动文件不是已支持的明确版本路径：" + name)
								continue
							}
							resolved := strings.TrimPrefix(v, "/")
							if !strings.HasPrefix(resolved, "boot/") {
								resolved = "boot/" + resolved
							}
							if info, e := root.Stat(resolved); e != nil || !info.Mode().IsRegular() {
								fail("BLS引用的启动文件不存在或未读取：" + name)
							}
						}
					}
				case "title", "id", "options", "machine-id", "architecture", "grub_users", "grub_arg", "grub_class":
				default:
					fail("BLS含有尚未核验的启动字段：" + f[0])
				}
			}
		case name == "boot/grub2/grub.cfg":
			if !simpleBLSGRUB(root, config, configs, mounts) {
				fail("GRUB存在尚未核验的自定义启动逻辑")
			}
		case strings.HasSuffix(name, "/grubenv"):
			for _, line := range strings.Split(config, "\n") {
				key, v, ok := strings.Cut(line, "=")
				if !ok || strings.HasPrefix(key, "#") {
					continue
				}
				if key == "tuned_initrd" && v != "" {
					fail("GRUB环境存在额外initrd")
				}
				if key == "saved_entry" || key == "next_entry" || key == "prev_saved_entry" || key == "blsdir" {
					a.References = append(a.References, KernelBootReference{"/" + name, v})
				}
			}
		case strings.HasPrefix(name, "boot/efi/") && strings.HasSuffix(name, "/grub.cfg"):
			if !simpleEFIRedirect(root, config, mounts) {
				fail("EFI启动配置的目标未核验：" + name)
			}
		case name == "boot/grub2/user.cfg":
			for _, line := range bootLines(config) {
				if !strings.HasPrefix(line, "GRUB2_PASSWORD=") || strings.ContainsAny(line, ";`$") {
					fail("GRUB用户配置含有额外逻辑")
				}
			}
		default:
			if len(bootLines(config)) != 0 {
				fail("额外启动配置尚未核验：" + name)
			}
		}
	}
	if _, err := root.Stat("sys/firmware/efi"); err == nil || !os.IsNotExist(err) {
		fail("当前为EFI启动或固件模式未知，尚未核验固件选择链路")
	}
	sort.Strings(a.Artifacts)
	sort.Slice(a.References, func(i, j int) bool {
		x, y := a.References[i], a.References[j]
		return x.Path < y.Path || x.Path == y.Path && x.Value < y.Value
	})
	sort.Strings(manifest)
	encoded, _ := json.Marshal(a)
	a.EvidenceID = digest("local-boot-audit-v1", string(encoded), strings.Join(manifest, "\n"))
	if len(issues) > 0 {
		a.Detail = strings.Join(issues, "；")
	}
	return a
}

func bootLines(s string) []string {
	out := []string{}
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(strings.SplitN(line, "#", 2)[0])
		if line != "" {
			out = append(out, line)
		}
	}
	return out
}

func simpleBLSGRUB(root *os.Root, config string, configs map[string]string, mounts []bootMount) bool {
	allowed := map[string]bool{}
	pendingDisk := map[string]bool{}
	for _, v := range strings.Fields("set if elif else fi then function } export save_env load_env insmod terminal_output search decrement blscfg password_pbkdf2 unset") {
		allowed[v] = true
	}
	for _, line := range bootLines(config) {
		for _, segment := range strings.Split(line, ";") {
			f := strings.Fields(segment)
			if len(f) == 0 {
				continue
			}
			if f[0] == "source" {
				if len(f) != 2 {
					return false
				}
				p := f[1]
				knownPrefix := false
				for _, prefix := range []string{"${config_directory}/", "$prefix/", "${prefix}/"} {
					if strings.HasPrefix(p, prefix) {
						p = strings.TrimPrefix(p, prefix)
						knownPrefix = true
						break
					}
				}
				if !knownPrefix || p != "user.cfg" && p != "custom.cfg" {
					return false
				}
				if p == "custom.cfg" && len(bootLines(configs["boot/grub2/custom.cfg"])) > 0 {
					return false
				}
				continue
			}
			if segment == `menuentry_id_option="--id"` || segment == `menuentry_id_option=""` || segment == `saved_entry="${chosen}"` {
				continue
			}
			if !allowed[f[0]] || strings.Contains(segment, "`") {
				return false
			}
			if f[0] == "function" && (len(f) != 3 || (f[1] != "savedefault" && f[1] != "load_video") || f[2] != "{") {
				return false
			}
			if f[0] == "set" && len(f) > 1 {
				key, value, _ := strings.Cut(f[1], "=")
				if key == "prefix" || key == "config_directory" || key == "blsdir" || key == "tuned_initrd" && value != `""` {
					return false
				}
				if key == "root" || key == "boot" {
					pendingDisk[key] = true
				}
			}
			if f[0] == "load_env" && segment != "load_env" && strings.TrimSpace(segment) != `load_env -f ${config_directory}/grubenv` {
				return false
			}
			if f[0] == "search" {
				// Generated BIOS layouts search by the UUID of the filesystem
				// containing the inspected boot configuration, never another disk.
				if !strings.Contains(segment, "--fs-uuid") || len(f) < 2 {
					return false
				}
				a, ae := bootDevice(root, "UUID="+f[len(f)-1])
				b, be := bootDevice(root, bootSourceFor(mounts, "/boot/grub2/grub.cfg"))
				if ae != nil || be != nil || !os.SameFile(a, b) {
					return false
				}
				if contains(f, "--set=root") {
					pendingDisk["root"] = false
				}
				if contains(f, "--set=boot") {
					pendingDisk["boot"] = false
				}
			}
		}
	}
	return !pendingDisk["root"] && !pendingDisk["boot"]
}

func simpleEFIRedirect(root *os.Root, config string, mounts []bootMount) bool {
	lines := bootLines(config)
	if len(lines) != 4 || lines[1] != "set prefix=($dev)/boot/grub2" || lines[2] != "export $prefix" || lines[3] != "configfile $prefix/grub.cfg" {
		return false
	}
	f := strings.Fields(lines[0])
	if len(f) != 8 || strings.Join(f[:5], " ") != "search --no-floppy --set dev --fs-uuid" || f[6] != "--file" || f[7] != "/boot/grub2/grub.cfg" {
		return false
	}
	a, ae := bootDevice(root, "UUID="+f[5])
	b, be := bootDevice(root, bootSourceFor(mounts, "/boot/grub2/grub.cfg"))
	return ae == nil && be == nil && os.SameFile(a, b)
}

// KernelReleaseResiduals is intentionally conservative: a matching name or
// explicit configuration reference is enough to keep the old risk unresolved.
func KernelReleaseResiduals(k *Kernel, release string) []string {
	if k == nil || k.BootAudit == nil || !kernelRelease.MatchString(release) {
		return nil
	}
	out := []string{}
	for _, p := range k.BootAudit.Artifacts {
		if strings.Contains(p, release) {
			out = append(out, p)
		}
	}
	for _, r := range k.BootAudit.References {
		if strings.Contains(r.Value, release) {
			v := r.Path + ": " + r.Value
			if !contains(out, v) {
				out = append(out, v)
			}
		}
	}
	return out
}

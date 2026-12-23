package inventory

import (
	"encoding/json"
	"io"
	"os"
	"path"
	"regexp"
	"strings"
)

var pythonExecutableName = regexp.MustCompile(`^python(?:3(?:\.[0-9]+)?)?(?:[dt])?$`)
var pythonCoreName = regexp.MustCompile(`^libpython3\.[0-9]+(?:[dt])?\.so(?:\.[0-9]+)*$`)
var nodeCoreName = regexp.MustCompile(`^libnode\.so(?:\.[0-9]+)*$`)

func runtimeLanguage(executable string) string {
	base := path.Base(strings.TrimSuffix(executable, " (deleted)"))
	if pythonExecutableName.MatchString(base) {
		return "python"
	}
	if base == "node" || base == "nodejs" {
		return "nodejs"
	}
	return ""
}

func runtimeCoreLanguage(name string) string {
	if pythonCoreName.MatchString(path.Base(name)) {
		return "python"
	}
	if nodeCoreName.MatchString(path.Base(name)) {
		return "nodejs"
	}
	return ""
}

func RuntimeVersionMethod(component string) string {
	switch component {
	case "php":
		return "php-live-elf+scoped-metadata-v1"
	case "python":
		return "python-code-objects+py-version+scoped-header-v1"
	case "nodejs":
		return "node-code-objects+release-urls+scoped-header-v1"
	default:
		return ""
	}
}

func runtimeCoreMappings(p Process, component string) []runtimeMapping {
	out := []runtimeMapping{}
	for _, m := range p.mappings {
		if runtimeCoreLanguage(m.Path) == component {
			duplicate := false
			for _, prior := range out {
				duplicate = duplicate || prior.Major == m.Major && prior.Minor == m.Minor && prior.Inode == m.Inode && prior.Deleted == m.Deleted
			}
			if duplicate {
				continue
			}
			out = append(out, m)
		}
	}
	return out
}

func (c *runtimeProbeContext) languageCandidates(pd *processDirectory, p Process) []runtimeCandidate {
	out := []runtimeCandidate{}
	component := runtimeLanguage(p.Executable)
	if component != "" {
		out = append(out, c.inspectLanguage(pd, p, component))
	}
	seen := map[string]bool{}
	for _, mapping := range p.mappings {
		kind := runtimeCoreLanguage(mapping.Path)
		if kind == "" || kind == component || seen[kind+"/"+mapping.Path] {
			continue
		}
		seen[kind+"/"+mapping.Path] = true
		build := RuntimeBuild{VersionState: "unknown", Method: "mapped-runtime-candidate-v1", ReasonCode: "embedded_runtime_not_supported", Reason: "发现嵌入式运行核心映射；宿主与核心的版本、来源及调用关系尚未完整核验"}
		build.ID = digest(build.Method, kind, mapping.Path, build.ReasonCode)
		binding := "unknown"
		if mapping.HostMatch {
			binding = "bound"
		} else if p.ExecutionScope != nil && p.ExecutionScope.Kind == "foreign" {
			binding = "isolated"
		}
		out = append(out, runtimeCandidate{component: kind, path: mapping.Path, build: build, binding: binding, codeState: "unknown", bootID: c.bootID})
	}
	return out
}

// Re-read the version-bearing mappings at the end. A live dlopen/unmap is not
// allowed to combine the start-of-read core with end-of-read launcher evidence.
func (c *runtimeProbeContext) coreMappingsUnchanged(pd *processDirectory, p Process, component string) bool {
	f, err := pd.root.Open("maps")
	if err != nil {
		return false
	}
	defer f.Close()
	b, err := io.ReadAll(&runtimeCountedReader{c, f, (2 << 20) + 1})
	if err != nil || len(b) > 2<<20 {
		return false
	}
	m, truncated, err := parseRuntimeMappings(b, processMappingLimit)
	if err != nil || truncated {
		return false
	}
	a, z := runtimeCoreMappings(p, component), runtimeCoreMappings(Process{mappings: m}, component)
	if len(a) != len(z) {
		return false
	}
	for i := range a {
		if a[i].Path != z[i].Path || a[i].Major != z[i].Major || a[i].Minor != z[i].Minor || a[i].Inode != z[i].Inode || a[i].Deleted != z[i].Deleted {
			return false
		}
	}
	return true
}

func (c *runtimeProbeContext) inspectLanguage(pd *processDirectory, p Process, component string) (result runtimeCandidate) {
	executable := strings.TrimSuffix(p.Executable, " (deleted)")
	result = runtimeCandidate{component: component, path: executable, binding: "unknown", codeState: "unknown", bootID: c.bootID, build: RuntimeBuild{VersionState: "unknown", Method: RuntimeVersionMethod(component)}}
	if !pd.native {
		result.build.Method += "+fixture"
	}
	if p.ExecutionScope != nil && p.ExecutionScope.Kind == "host" {
		result.binding = "bound"
	}
	if p.ExecutionScope != nil && p.ExecutionScope.Kind == "foreign" {
		result.binding = "isolated"
	}
	fail := func(code, reason string) runtimeCandidate {
		result.build.ReasonCode, result.build.Reason = code, reason
		return result
	}
	defer func() {
		b := &result.build
		objects, _ := json.Marshal(b.CodeObjects)
		b.ID = digest("runtime-build-v2", b.Method, b.FileIdentity, b.SHA256, b.Version, b.VersionState, b.MetadataDigest, b.ReasonCode, string(objects))
	}()
	if p.ExecutionScope == nil || p.ExecutionScope.Kind == "unknown" {
		return fail("scope_identity_missing", "运行组件的文件系统范围未核验")
	}
	fs, err := pd.filesystem()
	if err != nil {
		return fail("root_unreadable", "无法只读打开进程文件系统")
	}
	defer fs.Close()
	var launcher *os.File
	if pd.native {
		launcher, err = os.OpenFile(pd.magicPath("exe"), inventoryReadFlags, 0)
	} else {
		launcher, err = pd.host.OpenFile(pd.prefix+"exe", inventoryReadFlags, 0)
	}
	if err != nil {
		return fail("executable_unreadable", "无法只读打开实际启动器")
	}
	defer launcher.Close()
	launchInfo, err := launcher.Stat()
	if err != nil || !launchInfo.Mode().IsRegular() {
		return fail("executable_invalid", "启动器不是可核验普通文件")
	}
	launchDisk, diskErr := fs.Stat(strings.TrimPrefix(executable, "/"))
	launchCurrent := diskErr == nil && sameRuntimeFile(launchInfo, launchDisk) && !strings.HasSuffix(p.Executable, " (deleted)")
	launchHost, hostErr := pd.host.Stat(strings.TrimPrefix(executable, "/"))
	launchBound := p.ExecutionScope.HostDerived() && hostErr == nil && sameRuntimeFile(launchInfo, launchHost)
	if p.ExecutionScope.Kind == "host_derived" && launchCurrent && hostErr == nil && !os.SameFile(launchInfo, launchHost) {
		result.binding = "isolated"
	}
	mappings := runtimeCoreMappings(p, component)
	if p.MapsState != "complete" {
		return fail("runtime_maps_incomplete", "运行映射不完整，不能证明核心唯一或不存在")
	}
	if len(mappings) > 1 {
		return fail("multiple_runtime_cores", "观察到多个运行核心映射，不能任取一个版本")
	}
	layout := c.probeObject(launcher, launchInfo, component+"-layout-v1", RuntimeProcessKey(p))
	if layout.failureCode != "" {
		return fail(layout.failureCode, "启动器 ELF 依赖关系未核验，不能选择运行核心")
	}
	needed := []string{}
	for _, lib := range layout.needed {
		if runtimeCoreLanguage(lib) == component {
			needed = append(needed, lib)
		}
	}
	if len(needed) > 1 || len(mappings) == 1 && (len(needed) != 1 || component == "python" && layout.pythonDefined) {
		return fail("runtime_core_ambiguous", "启动器定义与共享核心关系不唯一，未将附加映射当作主运行核心")
	}
	if len(needed) == 1 && (len(mappings) != 1 || path.Base(mappings[0].Path) != needed[0]) {
		return fail("runtime_core_dependency_missing", "启动器声明的核心库与实际映射未完整对应")
	}
	if component == "nodejs" {
		for _, library := range layout.needed {
			if runtimeCoreLanguage(library) == "nodejs" || contains([]string{"libc.so.6", "libm.so.6", "libdl.so.2", "libpthread.so.0", "libstdc++.so.6", "libgcc_s.so.1", "librt.so.1", "ld-linux-x86-64.so.2", "ld-linux-aarch64.so.1"}, library) {
				continue
			}
			result.gaps = runtimeAppend(result.gaps, "node_external_libraries_unverified")
		}
		if len(mappings) > 0 {
			result.gaps = runtimeAppend(result.gaps, "node_core_dependencies_unverified")
		}
	}
	core, coreInfo, corePath := launcher, launchInfo, executable
	coreBound, coreCurrent := launchBound, launchCurrent
	shared := len(mappings) == 1
	if shared {
		m := mappings[0]
		corePath = m.Path
		result.build.CodeObjects = append(result.build.CodeObjects, RuntimeCodeObject{Role: "launcher", Path: executable, FileIdentity: digest("runtime-file-generation", runtimeIdentity(launchInfo)), HostBound: launchBound})
		launcherProbe := c.probeObject(launcher, launchInfo, "runtime-launcher-hash-v1", RuntimeProcessKey(p))
		result.build.CodeObjects[0].FileIdentity, result.build.CodeObjects[0].SHA256 = launcherProbe.build.FileIdentity, launcherProbe.build.SHA256
		if launcherProbe.failureCode != "" {
			return fail(launcherProbe.failureCode, "启动器校验未完成")
		}
		c.generationBeforeStart(pd, launchInfo, launcherProbe.build.SHA256, p.StartTicks)
		if m.Deleted {
			result.diskBuild = c.observeDiskReplacement(pd, fs, component, corePath, p, true)
			result.codeState = "lib_replaced"
			result.build.CodeObjects = append(result.build.CodeObjects, RuntimeCodeObject{Role: "core", Path: corePath, HostBound: m.HostStale})
			return fail("runtime_stale", "进程仍映射已删除或已替换的核心库，未借用磁盘新版本")
		}
		core, err = fs.OpenFile(strings.TrimPrefix(corePath, "/"), inventoryReadFlags, 0)
		if err != nil {
			return fail("core_unreadable", "实际映射核心库无法只读打开")
		}
		defer core.Close()
		coreInfo, err = core.Stat()
		if err != nil || !matchesMapping(coreInfo, m.Major, m.Minor, m.Inode) {
			return fail("core_mapping_mismatch", "核心库磁盘身份与进程映射不一致")
		}
		coreCurrent = true
		host, e := pd.host.Stat(strings.TrimPrefix(corePath, "/"))
		coreBound = p.ExecutionScope.HostDerived() && e == nil && sameRuntimeFile(coreInfo, host)
		if p.ExecutionScope.Kind == "host_derived" && e == nil && !os.SameFile(coreInfo, host) {
			result.binding = "isolated"
		}
	}
	method := "python-py-version-v1"
	if component == "nodejs" {
		method = "node-release-urls-v1"
	}
	probe := c.probeObject(core, coreInfo, method, RuntimeProcessKey(p))
	result.build.FileIdentity, result.build.SHA256, result.build.Version, result.build.CheckedAt = probe.build.FileIdentity, probe.build.SHA256, probe.build.Version, probe.checked
	role := "launcher_core"
	if shared {
		role = "core"
	}
	result.build.CodeObjects = append(result.build.CodeObjects, RuntimeCodeObject{Role: role, Path: corePath, FileIdentity: probe.build.FileIdentity, SHA256: probe.build.SHA256, HostBound: coreBound})
	// Currentness is evaluated even when optional upstream symbols/headers are
	// unavailable, so package ownership cannot turn stale code into a safe result.
	result.codeState = "current"
	if !launchCurrent {
		result.codeState = "exe_replaced"
	}
	if shared && !coreCurrent {
		result.codeState = "lib_replaced"
	}
	clock := c.clock
	if !clock.Verified {
		clock = readProcessClock(pd.host, pd.native)
	}
	started := processStartUnix(clock, p.StartTicks)
	for _, info := range []os.FileInfo{launchInfo, coreInfo} {
		changed := runtimeChangedUnix(info)
		if result.codeState == "current" && (started == 0 || changed == 0) {
			result.codeState = "code_generation_unverified"
		}
		if result.codeState == "current" && changed >= started {
			result.codeState = "code_unverifiable_since_start"
		}
	}
	if p.MapsState != "complete" && result.codeState == "current" {
		result.codeState = "unknown"
	}
	if p.ExecutionScope.Kind == "host_derived" && launchBound && coreBound {
		result.binding = "bound"
	}
	result.ownershipEligible = launchCurrent && coreCurrent && launchBound && coreBound
	result.ownershipPaths = []string{executable}
	if corePath != executable {
		result.ownershipPaths = append(result.ownershipPaths, corePath)
	}
	if probe.failureCode != "" {
		return fail(probe.failureCode, "实际运行代码的被动版本核验未完成；未执行发现的程序")
	}
	result.build.VersionState = "hint"
	if !launchCurrent {
		result.diskBuild = c.observeDiskReplacement(pd, fs, component, executable, p, false)
		return fail("runtime_stale", "进程启动器仍为旧文件，磁盘新元数据不能证明实例已修复")
	}
	var header string
	result.prefix, header = runtimeHeaderPath(component, corePath, result.build.Version, shared)
	metaKey := component + "/" + p.ExecutionScope.ID + "/" + header
	meta, seen := c.metadata[metaKey]
	if !seen || !meta.unchanged(fs) {
		if !seen && len(c.metadata) >= 64 {
			return fail("metadata_view_budget", "运行组件元数据视图达到本轮预算")
		}
		meta = readRuntimeHeader(fs, component, result.prefix, header, c.metadataRead)
		c.metadata[metaKey] = meta
	}
	result.build.MetadataDigest = meta.digest
	if meta.reason != "" {
		return fail(meta.reason, "同一核心安装前缀的版本佐证不可用："+meta.reason)
	}
	if meta.version != result.build.Version {
		result.build.VersionState = "conflict"
		return fail("metadata_version_conflict", "核心代码版本与同一安装前缀的头文件不一致")
	}
	if p.ExecutionScope.Kind == "host_derived" && result.binding == "bound" {
		switch meta.hostView(pd.host) {
		case "different":
			result.binding = "isolated"
		case "unknown":
			result.binding = "unknown"
		}
	}
	if p.ExecutionScope.Kind == "host_derived" && result.binding != "bound" {
		return fail("scope_binding_unknown", "核心、启动器或元数据视图与主机安装绑定未核验")
	}
	finalLaunch, e1 := pd.statMagic("exe")
	finalCore, e2 := fs.Stat(strings.TrimPrefix(corePath, "/"))
	pinnedCore, e3 := core.Stat()
	if e1 != nil || e2 != nil || e3 != nil || !sameRuntimeFile(launchInfo, finalLaunch) || !sameRuntimeFile(coreInfo, finalCore) || !sameRuntimeFile(coreInfo, pinnedCore) || !meta.unchanged(fs) || !c.coreMappingsUnchanged(pd, p, component) {
		result.codeState = "unknown"
		result.ownershipEligible = false
		return fail("runtime_changed_during_read", "采集期间代码、核心映射或元数据改变；不组合跨代证据")
	}
	if err := c.ctx.Err(); err != nil {
		return fail("runtime_read_interrupted", "运行版本核验被中断")
	}
	if !runtimeLocalTimestampFS(launcher) || !runtimeLocalTimestampFS(core) {
		result.gaps = runtimeAppend(result.gaps, "code_generation_untrusted_fs")
	}
	launchSum := result.build.CodeObjects[0].SHA256
	launchKnown := c.generationBeforeStart(pd, launchInfo, launchSum, p.StartTicks)
	coreKnown := c.generationBeforeStart(pd, coreInfo, result.build.SHA256, p.StartTicks)
	if !launchKnown || !coreKnown {
		result.gaps = runtimeAppend(result.gaps, "clock_history_partial")
	}
	if launchKnown {
		result.generationEvidence = append(result.generationEvidence, c.generationEvidence(launchInfo, p.StartTicks))
	}
	if shared && coreKnown {
		result.generationEvidence = append(result.generationEvidence, c.generationEvidence(coreInfo, p.StartTicks))
	}
	result.build.VersionState = "corroborated"
	result.build.Reason = "实际运行代码与同视图头文件版本相符；补丁、构建条件及可利用性需另行核验"
	if result.codeState != "current" {
		return fail(result.codeState, "代码文件晚于进程启动或运行代际不明，不能证明进程已使用磁盘新代码")
	}
	return result
}

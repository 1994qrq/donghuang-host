package inventory

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"donghuang/internal/workload"
)

const sourceRuntimeByteBudget int64 = 256 << 20

var errSourceRuntimeBudget = errors.New("source runtime read budget exhausted")
var phpExecutableName = regexp.MustCompile(`^php(?:-fpm|-cgi)?(?:[0-9]+(?:\.[0-9]+)*)?$`)
var phpModuleName = regexp.MustCompile(`^libphp(?:[0-9]+(?:\.[0-9]+)*)?\.so$`)

type runtimeByteProbe struct {
	build                      RuntimeBuild
	checked                    time.Time
	bytesRead                  int64
	cacheHit                   bool
	failureCode, failureReason string
	needed                     []string
	pythonDefined              bool
	reusable                   bool
	clockBasis                 int64
}

type runtimeProbeCache struct {
	bytes       map[string]runtimeByteProbe
	views       map[string]RuntimeBuild
	bindings    map[string]string
	generations map[string]runtimeGenerationObservation
}

func nextRuntimeCache(c *runtimeProbeContext) *runtimeProbeCache {
	// An interior pointer to c.current retains c itself, including the prior
	// context and its captured scan. Keep only independently allocated maps.
	next := &runtimeProbeCache{bytes: c.current.bytes, views: c.current.views, bindings: c.current.bindings, generations: c.current.generations}
	c.previous = nil
	return next
}

type runtimeProbeContext struct {
	ctx         context.Context
	previous    *runtimeProbeCache
	current     runtimeProbeCache
	metadata    map[string]phpMetadata
	remaining   int64
	objects     map[string]bool
	readObjects map[string]bool
	bootID      string
	clock       ProcessClock
}

func newRuntimeProbeContext(ctx context.Context, root *os.Root, previous *runtimeProbeCache) *runtimeProbeContext {
	if previous == nil {
		previous = &runtimeProbeCache{}
	}
	boot := kernelText(root, "proc/sys/kernel/random/boot_id")
	if !bootIdentity.MatchString(boot) {
		boot = ""
	}
	return &runtimeProbeContext{ctx: ctx, previous: previous, current: runtimeProbeCache{bytes: map[string]runtimeByteProbe{}, views: map[string]RuntimeBuild{}, bindings: map[string]string{}, generations: map[string]runtimeGenerationObservation{}}, metadata: map[string]phpMetadata{}, remaining: sourceRuntimeByteBudget, objects: map[string]bool{}, readObjects: map[string]bool{}, bootID: boot}
}

type runtimeCountedReader struct {
	probe  *runtimeProbeContext
	r      io.Reader
	length int64
}

func (r *runtimeCountedReader) Read(data []byte) (int, error) {
	if err := r.probe.ctx.Err(); err != nil {
		return 0, err
	}
	if r.length == 0 {
		return 0, io.EOF
	}
	if r.probe.remaining <= 0 {
		return 0, errSourceRuntimeBudget
	}
	if int64(len(data)) > r.probe.remaining {
		data = data[:r.probe.remaining]
	}
	if int64(len(data)) > r.length {
		data = data[:r.length]
	}
	n, err := r.r.Read(data)
	r.probe.remaining -= int64(n)
	r.length -= int64(n)
	return n, err
}

func (c *runtimeProbeContext) metadataRead(root *os.Root, path string, limit int64) ([]byte, error) {
	if err := workload.Checkpoint(c.ctx, "核对运行组件安装元数据"); err != nil {
		return nil, err
	}
	f, err := root.OpenFile(strings.TrimPrefix(filepath.ToSlash(path), "/"), inventoryReadFlags, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("metadata is not a readable regular file")
	}
	if info.Size() > limit || info.Size() > c.remaining {
		return nil, errSourceRuntimeBudget
	}
	data, err := io.ReadAll(io.LimitReader(&runtimeCountedReader{c, f, info.Size()}, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit || int64(len(data)) != info.Size() {
		return nil, errors.New("metadata read incomplete or over budget")
	}
	return data, nil
}

func runtimeCandidatePresent(p Process) bool {
	if runtimeLanguage(p.Executable) != "" {
		return true
	}
	if phpExecutableName.MatchString(filepath.Base(strings.TrimSuffix(p.Executable, " (deleted)"))) {
		return true
	}
	for _, mapping := range p.mappings {
		if phpModuleName.MatchString(filepath.Base(mapping.Path)) || runtimeCoreLanguage(mapping.Path) != "" {
			return true
		}
	}
	return false
}

func (c *runtimeProbeContext) inspect(pd *processDirectory, p *Process) []runtimeCandidate {
	result := c.languageCandidates(pd, *p)
	executable := strings.TrimSuffix(p.Executable, " (deleted)")
	if phpExecutableName.MatchString(filepath.Base(executable)) {
		candidate := c.inspectPHP(pd, *p, executable)
		result = append(result, candidate)
		build := candidate.build
		state := "unknown"
		if build.VersionState == "corroborated" && candidate.binding == "bound" {
			state = "verified" // Compatibility: local version corroboration only.
		}
		p.SourceRuntime = &SourceRuntime{Component: "php", Version: build.Version, State: state, Reason: build.Reason, SHA256: build.SHA256, EvidenceID: digest("runtime-process-evidence-v2", build.ID, RuntimeProcessKey(*p), candidate.codeState), PID: p.PID, StartTicks: p.StartTicks, CodeState: candidate.codeState}
		if !build.CheckedAt.IsZero() {
			at := build.CheckedAt
			p.SourceRuntime.VerifiedAt = &at
		}
	}
	seen := map[string]bool{}
	for _, mapping := range p.mappings {
		if !phpModuleName.MatchString(filepath.Base(mapping.Path)) || seen[mapping.Path] {
			continue
		}
		seen[mapping.Path] = true
		// A mapped filename is only a candidate. Do not pretend mod_php was
		// verified using the executable's PHP installation layout.
		build := RuntimeBuild{VersionState: "unknown", Method: "mapped-php-candidate-v1", ReasonCode: "mapped_php_not_supported", Reason: "观察到 libphp 映射候选，模块版本及适用条件尚未核验"}
		build.ID = digest(build.Method, mapping.Path, build.ReasonCode)
		binding := "unknown"
		if mapping.HostMatch {
			binding = "bound"
		} else if p.ExecutionScope != nil && p.ExecutionScope.Kind == "foreign" {
			binding = "isolated"
		}
		result = append(result, runtimeCandidate{component: "php", path: mapping.Path, build: build, codeState: "unknown", binding: binding, ownershipEligible: mapping.HostMatch, bootID: c.bootID})
	}
	return result
}

func (c *runtimeProbeContext) inspectPHP(pd *processDirectory, p Process, executable string) (result runtimeCandidate) {
	result = runtimeCandidate{component: "php", path: executable, prefix: filepath.Dir(filepath.Dir(executable)), codeState: "unknown", bootID: c.bootID, build: RuntimeBuild{VersionState: "unknown", Method: "php-live-elf+scoped-metadata-v1"}}
	result.binding = "unknown"
	if p.ExecutionScope != nil && p.ExecutionScope.Kind == "host" {
		result.binding = "bound"
	}
	if p.ExecutionScope != nil && p.ExecutionScope.Kind == "foreign" {
		result.binding = "isolated"
	}
	result.ownershipEligible = p.HostExecutable
	if !pd.native {
		result.build.Method += "+fixture"
	}
	fail := func(code, reason string) runtimeCandidate {
		result.build.ReasonCode, result.build.Reason = code, reason
		return result
	}
	defer func() {
		b := &result.build
		b.ID = digest("runtime-build-v1", b.FileIdentity, b.SHA256, b.Version, b.VersionState, b.Method, b.MetadataDigest, b.ReasonCode)
	}()
	if p.ExecutionScope == nil || p.ExecutionScope.Kind == "unknown" {
		return fail("scope_identity_missing", "PHP 运行范围身份无法核验")
	}
	var f *os.File
	var err error
	if pd.native {
		f, err = os.OpenFile(pd.magicPath("exe"), inventoryReadFlags, 0)
	} else {
		f, err = pd.host.OpenFile(pd.prefix+"exe", inventoryReadFlags, 0)
	}
	if err != nil {
		return fail("executable_unreadable", "无法只读打开实际运行的 PHP 文件")
	}
	defer f.Close()
	before, err := f.Stat()
	if err != nil || !before.Mode().IsRegular() || before.Size() < 4 {
		return fail("executable_invalid", "运行 PHP 文件不是可核验的普通 ELF 文件")
	}
	fileKey := runtimeIdentity(before)
	if fileKey == "" {
		// No ctime identity: a fresh read is allowed, cross-scan reuse is not.
		fileKey = "uncacheable/" + RuntimeProcessKey(p)
	}
	c.objects[fileKey] = true
	result.build.FileIdentity = digest("runtime-file-generation", fileKey)
	remainingBefore := c.remaining
	failBinary := func(code, reason string) runtimeCandidate {
		c.current.bytes[fileKey] = runtimeByteProbe{build: RuntimeBuild{FileIdentity: result.build.FileIdentity}, checked: time.Now().UTC(), bytesRead: remainingBefore - c.remaining, failureCode: code, failureReason: reason}
		return fail(code, reason)
	}
	probe, cached := c.current.bytes[fileKey]
	if cached && probe.failureCode != "" {
		return fail(probe.failureCode, probe.failureReason)
	}
	if !cached && !strings.HasPrefix(fileKey, "uncacheable/") {
		probe, cached = c.previous.bytes[fileKey]
		cached = cached && probe.failureCode == "" && probe.build.SHA256 != "" && time.Since(probe.checked) >= 0 && time.Since(probe.checked) < 6*time.Hour
		if cached {
			probe.bytesRead, probe.cacheHit = 0, true
		}
	}
	if !cached {
		if !c.readObjects[fileKey] && len(c.readObjects) >= 8 {
			return fail("binary_count_budget", "运行时达到本轮 8 个新读取文件预算")
		}
		c.readObjects[fileKey] = true
		if before.Size() > 128<<20 {
			return failBinary("binary_size_budget", "运行 PHP 文件超过 128 MiB 单文件读取上限")
		}
		if before.Size() > c.remaining {
			return failBinary("runtime_byte_budget", "源码运行时达到本轮 256 MiB 总读取预算")
		}
		sum, versions, size, readErr := streamPHP(c.ctx, &runtimeCountedReader{c, f, before.Size()})
		after, statErr := f.Stat()
		if len(versions) > 1 {
			return failBinary("binary_version_conflict", "实际运行 ELF 中出现多个不同的 PHP 版本标识")
		}
		if errors.Is(readErr, errSourceRuntimeBudget) {
			return failBinary("runtime_byte_budget", "源码运行时总读取预算耗尽")
		}
		if errors.Is(readErr, io.ErrUnexpectedEOF) {
			return failBinary("binary_not_elf", "候选运行文件没有有效 ELF 文件头")
		}
		if readErr != nil || statErr != nil || size != before.Size() || !sameRuntimeFile(before, after) {
			return failBinary("binary_read_incomplete", "运行 PHP 字节读取未完成或文件身份在读取期间变化")
		}
		if len(versions) != 1 || sum == "" {
			return failBinary("binary_version_unverified", "运行 ELF 缺少唯一的完整 PHP 版本标识")
		}
		version := ""
		for value := range versions {
			version = value
		}
		probe = runtimeByteProbe{build: RuntimeBuild{FileIdentity: result.build.FileIdentity, SHA256: sum, Version: version}, checked: time.Now().UTC(), bytesRead: remainingBefore - c.remaining}
	}
	c.current.bytes[fileKey] = probe
	result.build.FileIdentity, result.build.SHA256, result.build.Version, result.build.CheckedAt = probe.build.FileIdentity, probe.build.SHA256, probe.build.Version, probe.checked
	result.build.VersionState = "hint"
	live, liveErr := pd.statMagic("exe")
	if liveErr != nil || !sameRuntimeFile(before, live) {
		result.build.VersionState = "unknown"
		return fail("running_file_changed", "采集期间进程实际运行文件改变，未使用混合证据")
	}
	fs, err := pd.filesystem()
	if err != nil {
		return fail("root_unreadable", "无法读取 PHP 进程自身的安装元数据视图")
	}
	defer fs.Close()
	disk, diskErr := fs.Stat(strings.TrimPrefix(executable, "/"))
	if diskErr != nil && !os.IsNotExist(diskErr) && !strings.HasSuffix(p.Executable, " (deleted)") {
		return fail("executable_view_unreadable", "无法核对进程文件系统中的安装路径，未据此推断程序已替换")
	}
	current := diskErr == nil && sameRuntimeFile(before, disk) && !strings.HasSuffix(p.Executable, " (deleted)")
	metaKey := p.ExecutionScope.ID + "/" + executable
	meta, seen := c.metadata[metaKey]
	if !seen || !meta.unchanged(fs) {
		if !seen && len(c.metadata) >= 64 {
			return fail("metadata_view_budget", "源码运行时达到 64 个元数据视图预算")
		}
		meta = readPHPMeta(fs, executable, c.metadataRead)
		c.metadata[metaKey] = meta
	}
	result.build.MetadataDigest = meta.digest
	if p.ExecutionScope.Kind == "host_derived" {
		if current {
			host, hostErr := pd.host.Stat(strings.TrimPrefix(executable, "/"))
			if hostErr == nil && !os.SameFile(before, host) {
				result.binding = "isolated"
			} else if hostErr == nil && sameRuntimeFile(before, host) {
				switch meta.hostView(pd.host) {
				case "same":
					result.binding = "bound"
				case "different":
					result.binding = "isolated"
				}
			}
		}
	}
	// Deleted continuity is specific to this boot, live process, namespace and
	// content. ctime/nlink intentionally do not participate: unlink changes them.
	bindingKey := c.bootID + "/" + RuntimeProcessKey(p) + "/" + p.ExecutionScope.ID + "/" + executable
	contentKey := digest(fileObjectIdentity(before), before.ModTime().UTC().String(), strconv.FormatInt(before.Size(), 10), probe.build.SHA256)
	if !current && p.ExecutionScope.Kind == "host_derived" && c.bootID != "" && fileObjectIdentity(before) != "" && c.previous.bindings[bindingKey] == contentKey {
		result.binding = "bound"
	}
	if result.binding == "bound" && c.bootID != "" && fileObjectIdentity(before) != "" && len(c.current.bindings) < 1024 {
		c.current.bindings[bindingKey] = contentKey
	}
	result.ownershipEligible = current && p.HostExecutable
	if !current {
		result.codeState = "exe_replaced"
		return fail("runtime_stale", "实际运行的是已替换文件；版本仅为旧 ELF 线索，磁盘元数据不能证明旧实例已修复")
	}
	result.codeState = "current"
	if p.MapsState != "complete" {
		result.codeState = "unknown"
	}
	prefix := filepath.ToSlash(result.prefix) + "/"
	for _, mapping := range p.mappings {
		if mapping.Deleted && strings.HasPrefix(mapping.Path, prefix) {
			result.codeState = "lib_replaced"
		}
	}
	if meta.reason != "" {
		return fail(meta.reason, "PHP 版本佐证缺失、冲突或读取失败："+meta.reason)
	}
	if meta.version != result.build.Version {
		result.build.VersionState = "conflict"
		return fail("metadata_version_conflict", "运行 ELF 与同一安装前缀的 PHP 元数据版本不一致")
	}
	if p.ExecutionScope.Kind == "host_derived" && result.binding != "bound" {
		if result.binding == "isolated" {
			return fail("scope_view_diverged", "已观测到进程私有文件与主机安装文件不同，不能使用主机安装的修复结论")
		}
		return fail("scope_binding_unknown", "尚无法核对该进程是否属于主机安装，不能据此声称它已隔离或已修复")
	}
	viewKey := digest(fileKey, p.ExecutionScope.ID, meta.digest, result.build.Method)
	view, exists := c.previous.views[viewKey]
	if !exists || view.SHA256 != probe.build.SHA256 {
		view = result.build
		view.VersionState, view.ReasonCode, view.Reason = "corroborated", "", "实际运行 ELF 与进程安装元数据一致；发行来源、本地补丁和构建选项尚未核验"
	}
	view.CheckedAt = probe.checked
	if len(c.current.views) < 64 {
		c.current.views[viewKey] = view
	}
	result.build = view
	return result
}

package vuln

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"donghuang/internal/inventory"
	"donghuang/internal/workload"
)

// Public key fingerprint was retrieved from the vendor's fixed HTTPS URL:
// mirrors.aliyun.com/alinux/3/RPM-GPG-KEY-ALINUX-3. The RPM header contains a
// signer hint, not proof that installed files or the header were verified.
var alinuxSigner = regexp.MustCompile(`(?i)\bKey ID ([0-9a-f]{16})$`)
var alinuxReleaseTag = regexp.MustCompile(`(^|[.+])(?:al8|alinux3)(?:[.+]|$)`)
var rpmPackageName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9+_.-]{0,150}$`)
var kernelVersionBranch = regexp.MustCompile(`^([0-9]+)\.([0-9]+)(?:\.[0-9]+)*$`)
var kernelReleaseScheme = regexp.MustCompile(`^[0-9]+(?:\.[0-9]+)*\.al8(?:\.[0-9]+)*$`)

type AlinuxMatchOptions struct {
	OriginComplete        bool
	KernelCatalogComplete bool
	KernelThresholds      map[string]AlinuxThresholdProof
	Lines                 *DistroMatch // collects what the installed packages already answer
}

func alinuxMatchOptions(options []AlinuxMatchOptions) AlinuxMatchOptions {
	if len(options) > 0 {
		return options[0]
	}
	return AlinuxMatchOptions{OriginComplete: true, KernelCatalogComplete: true}
}

func kernelBranchKey(version string) string {
	evr, err := ParseRPMEVR(version)
	if err != nil || !kernelReleaseScheme.MatchString(evr.Release) {
		return ""
	}
	parts := kernelVersionBranch.FindStringSubmatch(evr.Version)
	if len(parts) != 3 {
		return ""
	}
	major, e1 := strconv.ParseUint(parts[1], 10, 32)
	minor, e2 := strconv.ParseUint(parts[2], 10, 32)
	if e1 != nil || e2 != nil {
		return ""
	}
	return fmt.Sprintf("%d.%d/%d/al8", major, minor, evr.Epoch)
}

func alinuxProvenance(p inventory.Package, origins map[string]AlinuxOrigin) (AlinuxOrigin, string) {
	if p.Module != "" || strings.Contains(p.Version, ".module+") {
		return AlinuxOrigin{}, "module_unverified"
	}
	if p.Vendor != "Alibaba Cloud" && p.Vendor != "Alibaba" {
		return AlinuxOrigin{}, "package_provenance_unknown"
	}
	match := alinuxSigner.FindStringSubmatch(p.Signature)
	if len(match) != 2 || strings.ToLower(match[1]) != "53fe0598cac33616" {
		return AlinuxOrigin{}, "package_provenance_unknown"
	}
	evr, err := ParseRPMEVR(p.Version)
	if err != nil {
		return AlinuxOrigin{}, "version_unverified"
	}
	if !alinuxReleaseTag.MatchString(evr.Release) {
		return AlinuxOrigin{}, "package_provenance_unknown"
	}
	origin, ok := origins[alinuxPackageKey(p)]
	if origin.Ambiguous {
		return origin, "repository_identity_conflict"
	}
	if !ok || origin.PackageSHA256 == "" || len(origin.SourceHashes) == 0 {
		return origin, "repository_membership_unknown"
	}
	return origin, ""
}

const oldKernelRemediation = "核对当前运行和默认启动内核；旧内核未运行仍有回退启动风险，确认备选启动与业务恢复方案后再移除旧版本"

func kernelSource(p inventory.Package) bool { return p.Source == "kernel" || p.Source == "kernel-rt" }

type alinuxThreshold struct {
	Advisory AlinuxAdvisory
	Package  AlinuxPackage
}

// Alinux matches only published vendor fixes. No matching advisory never means
// the package is safe. Runtime checks and target coverage are attached separately.
func Alinux(ctx context.Context, rows []AlinuxAdvisory, src Source, s inventory.Snapshot, origins map[string]AlinuxOrigin, supplied ...AlinuxMatchOptions) ([]Finding, []Coverage, error) {
	if s.OS["ID"] != "alinux" || s.OS["VERSION_ID"] != "3" {
		return nil, nil, fmt.Errorf("尚未支持该 Alinux 发行版")
	}
	if src.State != "ready" && src.State != "imported" {
		return nil, []Coverage{{Kind: "source_gap", Path: "alinux", Component: "Alinux安全公告源", State: "unchecked", ReasonCode: "feed_unavailable", Detail: "本轮安全公告不可用，未执行逐组件适用性判定"}}, nil
	}
	options := alinuxMatchOptions(supplied)
	byPackage := map[string]map[string][]alinuxThreshold{}
	combinations := 0
	for n, ad := range rows {
		if n%32 == 0 {
			if err := workload.Checkpoint(ctx, "建立 Alinux 精确包公告索引"); err != nil {
				return nil, nil, err
			}
		}
		ids := ad.CVEs
		if len(ids) == 0 {
			if ad.Type != "security" {
				continue
			}
			ids = []string{ad.ID}
		}
		for _, p := range ad.Packages {
			key := p.Name + "/" + p.Arch
			if byPackage[key] == nil {
				byPackage[key] = map[string][]alinuxThreshold{}
			}
			for _, id := range ids {
				combinations++
				if combinations > 250000 {
					return nil, nil, fmt.Errorf("Alinux announcement matching index exceeds budget")
				}
				byPackage[key][id] = append(byPackage[key][id], alinuxThreshold{ad, p})
			}
		}
	}
	out := []Finding{}
	coverage := []Coverage{}
	versions := map[string]map[string]bool{}
	kernels := map[string][]inventory.Package{} // builds that stand side by side
	for _, p := range s.Packages {
		key := p.Name + "/" + p.Architecture
		if versions[key] == nil {
			versions[key] = map[string]bool{}
		}
		if kernelSource(p) && !versions[key][p.Version] {
			kernels[key] = append(kernels[key], p)
		}
		versions[key][p.Version] = true
	}
	links := linkPackages(s, "alinux")
	appendPackage := func(p inventory.Package, running bool) error {
		matches := byPackage[p.Name+"/"+p.Architecture]
		origin, reason := alinuxProvenance(p, origins)
		if reason == "repository_membership_unknown" && (!options.OriginComplete || p.Source == "kernel" && !options.KernelCatalogComplete) {
			reason = "origin_index_unavailable"
		}
		if reason == "" && p.Source == "kernel" && kernelBranchKey(p.Version) == "" {
			reason = "kernel_branch_unverified"
		}
		if reason != "" || len(matches) == 0 {
			if reason == "" {
				reason = "no_published_fix_record"
			}
			path := "alinux"
			if running {
				path = "alinux_kernel"
			}
			coverage = append(coverage, alinuxComponentGap(s, p, path, reason, matches, src, origin))
			return nil
		}
		if len(matches) == 0 {
			return nil
		}
		ids := []string{}
		for id := range matches {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		for _, id := range ids {
			f := alinuxFinding(links, p, id, matches[id], src, origins, options)
			if running {
				f.Path, f.SubjectKind = "alinux_kernel", "running_kernel"
				f.ID = identity("alinux_kernel", s.Kernel.SubjectKey, id)
				f.RuntimeTargetKeys = []string{s.Kernel.SubjectKey}
				f.EvidenceIDs = appendUnique(f.EvidenceIDs, s.Kernel.EvidenceID)
				f.AssetIDs, f.DirectAssetIDs, f.IndirectAssetIDs = nil, nil, nil
				f.RuntimeStale = false
				f.RuntimeDisposition = "running"
				f.Remediation = "安装发行版修复内核并在维护窗口重启主机；只升级磁盘包不会修复当前运行内核，重启后重新扫描"
				if f.Status == "affected" && inventory.CollectionComplete(s, "packages", "owners", "kernel") {
					for _, image := range s.Kernel.Images {
						candidate := image.Package
						if candidate == nil || !image.BootEntry || candidate.Name != p.Name || candidate.Architecture != p.Architecture || candidate.Version == p.Version {
							continue
						}
						trial := alinuxFinding(links, *candidate, id, matches[id], src, origins, options)
						if trial.Status != "not_affected" {
							continue
						}
						ready := s.Kernel.DefaultState == "verified" && s.Kernel.DefaultPackage != nil && s.Kernel.DefaultPackage.Name == candidate.Name && s.Kernel.DefaultPackage.Version == candidate.Version && s.Kernel.DefaultPackage.Architecture == candidate.Architecture
						cmp, _ := CompareRPM(candidate.Version, f.PendingKernelVersion)
						if f.PendingKernelVersion == "" || ready && !f.KernelRestartReady || ready == f.KernelRestartReady && cmp > 0 {
							f.PendingKernelVersion, f.KernelRestartReady = candidate.Version, ready
						}
					}
					if f.PendingKernelVersion != "" {
						f.Command = ""
						f.Reason += "；已安装可覆盖此公告的内核 " + f.PendingKernelVersion + "，当前运行内核尚未切换"
						f.Remediation = "修复内核已安装；先核对默认启动项，在维护窗口安排整机重启，重启后复扫当前运行内核"
					}
				}
			} else {
				f.SubjectKind = "installed_package"
				if kernelSource(p) {
					if s.Kernel != nil && s.Kernel.State == "verified" {
						f.HostSubjectKey = s.Kernel.SubjectKey
					}
				}
				if inventory.KernelPackage(p) {
					f.RuntimeDisposition = "unverified"
					if k := s.Kernel; k != nil && k.State == "verified" && k.Package != nil {
						f.RuntimeDisposition = "dormant"
						if k.Package.Version == p.Version && k.Package.Architecture == p.Architecture {
							f.RuntimeDisposition = "running"
						}
						if k.DefaultState == "verified" && k.DefaultPackage != nil && k.DefaultPackage.Version == p.Version && k.DefaultPackage.Architecture == p.Architecture && f.RuntimeDisposition != "running" {
							f.RuntimeDisposition = "default_boot"
						}
					}
					f.Remediation = oldKernelRemediation
				}
				if f.Status == "affected" {
					// A new kernel is installed beside the old one, which keeps its
					// files. No upgrade changes the old build any more.
					for _, other := range kernels[p.Name+"/"+p.Architecture] {
						if newer, err := CompareRPM(other.Version, p.Version); err != nil || newer <= 0 {
							continue
						}
						if trial := alinuxFinding(links, other, id, matches[id], src, origins, options); trial.Status != "not_affected" && !fixInstalled(&trial) {
							continue
						}
						if higher, err := CompareRPM(other.Version, f.PendingKernelVersion); f.PendingKernelVersion == "" || err == nil && higher > 0 {
							f.PendingKernelVersion = other.Version
						}
					}
					if f.PendingKernelVersion != "" {
						f.Command = ""
						f.Reason += "；包含修复的内核 " + f.PendingKernelVersion + " 已并存安装，此旧版本仍在磁盘上"
						f.Remediation = oldKernelRemediation
					}
				}
				if len(versions[p.Name+"/"+p.Architecture]) > 1 && !kernelSource(p) && f.Status == "not_affected" {
					f.Status, f.ReasonCode, f.Reason = "unknown", "duplicate_installed_versions", "同名同架构存在多个已安装版本，需逐实例核验，不能用一个新版本覆盖旧版本"
				}
			}
			// Settled first: the budget is for records somebody has to read.
			if !running && options.Lines.settleFinding(p, &f) {
				continue
			}
			out = append(out, f)
			if len(out) > 50000 {
				return fmt.Errorf("Alinux findings exceed budget")
			}
		}
		return nil
	}
	unmatched, untrusted := 0, 0
	for i, p := range s.Packages {
		if p.Name == "gpg-pubkey" {
			continue
		}
		if i%32 == 0 {
			if err := workload.Checkpoint(ctx, "匹配 Alinux 官方修复与精确包来源"); err != nil {
				return nil, nil, err
			}
		}
		if len(byPackage[p.Name+"/"+p.Architecture]) == 0 {
			unmatched++
		}
		if _, reason := alinuxProvenance(p, origins); reason != "" {
			untrusted++
		}
		if err := appendPackage(p, false); err != nil {
			return nil, nil, err
		}
	}
	coverage = append(coverage, Coverage{Path: "alinux", Component: "已发布修复覆盖范围", State: "partial", Detail: fmt.Sprintf("范围为 Alinux 3 x86_64 的 os/updates 及中央公告明确列出的 plus 内核源码包；%d 个安装包无精确公告记录，%d 个包来源或模块分支尚未核验；其余 plus、未披露漏洞与未发布修复仍未覆盖", unmatched, untrusted), Records: len(s.Packages)})
	if k := s.Kernel; k != nil && k.State == "verified" && k.Package != nil && k.SubjectKey != "" {
		if err := appendPackage(*k.Package, true); err != nil {
			return nil, nil, err
		}
		if len(byPackage[k.Package.Name+"/"+k.Package.Architecture]) == 0 {
			coverage = append(coverage, Coverage{Path: "alinux_kernel", Component: "运行内核", State: "unchecked", Detail: "公告未列出运行内核的精确二进制包名及架构，不能推断不受影响", TargetKeys: []string{k.SubjectKey}})
		}
		if k.DefaultState != "verified" {
			coverage = append(coverage, Coverage{Path: "alinux_kernel", Component: "默认启动内核", State: "unchecked", Detail: k.BootDetail})
		}
		unknownImages := 0
		for _, image := range k.Images {
			if image.Package == nil {
				unknownImages++
			}
		}
		if unknownImages > 0 {
			coverage = append(coverage, Coverage{Path: "alinux_kernel", Component: "备用/救援内核镜像", State: "unchecked", Detail: "存在无法确认RPM归属的启动镜像（包括救援副本）；其修复状态未知", Records: unknownImages})
		}
	} else {
		detail := "运行内核尚未采集"
		if k != nil {
			detail = k.Detail
		}
		coverage = append(coverage, Coverage{Path: "alinux_kernel", Component: "运行内核", State: "unchecked", Detail: detail})
	}
	return out, coverage, nil
}

func alinuxFinding(links *packageLinks, p inventory.Package, id string, thresholds []alinuxThreshold, src Source, origins map[string]AlinuxOrigin, supplied ...AlinuxMatchOptions) Finding {
	options := alinuxMatchOptions(supplied)
	f := links.finding(p, id, "alinux", "unknown", "尚未取得可比较的修复版本", "")
	f.SourcePackage, f.SourceVersion = p.Source, p.Version
	f.RecordKind = "cve"
	if !cvePattern.MatchString(id) {
		f.RecordKind = "advisory"
	}
	f.EvidenceIDs = []string{rpmEvidenceID(p)}
	origin, reason := alinuxProvenance(p, origins)
	if reason != "" {
		f.ReasonCode = reason
	}
	below, atOrAbove, invalid, modular := false, false, false, false
	applicable := 0
	fixMissing, fixConflict := false, false
	fixes := []string{}
	for _, item := range thresholds {
		fixed := item.Package.EVR()
		_, versionErr := ParseRPMEVR(fixed)
		invalid = invalid || versionErr != nil
		modular = modular || item.Package.Modular || strings.Contains(item.Package.Release, ".module+")
		if versionErr == nil && (p.Source != "kernel" || kernelBranchKey(p.Version) != "" && kernelBranchKey(p.Version) == kernelBranchKey(fixed)) {
			applicable++
			fixes = appendUnique(fixes, fixed)
			if containsString(origin.Repositories, "plus-kernel") {
				proof, found := options.KernelThresholds[kernelThresholdKey(item.Package.Name, fixed, item.Package.Arch, item.Package.Filename)]
				fixMissing = fixMissing || !found || proof.SourcePackage != "kernel" || !containsString(origin.SourceHashes, proof.SourceSHA256)
				fixConflict = fixConflict || proof.Ambiguous
			}
			cmp, err := CompareRPM(p.Version, fixed)
			if err != nil {
				invalid = true
			} else if cmp < 0 {
				below = true
			} else {
				atOrAbove = true
			}
		}
		if severityWeight(severity(item.Advisory.Severity)) > severityWeight(f.Severity) {
			f.Severity = severity(item.Advisory.Severity)
		}
		if f.Summary == "" {
			f.Summary = item.Advisory.Summary
		}
		if len(f.References) < 16 {
			f.References = append(f.References, Reference{URL: src.URL, Title: item.Advisory.ID, Retrieved: src.Retrieved, SHA256: src.SHA256, Excerpt: item.Advisory.ID + " " + id + " " + item.Package.Name + "." + item.Package.Arch + " fixed EVR=" + fixed})
		}
	}
	for _, sha := range origin.SourceHashes {
		f.OriginHashes = appendUnique(f.OriginHashes, sha)
	}
	switch {
	case src.State != "ready" && src.State != "imported":
		f.ReasonCode = "feed_unavailable"
	case modular:
		f.ReasonCode = "module_unverified"
	case invalid:
		f.ReasonCode = "version_unverified"
	case f.ReasonCode != "":
	case p.Source == "kernel" && applicable == 0:
		f.ReasonCode = "kernel_branch_uncovered"
	case fixConflict:
		f.ReasonCode = "kernel_fix_identity_conflict"
	case fixMissing:
		f.ReasonCode = "kernel_fix_unverified"
	case below && atOrAbove:
		f.ReasonCode = "fix_branch_ambiguous"
	case below:
		f.Status, f.ReasonCode = "affected", "vendor_fix_available"
	case atOrAbove:
		f.Status, f.ReasonCode = "not_affected", "vendor_fix_installed"
	default:
		f.ReasonCode = "version_unverified"
	}
	sort.Slice(fixes, func(i, j int) bool { cmp, err := CompareRPM(fixes[i], fixes[j]); return err == nil && cmp < 0 })
	if len(fixes) > 0 {
		f.Fixed = fixes[len(fixes)-1]
	}
	words := map[string]string{
		"feed_unavailable":              "本轮官方公告不可用或过期，不能确认适用性",
		"module_unverified":             "安装包或公告属于尚未核验的模块流，不能套用其他分支阈值",
		"package_provenance_unknown":    "软件包厂商、官方签名线索或发行版标签不匹配，官方回补阈值适用性未知",
		"repository_membership_unknown": "当前已支持的官方构建索引未确认该构建；未命中不等于恶意或不受影响",
		"repository_identity_conflict":  "同一精确构建在官方索引出现不同摘要，来源冲突需核验",
		"kernel_branch_uncovered":       "该公告未列出本机内核所属版本分支，不能跨分支推断已修复",
		"kernel_fix_unverified":         "中央公告的修复文件尚未在内核仓库核验，可能是历史文件清理或镜像同步时差",
		"kernel_fix_identity_conflict":  "中央公告修复文件对应多个不同构建摘要，适用性需核验",
		"version_unverified":            "安装版本或公告EVR缺失/无效，不能进行修复版本比较",
		"fix_branch_ambiguous":          "同一漏洞存在多个修复阈值，安装版本位于阈值之间，分支尚未核验",
		"vendor_fix_available":          "官方版本成员及来源线索一致，安装EVR低于全部适用修复阈值",
		"vendor_fix_installed":          "官方版本成员及来源线索一致，安装EVR已达到全部适用修复阈值；运行态另行核验",
	}
	f.Reason = words[f.ReasonCode]
	if f.Status == "not_affected" && f.RuntimeStale {
		f.Status, f.ReasonCode, f.Reason = "unknown", "runtime_stale", "磁盘包已升级但关联进程仍映射旧文件，重启服务后复扫"
	}
	if f.Status == "not_affected" && links.runtimeUnknown(p) {
		f.Status, f.ReasonCode, f.Reason = "unknown", "runtime_unverified", "关联运行文件无法核验，不能仅凭磁盘包确认修复"
	}
	f.Remediation = "核对发行版公告并安装修复包，在维护窗口重启受影响服务后重新扫描"
	if f.Fixed != "" {
		f.Remediation += "；公告修复目标：" + f.Fixed
	}
	if rpmPackageName.MatchString(p.Name) {
		f.Command = "sudo dnf upgrade --security " + p.Name + "." + p.Architecture
	}
	return f
}

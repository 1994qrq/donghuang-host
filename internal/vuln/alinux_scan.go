package vuln

import (
	"context"
	"donghuang/internal/inventory"
	"donghuang/internal/workload"
)

func DistroPath(path string) bool { return path == "ubuntu" || path == "debian" || path == "alinux" }

func (e *Engine) scanAlinux(ctx context.Context, s inventory.Snapshot, o Options, previous []Finding, out *Snapshot, progress func(string)) (*DistroMatch, bool) {
	gap := func(detail string) {
		out.Warnings = append(out.Warnings, detail)
		out.Coverage = append(out.Coverage, Coverage{Path: "alinux", Component: "Alinux系统包", State: "unchecked", Detail: detail, Records: len(s.Packages)})
	}
	if s.OS["VERSION_ID"] != "3" {
		gap("该Alinux主版本尚未核验安全回补来源")
		return nil, false
	}
	if s.Kernel == nil || s.Kernel.Architecture != "x86_64" {
		gap("目前仅核验Alinux3 x86_64；当前架构缺失或未覆盖")
		return nil, false
	}
	if !o.Online {
		gap("Alinux离线来源尚未导入完整的公告与仓库摘要链；本轮不确认安全")
		return nil, false
	}
	wanted := map[string]bool{}
	for _, p := range s.Packages {
		wanted[p.Name] = true
	}
	if s.Kernel.Package != nil {
		wanted[s.Kernel.Package.Name] = true
	}
	rows, sources, stats, err := e.Fetcher.AlinuxFeed(ctx, s.Kernel.Architecture, wanted)
	out.Sources = append(out.Sources, sources...)
	if err != nil {
		gap("Alinux官方公告不可用：" + err.Error())
		return nil, false
	}
	src := Source{}
	for _, source := range sources {
		if source.ID == "alinux:updates" {
			src = source
		}
	}
	progress("正在核对 Alinux 官方仓库的精确构建身份")
	origins, originSources := e.Fetcher.AlinuxOrigins(ctx, s.Kernel.Architecture, s.Packages)
	out.Sources = append(out.Sources, originSources...)
	readyOrigins := map[string]bool{}
	for _, source := range originSources {
		if source.State == "ready" && (source.ID == "alinux:os-primary" || source.ID == "alinux:updates-primary") {
			readyOrigins[source.ID] = true
		}
		if source.State != "ready" {
			out.Warnings = append(out.Warnings, "Alinux包来源核验不完整："+source.Detail)
		}
	}
	complete := len(readyOrigins) == 2
	if !complete {
		out.Coverage = append(out.Coverage, Coverage{Kind: "source_gap", Path: "alinux", Component: "Alinux构建来源索引", State: "unchecked", ReasonCode: "origin_index_unavailable", Detail: "至少一个官方构建索引未获取完整；未找到的组件记为未核对，不解释为官方未收录"})
	}
	progress("正在流式核对 plus 内核构建及中央公告修复文件")
	kernelOrigins, kernelThresholds, kernelSources, kernelErr := e.Fetcher.AlinuxKernelOrigins(ctx, s.Packages, rows, src.SHA256)
	out.Sources = append(out.Sources, kernelSources...)
	if kernelErr != nil {
		out.Warnings = append(out.Warnings, "plus内核来源未核验："+kernelErr.Error())
		out.Coverage = append(out.Coverage, Coverage{Kind: "source_gap", Path: "alinux_kernel", Component: "plus内核构建与修复阈值", State: "unchecked", ReasonCode: "origin_index_unavailable", Detail: kernelErr.Error()})
	}
	for key, value := range kernelOrigins {
		old := origins[key]
		value.Ambiguous = value.Ambiguous || old.Ambiguous || old.PackageSHA256 != "" && old.PackageSHA256 != value.PackageSHA256
		for _, sha := range old.SourceHashes {
			value.SourceHashes = appendUnique(value.SourceHashes, sha)
		}
		for _, repo := range old.Repositories {
			value.Repositories = appendUnique(value.Repositories, repo)
		}
		origins[key] = value
	}
	lines := newDistroMatch("alinux", src, s, previous)
	findings, coverage, err := Alinux(ctx, rows, src, s, origins, AlinuxMatchOptions{OriginComplete: complete, KernelCatalogComplete: kernelErr == nil, KernelThresholds: kernelThresholds, Lines: lines})
	workload.Release(ctx)
	if err != nil {
		gap("Alinux匹配未完成：" + err.Error())
		return nil, false
	}
	out.Findings = append(out.Findings, findings...)
	out.Coverage = append(out.Coverage, coverage...)
	if stats.Hotfix > 0 {
		out.Coverage = append(out.Coverage, Coverage{Path: "alinux_kernel", Component: "热补丁公告", State: "unchecked", Detail: "热补丁公告未套用基础内核阈值；已安装livepatch的具体修复效果需独立核验", Records: stats.Hotfix})
	}
	for _, c := range coverage {
		if c.Kind == "component_gap" {
			out.Warnings = appendUnique(out.Warnings, "部分组件的公告适用性尚未判定，详见目标覆盖；未判定公告不是已确认漏洞数量")
			break
		}
	}
	if src.State != "ready" && src.State != "imported" {
		return nil, false // nothing was compared
	}
	return lines, src.State == "ready"
}

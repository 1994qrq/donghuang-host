package vuln

import (
	"context"
	"sort"
	"strings"
	"time"

	"donghuang/internal/inventory"
)

// GroupFindings is a presentation/correlation view. Raw findings remain intact
// for exports, version matching and auditable per-binary conclusions.
func GroupFindings(raw []Finding, s inventory.Snapshot, proofSets ...[]Coverage) []Finding {
	var proofs []Coverage
	for _, set := range proofSets {
		proofs = append(proofs, set...)
	}
	core, _ := BuildGroupCore(context.Background(), raw, GroupInventoryInput(s))
	view, _ := FinalizeGroupCore(context.Background(), core, RuntimeGroupInput(s, proofs))
	return view.Materialize()
}

type groupPreparer struct {
	packages                   map[string]inventory.Package
	direct, indirect, carriers map[string][]string
	assets                     map[string]GroupAsset
}

func prepareGroups(s GroupInventory) groupPreparer {
	packages := map[string]inventory.Package{}
	direct, indirect := map[string][]string{}, map[string][]string{}
	assets := map[string]GroupAsset{}
	carriers := map[string][]string{}
	for _, p := range s.Packages {
		packages[p.Name] = p
	}
	for _, a := range s.Assets {
		assets[a.ID] = a
		for _, p := range a.Packages {
			direct[p.Name] = appendUnique(direct[p.Name], a.ID)
		}
		for _, p := range a.RuntimePackages {
			indirect[p.Name] = appendUnique(indirect[p.Name], a.ID)
		}
		for _, d := range a.Dependencies {
			if d.VersionKind == "installed" {
				key := d.Ecosystem + "/" + d.Name + "/" + d.Version
				carriers[key] = appendUnique(carriers[key], a.ID)
			}
		}
	}
	return groupPreparer{packages: packages, direct: direct, indirect: indirect, carriers: carriers, assets: assets}
}

func (p groupPreparer) prepare(original Finding) (Finding, string) {
	packages, direct, indirect, carriers, assets := p.packages, p.direct, p.indirect, p.carriers, p.assets
	f := original
	f.DirectAssetIDs = append([]string{}, original.DirectAssetIDs...)
	f.IndirectAssetIDs = append([]string{}, original.IndirectAssetIDs...)
	// A restarted service listens on a new socket and so has a new asset
	// ID. Follow the dependency to the services that carry it now rather
	// than leave the finding pointing at nothing until the next scan.
	current := []string{}
	for _, version := range strings.Split(f.Installed, " / ") {
		for _, id := range carriers[f.Ecosystem+"/"+f.Component+"/"+version] {
			current = appendUnique(current, id)
		}
	}
	if len(current) > 0 && f.AppInstallationID == "" && f.ReasonCode != "legacy_app_subject" {
		f.AssetIDs, f.DirectAssetIDs, f.IndirectAssetIDs = current, nil, nil
	}
	if f.Path == "ubuntu" || f.Path == "debian" {
		if f.SourcePackage == "" {
			if p, ok := packages[f.Component]; ok {
				f.SourcePackage, f.SourceVersion = SourcePackage(p.Name, p.Version, p.Source)
			}
		}
		f.DirectAssetIDs, f.IndirectAssetIDs = append([]string{}, direct[f.Component]...), append([]string{}, indirect[f.Component]...)
	} else if f.Path == "recent_ai" && (f.Ecosystem == "ubuntu" || f.Ecosystem == "debian" || f.Ecosystem == "alinux") {
		names := []string{}
		for _, id := range f.AssetIDs {
			a := assets[id]
			for _, group := range []struct {
				packages []inventory.Package
				direct   bool
			}{{a.Packages, true}, {a.RuntimePackages, false}} {
				for _, p := range group.packages {
					source, _ := SourcePackage(p.Name, p.Version, p.Source)
					if source == f.Component || assetComponent(inventory.Asset{Packages: []inventory.Package{p}}) == f.Component {
						names = appendUnique(names, source)
						if group.direct {
							f.DirectAssetIDs = appendUnique(f.DirectAssetIDs, id)
						} else {
							f.IndirectAssetIDs = appendUnique(f.IndirectAssetIDs, id)
						}
					}
				}
			}
		}
		if len(names) == 1 {
			f.SourcePackage = names[0]
		}
	} else if len(f.DirectAssetIDs) == 0 && len(f.IndirectAssetIDs) == 0 {
		f.DirectAssetIDs = append([]string{}, f.AssetIDs...)
	}
	key := f.ID
	if f.Path == "upstream_runtime" && f.Component != "" && f.Vulnerability != "" {
		key = identity("runtime-display-group-v1", f.Path, f.Ecosystem, f.Component, f.Vulnerability)
	} else if f.SourcePackage != "" && f.Vulnerability != "" && f.Path != "alinux_kernel" {
		key = identity("source", f.Ecosystem, f.SourcePackage, f.Vulnerability)
		if f.Status == "removed" {
			key = identity("removed", key)
		}
	}
	return f, key
}

func BuildGroupCore(ctx context.Context, raw []Finding, s GroupInventory) (*FindingCore, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return buildPreparedGroupCore(ctx, raw, prepareGroups(s))
}

func buildPreparedGroupCore(ctx context.Context, raw []Finding, prepared groupPreparer) (*FindingCore, error) {
	assets := prepared.assets
	groups := map[string]*Finding{}
	groupMembers := map[string][]groupMemberRef{}
	for index, original := range raw {
		if index%64 == 0 && ctx.Err() != nil {
			return nil, ctx.Err()
		}
		f, key := prepared.prepare(original)
		groupMembers[key] = append(groupMembers[key], groupMemberRef{index: index, source: f.SourcePackage, assets: f.AssetIDs})
		member := PackageAssessment{ID: f.ID, Name: f.Component, Installed: f.Installed, Fixed: f.Fixed, Status: f.Status, Reason: f.Reason, RuntimeDisposition: f.RuntimeDisposition}
		f.MemberIDs, f.ReasonCodes = []string{f.ID}, []string{f.ReasonCode}
		f.Packages = []PackageAssessment{}
		if DistroPath(f.Path) || f.Path == "alinux_kernel" {
			f.Packages = append(f.Packages, member)
		}
		if g := groups[key]; g != nil {
			g.NeedsRevalidation = g.NeedsRevalidation || f.NeedsRevalidation
			if f.NeedsRevalidation && statusRank(f.LastConfirmedStatus) > statusRank(g.LastConfirmedStatus) {
				g.LastConfirmedStatus, g.LastConfirmedAt = f.LastConfirmedStatus, f.LastConfirmedAt
			}
			// A group is repaired when its last open member was.
			if f.RepairedAt.IsZero() || g.RepairedAt.IsZero() {
				g.RepairedAt = time.Time{}
			} else if f.RepairedAt.After(g.RepairedAt) {
				g.RepairedAt = f.RepairedAt
			}
			if g.RuntimeDisposition != f.RuntimeDisposition {
				g.RuntimeDisposition = "mixed"
			}
			if statusRank(f.Status) > statusRank(g.Status) || f.Status == g.Status && reasonWeight(f.ReasonCode) > reasonWeight(g.ReasonCode) {
				g.Status, g.Reason, g.ReasonCode, g.Remediation = f.Status, f.Reason, f.ReasonCode, f.Remediation
			}
			if severityWeight(f.Severity) > severityWeight(g.Severity) {
				g.Severity = f.Severity
			}
			g.KEV, g.RuntimeStale = g.KEV || f.KEV, g.RuntimeStale || f.RuntimeStale
			g.RuntimeScopeUnknown = g.RuntimeScopeUnknown || f.RuntimeScopeUnknown
			for _, key := range f.RuntimeTargetKeys {
				g.RuntimeTargetKeys = appendUnique(g.RuntimeTargetKeys, key)
			}
			for _, key := range f.PendingRuntimeProcesses {
				g.PendingRuntimeProcesses = appendRuntimeObservation(g.PendingRuntimeProcesses, key)
			}
			if f.EPSS != nil && (g.EPSS == nil || *f.EPSS > *g.EPSS) {
				g.EPSS = f.EPSS
			}
			for _, pair := range []struct {
				dst *[]string
				src []string
			}{{&g.AssetIDs, f.AssetIDs}, {&g.RuntimeComponentIDs, f.RuntimeComponentIDs}, {&g.DirectAssetIDs, f.DirectAssetIDs}, {&g.IndirectAssetIDs, f.IndirectAssetIDs}, {&g.MemberIDs, f.MemberIDs}, {&g.EvidenceIDs, f.EvidenceIDs}, {&g.ReasonCodes, f.ReasonCodes}, {&g.Aliases, f.Aliases}} {
				for _, v := range pair.src {
					*pair.dst = appendUnique(*pair.dst, v)
				}
			}
			g.Packages = append(g.Packages, f.Packages...)
			for _, id := range f.CoverageIDs {
				g.CoverageIDs = appendUnique(g.CoverageIDs, id)
			}
			if DistroPath(f.Path) && g.Path == "recent_ai" {
				g.Path = f.Path
				g.Command = f.Command
			}
			for _, r := range f.References {
				exists := false
				for _, have := range g.References {
					exists = exists || have.URL == r.URL && have.SHA256 == r.SHA256 && have.Excerpt == r.Excerpt
				}
				if !exists {
					g.References = append(g.References, r)
				}
			}
			if f.FirstSeen.Before(g.FirstSeen) {
				g.FirstSeen = f.FirstSeen
			}
			if f.LastSeen.After(g.LastSeen) {
				g.LastSeen = f.LastSeen
			}
		} else {
			// Merged members only read these slices. Clone once for the member
			// retained as a group, before any later merge can append into it.
			f.AssetIDs = append([]string{}, f.AssetIDs...)
			f.Aliases = append([]string{}, f.Aliases...)
			f.EvidenceIDs = append([]string{}, f.EvidenceIDs...)
			f.References = append([]Reference{}, f.References...)
			f.Conditions = append([]Condition{}, f.Conditions...)
			f.CoverageIDs = append([]string{}, f.CoverageIDs...)
			f.RuntimeTargetKeys = append([]string{}, f.RuntimeTargetKeys...)
			f.RuntimeComponentIDs = append([]string{}, f.RuntimeComponentIDs...)
			f.PendingRuntimeProcesses = append([]RuntimeObservation{}, f.PendingRuntimeProcesses...)
			f.ID = key
			group := f
			groups[key] = &group
		}
	}
	core := &FindingCore{entries: make([]groupCoreEntry, 0, len(groups)), assets: assets, byID: make(map[string]int, len(groups))}
	for _, g := range groups {
		if len(core.entries)%64 == 0 && ctx.Err() != nil {
			return nil, ctx.Err()
		}
		entry := groupCoreEntry{finding: *g}
		if g.Path == "upstream_runtime" {
			for i, ref := range groupMembers[g.ID] {
				entry.members = append(entry.members, raw[ref.index])
				ref.index = i
				entry.refs = append(entry.refs, ref)
			}
		} else {
			finishDisplayGroup(&entry.finding, raw, groupMembers[g.ID], assets)
		}
		core.byID[g.ID] = len(core.entries)
		core.entries = append(core.entries, entry)
	}
	return core, nil
}

func finishDisplayGroup(g *Finding, raw []Finding, refs []groupMemberRef, assets map[string]GroupAsset) {
	if g.SourcePackage != "" {
		g.Component = g.SourcePackage
	}
	ind := []string{}
	for _, id := range g.IndirectAssetIDs {
		if !containsString(g.DirectAssetIDs, id) {
			ind = append(ind, id)
		}
	}
	g.IndirectAssetIDs = ind
	versions, fixes := []string{}, []string{}
	for _, p := range g.Packages {
		versions = appendUnique(versions, p.Installed)
		if p.Fixed != "" {
			fixes = appendUnique(fixes, p.Fixed)
		}
	}
	sort.Strings(versions)
	sort.Strings(fixes)
	if len(versions) > 0 {
		g.Installed = strings.Join(versions, " / ")
		g.Fixed = strings.Join(fixes, " / ")
	}
	allFixed := len(g.Packages) > 0
	for _, p := range g.Packages {
		allFixed = allFixed && p.Status == "not_affected"
	}
	if allFixed {
		var prepared []Finding
		for _, ref := range refs {
			member := raw[ref.index]
			if DistroPath(member.Path) || member.Status == "not_affected" {
				continue
			}
			// Materialize members only for actual cross-source comparisons.
			if prepared == nil {
				prepared = make([]Finding, 0, len(refs))
				for _, r := range refs {
					f := raw[r.index]
					f.SourcePackage = r.source
					f.AssetIDs = r.assets
					prepared = append(prepared, f)
				}
			}
			member.SourcePackage, member.AssetIDs = ref.source, ref.assets
			if !DistroCoversMember(member, prepared) {
				allFixed = false
				break
			}
		}
	}
	if allFixed {
		g.Status = "not_affected"
		g.ReasonCode = "distro_confirmed"
		g.Reason = "本机二进制包均有发行版不受影响结论；上游或模型线索不覆盖回补证据"
	}
	// Only an available fix is worth a command. An upgrade changes nothing when
	// the fix is already installed or the distribution has not published one.
	upgradable := g.Fixed != "" && workClass(g) != WorkSettled && !fixInstalled(g)
	if DistroPath(g.Path) && !upgradable || g.Path == "alinux_kernel" && (!upgradable || g.PendingKernelVersion != "") {
		g.Command = ""
	}
	if upgradable && g.SourcePackage != "" && (g.Path == "ubuntu" || g.Path == "debian") {
		names := []string{}
		for _, p := range g.Packages {
			if packageName.MatchString(p.Name) {
				names = appendUnique(names, p.Name)
			}
		}
		sort.Strings(names)
		if len(names) > 0 {
			g.Command = "sudo apt-get update && sudo apt-get install --only-upgrade " + strings.Join(names, " ")
		}
	}
	upgrades, oldKernels := g.Packages, false
	if upgradable && g.Path == "alinux" {
		upgrades, oldKernels = withoutOldKernels(g, raw, refs)
		names := []string{}
		for _, p := range upgrades {
			if rpmPackageName.MatchString(p.Name) {
				names = appendUnique(names, p.Name)
			}
		}
		sort.Strings(names)
		if len(names) > 0 {
			g.Command = "sudo dnf upgrade --security " + strings.Join(names, " ")
		}
	}
	sort.Slice(g.Packages, func(i, j int) bool {
		if g.Packages[i].Name != g.Packages[j].Name {
			return g.Packages[i].Name < g.Packages[j].Name
		}
		return g.Packages[i].Installed < g.Packages[j].Installed
	})
	exposed := false
	for _, id := range g.DirectAssetIDs {
		a, ok := assets[id]
		exposed = exposed || ok && a.Protocol != "unix" && a.BindScope != "loopback"
	}
	score := severityScore(g.Severity)
	if g.KEV {
		score += 25
	}
	if g.EPSS != nil {
		score += int(*g.EPSS * 15)
	}
	if exposed {
		score += 10
	}
	if g.RuntimeStale {
		score += 5
	}
	if g.Status == "suspected" {
		score += 10
	}
	if g.Status == "removed" {
		g.Command, g.Mitigation, g.DetectionCandidate = "", "", ""
	}
	g.Priority = workPriority(g, score)
	oldKernels = oldKernels && len(upgrades) == 0
	if oldKernels && g.PendingKernelVersion == "" {
		// Nothing runs it, so it comes after everything that does.
		g.Priority = max(1, g.Priority-awaitingDiscount)
	}
	switch {
	case g.AppInstallationID != "":
		g.NextAction = "按此应用环境核对依赖与来源；安装版本判断和运行代码复测分别处理"
		if g.DiskAssessment == "not_affected" {
			g.NextAction = "该安装元数据版本已排除；继续核验运行代码，或由管理员接管尚未确认的运行范围"
		} else if strings.HasPrefix(g.AppInstallationPath, panelRoot+"panel/") {
			g.NextAction = "这是宝塔面板自己的运行环境，随面板升级一起更新；不要在里面单独替换软件包"
		}
	case g.Status == "removed" && g.ReasonCode == "package_removed":
		g.NextAction = "软件包已卸载，无需处理；移除不计为漏洞修复"
	case g.Status == "removed":
		g.NextAction = "保留本地移除回执，另行核验救援镜像；移除不计为漏洞修复"
	case g.Status == "not_affected":
		g.NextAction = "保留修复记录，按周期复扫"
	case g.ReasonCode == "fixed_on_disk":
		g.NextAction = "安装的版本已包含修复，无需升级；按周期复扫"
	case g.ReasonCode == "distro_unimportant":
		g.NextAction = "发行版评定为没有实际安全影响，无需处理；评定变化后会重新列出"
	case g.Path == "alinux_kernel":
		g.NextAction = "核对内核修复版本；在维护窗口升级并重启主机，复扫当前运行内核"
		if g.PendingKernelVersion != "" {
			g.NextAction = "修复内核已安装；核对启动项后安排整机重启，再复扫"
			if g.KernelRestartReady {
				g.NextAction = "修复内核与默认启动项已核对，安排整机重启后复扫"
			}
		}
	case oldKernels && g.PendingKernelVersion != "":
		g.NextAction = "修复内核已安装；核对启动项后安排整机重启，再复扫"
	case oldKernels:
		g.NextAction = "修复内核已并存安装，无需升级；确认能从新内核启动后移除旧内核包，再复扫"
	case g.RuntimeStale && g.Status != "affected":
		g.NextAction = "在维护窗口重启关联服务，然后复扫"
	case fixInstalled(g):
		g.NextAction = "安装的版本已包含修复，无需升级；补齐运行进程核对后复扫"
	case g.Fixed != "":
		switch {
		case g.Path == "upstream_runtime":
			g.NextAction = "核对每个安装的上游安全版本，更新并重启对应实例后复扫"
		case bootsKernel(upgrades):
			g.NextAction = "在维护窗口升级内核并重启主机，然后复扫"
		default:
			g.NextAction = "升级到发行版修复版本，重启服务并复扫"
		}
	case exposed && NeedsAction(*g):
		g.NextAction = "发行版还没有发布修复；确认影响后，可先限制能访问该端口的来源"
	case g.ReasonCode == "distro_unfixed":
		g.NextAction = "升级到受支持版本；核对可停用的受影响模块（人工变更）"
	case NeedsAction(*g):
		g.NextAction = "核对可停用模块、减少服务暴露，持续关注修复公告"
	default:
		g.NextAction = "补充版本或运行条件证据，继续核对发行版状态"
	}
}

// withoutOldKernels returns the members an upgrade changes. An old kernel whose
// fixed build is installed beside it is not one of them: it goes away by a
// reboot into the new build and by removing the old one. PendingKernelVersion
// of the group stays set only while the host runs the old build.
func withoutOldKernels(g *Finding, raw []Finding, refs []groupMemberRef) ([]PackageAssessment, bool) {
	old, done, running := false, map[string]bool{}, ""
	for _, ref := range refs {
		f := &raw[ref.index]
		done[f.ID] = f.PendingKernelVersion != "" || f.Status == "not_affected" || fixInstalled(f)
		old = old || f.PendingKernelVersion != ""
		if f.PendingKernelVersion != "" && f.RuntimeDisposition == "running" {
			running = f.PendingKernelVersion
		}
	}
	g.PendingKernelVersion = running
	if !old {
		return g.Packages, false
	}
	rest := []PackageAssessment{}
	for _, p := range g.Packages {
		if !done[p.ID] {
			rest = append(rest, p)
		}
	}
	return rest, true
}

// A distributor assessment can supersede upstream speculation only for the same
// observed assets. A separately installed runtime must retain its own verdict.
func DistroCoversMember(f Finding, members []Finding) bool {
	if f.Path != "recent_ai" || f.RuntimeScopeUnknown {
		return false
	}
	assets, evidence := map[string]bool{}, map[string]bool{}
	for _, m := range members {
		if !DistroPath(m.Path) || m.Ecosystem != f.Ecosystem || m.Vulnerability != f.Vulnerability || m.RuntimeScopeUnknown {
			continue
		}
		if m.Component != f.Component && m.SourcePackage != f.Component && (f.SourcePackage == "" || m.SourcePackage != f.SourcePackage) {
			continue
		}
		for _, id := range m.AssetIDs {
			assets[id] = true
		}
		for _, id := range m.EvidenceIDs {
			evidence[id] = true
		}
	}
	if len(f.AssetIDs) > 0 {
		for _, id := range f.AssetIDs {
			if !assets[id] {
				return false
			}
		}
		return true
	}
	if len(f.EvidenceIDs) == 0 {
		return false
	}
	for _, id := range f.EvidenceIDs {
		if !evidence[id] {
			return false
		}
	}
	return true
}

func severityWeight(s string) int {
	return map[string]int{"critical": 4, "high": 3, "medium": 2, "low": 1}[s]
}
func reasonWeight(s string) int {
	// Reasons that settle a member never speak for one that is still open.
	return map[string]int{"runtime_stale": 100, "distro_pending": 90, "distro_unfixed": 80, "upstream_match": 70, "feed_unavailable": 60, "fixed_on_disk": -1, "distro_unimportant": -1}[s]
}
func containsString(v []string, x string) bool {
	for _, s := range v {
		if s == x {
			return true
		}
	}
	return false
}

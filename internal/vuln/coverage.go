package vuln

import (
	"donghuang/internal/inventory"
	"sort"
	"strings"
)

// KernelUnsupported marks a distribution whose running kernel is not compared
// with any advisory. The packages on disk say nothing about the kernel in use.
const KernelUnsupported = "kernel_unsupported"

func uncheckedKernel(distribution string) Coverage {
	return Coverage{Kind: "kernel", Path: distribution, Component: "运行内核", State: "unchecked", ReasonCode: KernelUnsupported, Detail: "正在运行的内核没有与安全公告比对，本清单不包含内核漏洞；请按发行版公告更新内核并重启"}
}

// MemberKey identifies a matching subject, not its installed version. Distro
// IDs already include package architecture; upstream runtime IDs include version.
func MemberKey(f Finding) string {
	if f.Path == "upstream_runtime" {
		if f.RuntimeSubjectKey != "" {
			return identity(f.Path, f.Ecosystem, f.Component, f.Vulnerability, f.RuntimeSubjectKey)
		}
		return identity(f.Path, f.Ecosystem, f.Component, f.Vulnerability)
	}
	if f.ID != "" {
		return f.ID
	}
	return identity(f.Path, f.Ecosystem, f.Component, f.Vulnerability)
}

func findingTargetKeys(s inventory.Snapshot, f Finding) []string {
	if f.AppInstallationID != "" {
		if _, ok := findApplicationSubject(s, f.AppInstallationID); ok {
			return []string{f.AppInstallationID}
		}
		return nil
	}
	if f.Path == "upstream_runtime" && len(f.RuntimeComponentIDs) > 0 {
		return runtimeComponentKeys(s, f.RuntimeComponentIDs)
	}
	if f.Path == "alinux_kernel" {
		if s.Kernel != nil && s.Kernel.State == "verified" && s.Kernel.SubjectKey != "" {
			return []string{s.Kernel.SubjectKey}
		}
		return nil
	}
	return inventory.TargetKeys(s, f.AssetIDs)
}

// BindPreviousTargets upgrades an old snapshot only when the currently held
// asset evidence exactly matches what that scan used; never infer identity from
// a port or process name after the evidence has changed.
func BindPreviousTargets(previous Snapshot, s inventory.Snapshot) Snapshot {
	copied := false
	current := map[string]inventory.Asset{}
	for _, a := range s.Assets {
		current[a.ID] = a
	}
	for i := range previous.Findings {
		f := &previous.Findings[i]
		if len(f.RuntimeComponentIDs) > 0 {
			if f.RuntimeSubjectKey == "" {
				if !copied {
					previous.Findings = append([]Finding{}, previous.Findings...)
					copied = true
					f = &previous.Findings[i]
				}
				if f.LegacyRuntime == nil {
					f.LegacyRuntime = &LegacyRuntimeConclusion{Status: f.Status, Reason: f.Reason, RecordedAt: f.LastSeen}
				}
				if f.Status == "affected" || f.Status == "suspected" {
					f.LastConfirmedStatus, f.LastConfirmedAt = f.Status, f.LastSeen
					f.NeedsRevalidation = true
				}
				f.Status, f.RuntimeScopeUnknown, f.ReasonCode = "unknown", true, "legacy_runtime_contract"
				f.Reason = "按安装拆分前的记录保留原判断；缺少独立主体契约，需要人工复核，不能套用另一安装的修复结论"
				continue
			}
			missingIdentity := len(f.RuntimeTargetKeys) == 0 || len(f.RuntimeObservations) == 0
			for _, observation := range f.RuntimeObservations {
				missingIdentity = missingIdentity || observation.LivenessKey == "" || observation.BootID == "" || observation.Method == ""
			}
			if missingIdentity && !f.RuntimeScopeUnknown {
				if !copied {
					previous.Findings = append([]Finding{}, previous.Findings...)
					copied = true
					f = &previous.Findings[i]
				}
				f.RuntimeScopeUnknown = true
			}
			continue
		}
		if len(f.AssetIDs) == 0 || f.RuntimeScopeUnknown || len(f.RuntimeTargetKeys) > 0 {
			continue
		}
		if !copied {
			previous.Findings = append([]Finding{}, previous.Findings...)
			copied = true
			f = &previous.Findings[i]
		}
		matched := []string{}
		for _, id := range f.AssetIDs {
			if a, ok := current[id]; ok && previous.AssetEvidence[id] != "" && previous.AssetEvidence[id] == inventory.EvidenceHash(a) {
				matched = append(matched, id)
			}
		}
		f.RuntimeTargetKeys = inventory.TargetKeys(s, matched)
		if len(matched) == len(f.AssetIDs) && len(f.RuntimeObservations) == 0 {
			f.RuntimeObservations = runtimeObservations(s, *f)
		}
		if len(f.RuntimeProcesses) == 0 {
			f.RuntimeProcesses = processIdentities(s, matched)
		}
		f.RuntimeScopeUnknown = len(matched) != len(f.AssetIDs) || len(f.RuntimeTargetKeys) == 0
	}
	return previous
}

func guardRunningInstances(out *Snapshot, previous Snapshot, s inventory.Snapshot) {
	evidence := newScanEvidence(s)
	old := map[string][]*Finding{}
	observed := map[string]map[string]string{}
	for i := range out.Findings {
		f := &out.Findings[i]
		observations := evidence.runtimeObservations(f)
		if len(observations) == 0 {
			continue
		}
		key := MemberKey(*f)
		if observed[key] == nil {
			observed[key] = map[string]string{}
		}
		for _, observation := range observations {
			observed[key][runtimeObservationKey(observation)] = observation.Version
		}
	}
	for i := range previous.Findings {
		f := &previous.Findings[i]
		key := MemberKey(*f)
		old[key] = append(old[key], f)
	}
	live := map[string]bool{}
	liveness := map[string]bool{}
	for _, key := range s.ProcessInstances {
		live[key] = true
	}
	for _, key := range s.ProcessLiveness {
		liveness[key] = true
	}
	for i := range out.Findings {
		f := &out.Findings[i]
		pending := []RuntimeObservation{}
		currentTargets := evidence.targetKeys(f)
		for _, before := range old[MemberKey(*f)] {
			if f.Path == "upstream_runtime" {
				related := before.ID == f.ID
				for _, key := range before.RuntimeTargetKeys {
					related = related || containsString(currentTargets, key)
				}
				for _, id := range before.AssetIDs {
					related = related || containsString(f.AssetIDs, id)
				}
				if !related {
					continue
				}
			}
			add := func(observation RuntimeObservation) {
				if f.Path == "upstream_runtime" && observation.TargetKey != "" && !containsString(currentTargets, observation.TargetKey) {
					return
				}
				pending = appendRuntimeObservation(pending, observation)
			}
			for _, observation := range before.PendingRuntimeProcesses {
				add(observation)
			}
			if before.Status != "not_affected" && len(before.RuntimeObservations) > 0 {
				for _, observation := range before.RuntimeObservations {
					if now, ok := observed[MemberKey(*f)][runtimeObservationKey(observation)]; !ok || now == "" || now != observation.Version {
						add(observation)
					}
				}
			} else if len(before.RuntimeObservations) == 0 && (before.Installed != f.Installed || len(before.PendingRuntimeProcesses) == 0 && (before.RuntimeStale || before.ReasonCode == "runtime_unverified")) {
				for _, key := range before.RuntimeProcesses {
					target := ""
					if len(before.RuntimeTargetKeys) == 1 && !before.RuntimeScopeUnknown {
						target = before.RuntimeTargetKeys[0]
					}
					add(RuntimeObservation{Process: key, Version: before.Installed, TargetKey: target})
				}
			}
		}
		f.PendingRuntimeProcesses = nil
		if len(pending) == 0 {
			continue
		}
		complete := s.ProcessInstances != nil && inventory.CollectionComplete(s, "processes")
		unscoped := false
		for _, observation := range pending {
			observationComplete, alive := complete, live[observation.Process]
			if observation.LivenessKey != "" {
				observationComplete = observationComplete && s.ProcessLiveness != nil
				alive = liveness[observation.LivenessKey]
			}
			sameBoot := observation.BootID == "" || s.ProcessSweep == nil || !s.ProcessSweep.Clock.Verified || s.ProcessSweep.Clock.BootID == "" || s.ProcessSweep.Clock.BootID == observation.BootID
			if !observationComplete || alive && sameBoot {
				f.PendingRuntimeProcesses = append(f.PendingRuntimeProcesses, observation)
				unscoped = unscoped || !observationComplete || (f.Path == "upstream_runtime" && observation.TargetKey == "")
			}
		}
		if len(f.PendingRuntimeProcesses) == 0 {
			continue
		}
		// Track old unresolved generations separately: adding new healthy workers
		// to this set would require another restart on every subsequent scan.
		if f.Status != "not_affected" && !f.RuntimeStale && f.ReasonCode != "runtime_unverified" {
			continue
		}
		if !complete || unscoped {
			f.Status, f.ReasonCode, f.Reason = "unknown", "runtime_unverified", "旧运行实例的退出状态尚未核验，不能仅据磁盘版本确认修复"
		} else {
			f.Status, f.RuntimeStale, f.ReasonCode, f.Reason = "unknown", true, "runtime_stale", "安装版本已变化，但升级前的运行实例仍然存在；即使已不监听，也须重启或核验结束后复测"
		}
	}
}

func appendRuntimeObservation(values []RuntimeObservation, value RuntimeObservation) []RuntimeObservation {
	for _, v := range values {
		if v == value {
			return values
		}
	}
	return append(values, value)
}

// Read exact versions for each current execution instance, before findings with
// different installed versions are grouped. Never assign a merged version string
// to every worker or infer a version from an AI profile.
func runtimeObservations(s inventory.Snapshot, f Finding) []RuntimeObservation {
	if f.AppInstallationID != "" {
		if sub, ok := findApplicationSubject(s, f.AppInstallationID); ok {
			return appRuntimeObservations(sub, s)
		}
		return nil
	}
	if f.Path == "upstream_runtime" && len(f.RuntimeComponentIDs) > 0 {
		return runtimeComponentObservations(s, f)
	}
	observations := map[string]RuntimeObservation{}
	for _, a := range s.Assets {
		if !containsString(f.AssetIDs, a.ID) {
			continue
		}
		for _, p := range a.Processes {
			if p.PID <= 0 || p.StartTicks == "" || p.Executable == "" {
				continue
			}
			version := ""
			switch f.Path {
			case "upstream_runtime":
				if r := p.SourceRuntime; r != nil && r.PID == p.PID && r.StartTicks == p.StartTicks && r.Component == f.Component {
					version = r.Version
				}
			case "osv":
				versions := []string{}
				dependencies, scoped := inventory.ProcessDependencies(s, p)
				if !scoped {
					dependencies = a.Dependencies
				} // legacy lineage only; coverage fails closed below
				for _, d := range dependencies {
					if d.Ecosystem == f.Ecosystem && d.Name == f.Component && d.VersionKind == "installed" {
						versions = appendUnique(versions, d.Version)
					}
				}
				sort.Strings(versions)
				version = strings.Join(versions, " / ")
			case "ubuntu", "debian":
				for _, pkg := range s.Packages {
					if pkg.Name == f.Component && pkg.Version == f.Installed {
						version = pkg.Version
						break
					}
				}
			case "alinux":
				versions := []string{}
				for _, pkg := range append(append([]inventory.Package{}, a.Packages...), a.RuntimePackages...) {
					if pkg.Name == f.Component && pkg.Architecture == f.Architecture && containsString(strings.Split(f.Installed, " / "), pkg.Version) {
						versions = appendUnique(versions, pkg.Version)
					}
				}
				sort.Strings(versions)
				version = strings.Join(versions, " / ")
			}
			if version != "" {
				owner := a
				owner.Processes = []inventory.Process{p}
				for _, target := range inventory.TargetKeys(inventory.Snapshot{Assets: []inventory.Asset{owner}}, []string{a.ID}) {
					key := inventory.RuntimeProcessKey(p)
					observations[key+"/"+target] = RuntimeObservation{Process: key, Version: version, TargetKey: target}
				}
			}
		}
	}
	keys := []string{}
	for key := range observations {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	result := []RuntimeObservation{}
	for _, key := range keys {
		result = append(result, observations[key])
	}
	return result
}

func retainMissing(out *Snapshot, previous Snapshot, s inventory.Snapshot) {
	// Targets are read before the loop below extends a finding with targets
	// that were not observed.
	evidence := newScanEvidence(s)
	present := map[string][]string{}
	byID := map[string][]int{}
	for i := range out.Findings {
		f := &out.Findings[i]
		key := MemberKey(*f)
		if keys, seen := present[key]; seen {
			present[key] = append(keys, evidence.targetKeys(f)...)
		} else {
			present[key] = shared(evidence.targetKeys(f))
		}
		byID[f.ID] = append(byID[f.ID], i)
	}
	for _, f := range previous.Findings {
		if f.Status == "not_affected" || settledReason(&f) {
			continue
		}
		if absorbComponentUnknown(out, f) {
			continue
		}
		keys, matched := present[MemberKey(f)]
		covered := matched && !f.RuntimeScopeUnknown
		if len(f.RuntimeComponentIDs) > 0 && (f.RuntimeHostKey == "" || f.RuntimeHostKey != s.RuntimeHostKey) {
			covered = false
		}
		for _, wanted := range f.RuntimeTargetKeys {
			covered = covered && containsString(keys, wanted)
		}
		if (len(f.AssetIDs) > 0 || len(f.RuntimeComponentIDs) > 0 || f.Path == "upstream_runtime") && len(f.RuntimeTargetKeys) == 0 {
			covered = false
			f.RuntimeScopeUnknown = true
		}
		if covered {
			continue
		}
		kept := false
		for _, index := range byID[f.ID] {
			current := &out.Findings[index]
			if current.Status == "not_affected" {
				continue
			}
			current.RuntimeScopeUnknown = current.RuntimeScopeUnknown || f.RuntimeScopeUnknown
			if len(f.RuntimeComponentIDs) > 0 {
				mergeMissingRuntimeMember(current, f, previous, s)
				kept = true
				break
			}
			for _, key := range f.RuntimeTargetKeys {
				current.RuntimeTargetKeys = appendUnique(current.RuntimeTargetKeys, key)
			}
			for _, id := range f.AssetIDs {
				current.AssetIDs = appendUnique(current.AssetIDs, id)
			}
			kept = true
			break
		}
		if kept {
			continue
		}
		f.Status, f.ReasonCode = "unknown", "evidence_missing"
		f.PendingKernelVersion, f.KernelRestartReady = "", false
		f.Reason = "本轮没有取得该问题的新适用性结论；保留旧线索，目标消失或来源未覆盖不能证明修复"
		if len(f.RuntimeComponentIDs) > 0 {
			f.ReasonCode, f.Reason = runtimeAbsenceReason(s, f)
			f.RuntimeStale = f.ReasonCode == "runtime_stale"
		}
		f.CoverageIDs = nil
		out.Findings = append(out.Findings, f)
	}
}

const diskOnlyGap = "只核对了磁盘包，尚未完整核验是否运行或保留旧映射；不能作为修复证明"

// attachCoverage runs after same-ID copies are merged, so a healthy copy cannot
// certify a second instance with incomplete or stale evidence.
func attachCoverage(out *Snapshot, s inventory.Snapshot) {
	byHash := map[string]bool{}
	for _, source := range out.Sources {
		if source.SHA256 != "" && (source.State == "ready" || source.State == "imported") {
			byHash[source.SHA256] = true
		}
	}
	assets := map[string]inventory.Asset{}
	installed := map[string]map[string]bool{}
	installedArch := map[string]bool{}
	for _, p := range s.Packages {
		installedArch[p.Name+"\x00"+p.Version+"\x00"+p.Architecture] = true
		if installed[p.Name] == nil {
			installed[p.Name] = map[string]bool{}
		}
		installed[p.Name][p.Version] = true
	}
	for _, a := range s.Assets {
		assets[a.ID] = a
	}
	evidence := newScanEvidence(s)
	receipts := map[string]Coverage{}
	for i := range out.Findings {
		f := &out.Findings[i]
		if f.AppInstallationID != "" {
			c := applicationCoverage(s, f, byHash)
			receipts[c.ID] = c
			f.CoverageIDs = []string{c.ID}
			continue
		}
		if f.Path == "upstream_runtime" && len(f.RuntimeComponentIDs) > 0 {
			if len(f.RuntimeTargetKeys) == 0 {
				f.RuntimeScopeUnknown = true
			}
			if currentRuntimeEvidence(*f, s) {
				f.RuntimeObservations = evidence.runtimeObservations(f)
				for _, row := range f.RuntimeObservations {
					f.RuntimeProcesses = appendUnique(f.RuntimeProcesses, row.Process)
				}
			}
			f.CoverageIDs = nil
			for _, proof := range sourceRuntimeCoverage(s, f, byHash) {
				receipts[proof.ID] = proof
				f.CoverageIDs = append(f.CoverageIDs, proof.ID)
				if proof.State != "checked" && f.Status == "not_affected" {
					f.Status, f.ReasonCode, f.Reason = "unknown", "coverage_incomplete", "不能确认修复："+proof.Detail
					f.Priority = max(10, map[string]int{"critical": 50, "high": 40, "medium": 25, "low": 10}[f.Severity])
				}
			}
			continue
		}
		if len(f.RuntimeProcesses) == 0 && f.ReasonCode != "evidence_missing" && f.ReasonCode != "feed_unavailable" {
			f.RuntimeProcesses = processIdentities(s, f.AssetIDs)
		}
		if f.ReasonCode != "evidence_missing" && f.ReasonCode != "feed_unavailable" {
			f.RuntimeObservations = evidence.runtimeObservations(f)
		}
		if f.Status == "removed" && f.LastRemoval != nil {
			c := removalCoverage(*f)
			receipts[c.ID] = c
			f.CoverageIDs = []string{c.ID}
			continue
		}
		c := Coverage{Path: f.Path, Ecosystem: f.Ecosystem, Component: f.Component, Version: f.Installed, AssetIDs: append([]string{}, f.AssetIDs...), CollectedAt: s.CollectedAt, TargetKeys: evidence.targetKeys(f), State: "checked", Detail: "本轮已核对目标、安装版本、关联运行态与匹配来源", Records: 1}
		c.Architecture = f.Architecture
		c.RuntimeProofVersion = 3
		missing := []string{}
		fail := func(reason string) { missing = appendUnique(missing, reason) }
		if len(f.RuntimeTargetKeys) == 0 && !f.RuntimeScopeUnknown {
			f.RuntimeTargetKeys = append([]string{}, c.TargetKeys...)
		}
		if f.RuntimeScopeUnknown {
			fail("原运行目标身份缺少可比较的历史依据")
		}
		if len(f.AssetIDs) > 0 && len(c.TargetKeys) == 0 {
			fail("目标运行身份缺失")
		}
		for _, key := range f.RuntimeTargetKeys {
			if !containsString(c.TargetKeys, key) {
				fail("原运行目标本轮未观测完整")
			}
		}
		if s.CollectedAt.IsZero() || s.Status == "error" {
			fail("资产采集未完成")
		}
		switch f.Path {
		case "ubuntu", "debian", "alinux":
			if !inventory.CollectionComplete(s, "packages", "owners", "processes", "listeners", "os") {
				fail("系统包或关联运行态覆盖不完整")
			}
			present := installed[f.Component][f.Installed]
			if f.Architecture != "" {
				present = installedArch[f.Component+"\x00"+f.Installed+"\x00"+f.Architecture]
			}
			if !present {
				fail("未读到对应系统包的当前版本")
				c.ReasonCode = "installation_unverified"
			}
			if len(c.TargetKeys) == 0 {
				fail(diskOnlyGap)
			}
			c.RuntimeProofID = evidence.runtimeProof(f.Component, f.Architecture)
			if s.ProcessSweep != nil {
				c.ProcessObservedStart = s.ProcessSweep.StartedAt
				c.ProcessObservedEnd = s.ProcessSweep.EndedAt
			}
			if c.RuntimeProofID == "" {
				fail("全进程运行映射未完整核验或仍有旧映射；监听进程更新不能证明其他进程已更新")
				if c.ReasonCode == "" {
					c.ReasonCode = "runtime_unverified"
				}
			}
		case "alinux_kernel":
			k := s.Kernel
			if k == nil || k.State != "verified" || k.SubjectKey == "" || k.Package == nil || k.Package.Name != f.Component || k.Package.Version != f.Installed || k.Package.Architecture != f.Architecture || k.EvidenceID == "" || !containsString(f.EvidenceIDs, k.EvidenceID) || !inventory.CollectionComplete(s, "kernel", "packages", "os") {
				fail("运行内核身份、RPM归属或启动观测不完整")
				c.ReasonCode = "kernel_unverified"
			}
		case "osv":
			if !inventory.CollectionComplete(s, "dependencies", "processes", "listeners") {
				fail("应用依赖或运行实例采集不完整")
			}
			if len(f.AssetIDs) == 0 {
				fail("缺少依赖运行载体")
			}
		case "upstream_runtime":
			if !inventory.CollectionComplete(s, "processes", "listeners") {
				fail("运行实例采集不完整")
			}
			if len(f.AssetIDs) == 0 {
				fail("缺少运行载体")
			}
		default:
			fail("此来源尚无独立的修复验证器")
		}
		if f.ReasonCode == "evidence_missing" || f.ReasonCode == "feed_unavailable" {
			fail("本轮未取得新结论")
		}
		for _, id := range f.AssetIDs {
			a, ok := assets[id]
			if !ok || len(a.Processes) == 0 {
				fail("目标运行实例未观测")
				continue
			}
			for _, p := range a.Processes {
				// The host-wide proof already excludes an older copy of this package,
				// so a replaced file of another package does not count against it.
				mapped := p.RuntimeState == "current" || p.RuntimeState == "stale" && DistroPath(f.Path) && c.RuntimeProofID != ""
				if p.PID <= 0 || p.Executable == "" || p.StartTicks == "" || !mapped {
					fail("运行身份或文件映射未确认更新")
				}
				if p.ExecutionScope == nil || p.ExecutionScope.Kind == "unknown" {
					fail("当前或历史采集缺少已核验的执行范围")
				} else if (DistroPath(f.Path) || f.Path == "upstream_runtime") && !p.ExecutionScope.HostDerived() {
					fail("进程执行范围不属于主机包库，不能借用主机同路径版本")
				}
				if p.ExecutionScope != nil && p.ExecutionScope.EvidenceID != "" {
					c.ScopeEvidenceIDs = appendUnique(c.ScopeEvidenceIDs, p.ExecutionScope.EvidenceID)
				}
				if f.Path == "osv" {
					deps, ok := inventory.ProcessDependencies(s, p)
					if !ok || a.DependencyConflict {
						fail("同一监听的进程依赖证据不完整或不一致")
					} else {
						c.ScopeEvidenceIDs = appendUnique(c.ScopeEvidenceIDs, p.DependencySetID)
						present := false
						for _, dep := range deps {
							if dep.Name == f.Component && dep.Ecosystem == f.Ecosystem && dep.VersionKind == "installed" && containsString(strings.Split(f.Installed, " / "), dep.Version) {
								present = true
							}
						}
						if !present {
							fail("当前进程没有可比较的精确安装依赖")
						}
					}
				}
				if f.Path == "upstream_runtime" {
					r := p.SourceRuntime
					if r == nil || r.State != "verified" || r.CodeState != "current" || r.PID != p.PID || r.StartTicks != p.StartTicks || r.Component != f.Component || r.Version != f.Installed || r.EvidenceID == "" || r.SHA256 == "" {
						fail("源码运行版本或进程绑定未确认")
					}
				}
			}
			if f.Path == "osv" {
				present := false
				for _, d := range a.Dependencies {
					if d.Name == f.Component && d.Ecosystem == f.Ecosystem && d.VersionKind == "installed" && strings.Contains(" / "+f.Installed+" / ", " / "+d.Version+" / ") {
						present = true
					}
				}
				if !present {
					fail("目标的精确安装依赖未核对")
				}
			}
		}
		for _, ref := range f.References {
			if byHash[ref.SHA256] && !ref.Retrieved.IsZero() {
				c.SourceHashes = appendUnique(c.SourceHashes, ref.SHA256)
			}
		}
		if f.Path == "alinux" || f.Path == "alinux_kernel" {
			if len(f.OriginHashes) == 0 {
				fail("缺少官方精确构建成员关系证据")
			}
			for _, sha := range f.OriginHashes {
				if !byHash[sha] {
					fail("官方包构建来源未核验")
				} else {
					c.SourceHashes = appendUnique(c.SourceHashes, sha)
				}
			}
		}
		c.EvidenceIDs = append([]string{}, f.EvidenceIDs...)
		for _, id := range c.ScopeEvidenceIDs {
			c.EvidenceIDs = appendUnique(c.EvidenceIDs, id)
		}
		if c.RuntimeProofID != "" {
			c.EvidenceIDs = appendUnique(c.EvidenceIDs, c.RuntimeProofID)
		}
		if len(c.SourceHashes) == 0 {
			fail("没有本轮可用的匹配来源回执")
			if c.ReasonCode == "" {
				c.ReasonCode = "source_unverified"
			}
		}
		if len(c.EvidenceIDs) == 0 || f.Installed == "" {
			fail("缺少安装版本依据")
		}
		// The installed version has the fix and no process maps an older copy.
		// Only a service to retest is missing, so there is nothing to repair and
		// still no repair receipt.
		fixedOnDisk := f.Status == "not_affected" && DistroPath(f.Path) && c.RuntimeProofID != "" && len(missing) == 1 && missing[0] == diskOnlyGap
		if len(missing) > 0 {
			c.State, c.Detail = "unchecked", strings.Join(missing, "；")
		}
		if fixedOnDisk {
			c.Detail = "安装版本与全进程文件映射已核对；没有监听服务可供复测，不作为修复证明"
		}
		sort.Strings(c.SourceHashes)
		sort.Strings(c.AssetIDs)
		sort.Strings(c.EvidenceIDs)
		c.EvidenceCount = len(c.EvidenceIDs)
		c.EvidenceDigest = hash([]byte(strings.Join(c.EvidenceIDs, "\n")))
		c.ID = identity("coverage-v2", c.Path, c.Ecosystem, c.Component, c.Version, c.Architecture, c.State, strings.Join(c.SourceHashes, ","), strings.Join(c.AssetIDs, ","), strings.Join(c.TargetKeys, ","), c.CollectedAt.String(), c.EvidenceDigest, c.Detail)
		if len(c.EvidenceIDs) > 64 {
			c.EvidenceIDs = c.EvidenceIDs[:64]
		}
		receipts[c.ID] = c
		f.CoverageIDs = []string{c.ID}
		if fixedOnDisk {
			f.Status, f.ReasonCode, f.Reason = "unknown", "fixed_on_disk", "安装的版本已包含该修复，本轮核对全部进程也没有发现旧文件仍在使用；没有监听服务可供复测，因此不出具修复证明"
			f.Priority, f.Command, f.Remediation = 0, "", "无需升级；按周期复扫即可"
		} else if f.Status == "not_affected" && f.Path == "recent_ai" && f.ReasonCode == "distro_confirmed" {
			// The notice itself has nothing left to verify. Any doubt about running
			// copies belongs to the distribution's own record of the same number.
			f.Status, f.ReasonCode, f.Reason = "unknown", "fixed_on_disk", "发行版情报确认安装的版本已包含该修复；运行中的程序是否已更新，以同一编号的系统包记录为准"
			f.Priority, f.Command, f.Remediation = 0, "", "无需升级；按周期复扫即可"
		} else if f.Status == "not_affected" && c.State != "checked" {
			f.Status, f.ReasonCode, f.Reason = "unknown", "coverage_incomplete", "不能确认修复："+c.Detail
			f.Priority = max(10, map[string]int{"critical": 50, "high": 40, "medium": 25, "low": 10}[f.Severity])
		}
	}
	keys := []string{}
	for id := range receipts {
		keys = append(keys, id)
	}
	sort.Strings(keys)
	for _, id := range keys {
		out.Coverage = append(out.Coverage, receipts[id])
	}
	for _, c := range receipts {
		if c.State != "checked" {
			out.Warnings = appendUnique(out.Warnings, "部分目标缺少完整的新鲜匹配或运行态证据，详见目标覆盖")
			break
		}
	}
}

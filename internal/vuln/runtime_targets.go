package vuln

import (
	"donghuang/internal/inventory"
	"sort"
	"strings"
)

func runtimeObservationKey(o RuntimeObservation) string {
	return o.Process + "/" + o.TargetKey + "/" + o.BootID + "/" + o.Method
}

func currentRuntimeEvidence(f Finding, s inventory.Snapshot) bool {
	if f.LegacyRuntime != nil || f.RuntimeSubjectKey == "" || f.RuntimeHostKey == "" || f.RuntimeHostKey != s.RuntimeHostKey || len(f.RuntimeComponentIDs) != 1 {
		return false
	}
	for _, component := range s.RuntimeComponents {
		if component.ID == f.RuntimeComponentIDs[0] {
			return component.SubjectKey == f.RuntimeSubjectKey && component.EvidenceID != "" && containsString(f.EvidenceIDs, component.EvidenceID)
		}
	}
	return false
}

func mergeMissingRuntimeMember(current *Finding, old Finding, previous Snapshot, s inventory.Snapshot) {
	observed := findingTargetKeys(s, *current)
	// Snapshot producer slices can be shared by several CVEs. This exceptional
	// partial merge owns every slice that it extends.
	current.RuntimeComponentIDs = append([]string{}, current.RuntimeComponentIDs...)
	current.RuntimeTargetKeys = append([]string{}, current.RuntimeTargetKeys...)
	current.AssetIDs = append([]string{}, current.AssetIDs...)
	current.EvidenceIDs = append([]string{}, current.EvidenceIDs...)
	current.References = append([]Reference{}, current.References...)
	current.PendingRuntimeProcesses = append([]RuntimeObservation{}, current.PendingRuntimeProcesses...)
	for _, batch := range [][]RuntimeObservation{old.PendingRuntimeProcesses, old.RuntimeObservations} {
		for _, observation := range batch {
			if observation.TargetKey == "" || !containsString(observed, observation.TargetKey) {
				current.PendingRuntimeProcesses = appendRuntimeObservation(current.PendingRuntimeProcesses, observation)
			}
		}
	}
	coveredAssets, uncoveredAssets := map[string]bool{}, map[string]bool{}
	for _, id := range old.EvidenceIDs {
		evidence, known := previous.RuntimeEvidence[id]
		covered := known && old.RuntimeHostKey == s.RuntimeHostKey && containsString(observed, evidence.SubjectKey)
		if known {
			for _, asset := range evidence.AssetIDs {
				if covered {
					coveredAssets[asset] = true
				} else {
					uncoveredAssets[asset] = true
				}
			}
		}
		if !covered {
			current.EvidenceIDs = appendUnique(current.EvidenceIDs, id)
		}
	}
	for _, id := range old.AssetIDs {
		if !coveredAssets[id] || uncoveredAssets[id] {
			current.AssetIDs = appendUnique(current.AssetIDs, id)
		}
	}
	for _, id := range old.RuntimeComponentIDs {
		current.RuntimeComponentIDs = appendUnique(current.RuntimeComponentIDs, id)
	}
	for _, key := range old.RuntimeTargetKeys {
		current.RuntimeTargetKeys = appendUnique(current.RuntimeTargetKeys, key)
	}
	for _, ref := range old.References {
		found := false
		for _, have := range current.References {
			found = found || have.URL == ref.URL && have.SHA256 == ref.SHA256 && have.Excerpt == ref.Excerpt
		}
		if !found {
			current.References = append(current.References, ref)
		}
	}
	if current.RuntimeHostKey != old.RuntimeHostKey {
		current.RuntimeScopeUnknown = true
	}
}

func runtimeComponentKeys(s inventory.Snapshot, ids []string) []string {
	keys := []string{}
	for _, component := range s.RuntimeComponents {
		if containsString(ids, component.ID) && component.SubjectKey != "" {
			keys = appendUnique(keys, component.SubjectKey)
		}
	}
	sort.Strings(keys)
	return keys
}

func runtimeComponentObservations(s inventory.Snapshot, f Finding) []RuntimeObservation {
	rows := []RuntimeObservation{}
	for _, component := range s.RuntimeComponents {
		if !containsString(f.RuntimeComponentIDs, component.ID) || component.Component != f.Component {
			continue
		}
		builds := map[string]inventory.RuntimeBuild{}
		for _, build := range component.Builds {
			builds[build.ID] = build
		}
		for _, instance := range component.Instances {
			build, ok := builds[instance.BuildID]
			if !ok || build.Version == "" || instance.ProcessKey == "" {
				continue
			}
			rows = appendRuntimeObservation(rows, RuntimeObservation{Process: instance.ProcessKey, LivenessKey: instance.LivenessKey, Version: build.Version, TargetKey: component.SubjectKey, BootID: instance.BootID, Method: build.Method, BinarySHA256: build.SHA256})
		}
	}
	sort.Slice(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		return a.TargetKey+"/"+a.Process+"/"+a.Version < b.TargetKey+"/"+b.Process+"/"+b.Version
	})
	return rows
}

func retainRuntimeEvidence(out *Snapshot, previous Snapshot, s inventory.Snapshot) {
	out.RuntimeHostKey = s.RuntimeHostKey
	out.RuntimeEvidence = map[string]inventory.RuntimeComponent{}
	for _, component := range s.RuntimeComponents {
		if component.EvidenceID != "" {
			out.RuntimeEvidence[component.EvidenceID] = component
		}
	}
	// Keep the exact old producer record while any retained finding cites it.
	// Never populate missing historical facts from today's runtime collection.
	for _, finding := range out.Findings {
		for _, id := range finding.EvidenceIDs {
			if _, exists := out.RuntimeEvidence[id]; exists {
				continue
			}
			if evidence, exists := previous.RuntimeEvidence[id]; exists {
				out.RuntimeEvidence[id] = evidence
			}
		}
	}
}

func runtimeAbsenceReason(s inventory.Snapshot, f Finding) (string, string) {
	if f.RuntimeHostKey != "" && s.RuntimeHostKey != f.RuntimeHostKey {
		return "runtime_host_identity_changed", "主机身份改变或缺失，原运行组件不能由新主体代替核验"
	}
	if s.RuntimeCollection != nil && s.CollectionStatus["source_runtime"] == "complete" && inventory.CollectionComplete(s, "processes", "runtime_maps") && s.ProcessSweep != nil && s.ProcessSweep.State == "complete" {
		present := false
		for _, c := range s.RuntimeComponents {
			present = present || containsString(f.RuntimeComponentIDs, c.ID)
		}
		if !present {
			return "runtime_target_absent", "完整观测窗口内未见原运行组件；未运行或目标消失不等于漏洞已修复"
		}
	}
	for _, c := range s.RuntimeComponents {
		if !containsString(f.RuntimeComponentIDs, c.ID) {
			continue
		}
		if c.State == "stale" || containsString(c.Gaps, "unbound_same_path_instance") {
			return "runtime_stale", "原组件仍有旧实例或同路径身份未核验的实例，需核对并重启后复扫"
		}
	}
	return "runtime_evidence_incomplete", "本轮未取得原组件的新版本、归属或范围证据；保留历史风险等待复核"
}

// Each installation gets its own receipt. A healthy worker or installation
// cannot certify a different or incompletely observed member of the finding.
func sourceRuntimeCoverage(s inventory.Snapshot, f *Finding, sources map[string]bool) []Coverage {
	current := map[string]inventory.RuntimeComponent{}
	for _, component := range s.RuntimeComponents {
		current[component.ID] = component
	}
	currentKeys := runtimeComponentKeys(s, f.RuntimeComponentIDs)
	allComponentsPresent := true
	for _, id := range f.RuntimeComponentIDs {
		_, exists := current[id]
		allComponentsPresent = allComponentsPresent && exists
	}
	result := []Coverage{}
	for _, id := range f.RuntimeComponentIDs {
		component, exists := current[id]
		c := Coverage{Path: f.Path, Ecosystem: f.Ecosystem, Component: f.Component, Version: f.Installed, RuntimeComponentIDs: []string{id}, AssetIDs: []string{}, CollectedAt: s.CollectedAt, State: "checked", Detail: "本轮已核对独立运行组件、全部实例、版本与来源", Records: 1, RuntimeProofVersion: 4, Facts: map[string]string{}}
		missing := []string{}
		fail := func(reason string) { missing = appendUnique(missing, reason) }
		if s.CollectedAt.IsZero() || s.Status == "error" {
			fail("本轮采集未完成")
		}
		if s.RuntimeCollection == nil {
			fail("缺少独立运行组件采集契约")
		}
		if s.PackageDBIdentity == "" || !inventory.CollectionComplete(s, "packages", "owners") {
			fail("包库或文件归属证据未完整核验")
		}
		if !inventory.CollectionComplete(s, "processes", "runtime_maps") || s.ProcessSweep == nil || s.ProcessSweep.State != "complete" || !s.ProcessSweep.Clock.Verified {
			fail("全进程或运行映射观测未完成")
		}
		if f.RuntimeScopeUnknown || f.RuntimeHostKey == "" || f.RuntimeHostKey != s.RuntimeHostKey {
			fail("原主机或运行主体身份不可比较")
		}
		for _, key := range f.RuntimeTargetKeys {
			if allComponentsPresent && !containsString(currentKeys, key) {
				fail("原运行主体本轮未观测完整")
			}
		}
		if f.ReasonCode == "feed_unavailable" || f.ReasonCode == "evidence_missing" || strings.HasPrefix(f.ReasonCode, "runtime_target_") || f.ReasonCode == "runtime_evidence_incomplete" || f.ReasonCode == "runtime_host_identity_changed" {
			fail("未取得该原问题的新适用性结论")
		}
		if !exists {
			fail("原组件本轮未观测，目标缺失不是修复证明")
		} else {
			for _, obligation := range f.PendingRuntimeProcesses {
				if obligation.TargetKey == "" || obligation.TargetKey == component.SubjectKey {
					fail("本安装的原运行实例尚未核验退出")
				}
			}
			c.AssetIDs = append([]string{}, component.AssetIDs...)
			c.TargetKeys = []string{component.SubjectKey}
			c.EvidenceIDs = []string{component.EvidenceID}
			for _, id := range component.ScopeIDs {
				found := false
				for _, scope := range component.ScopeEvidence {
					if scope.ID == id && scope.HostDerived() {
						found = true
						c.ScopeEvidenceIDs = appendUnique(c.ScopeEvidenceIDs, scope.EvidenceID)
					}
				}
				if !found {
					fail("组件执行范围缺少原始采集依据")
				}
			}
			if len(c.ScopeEvidenceIDs) == 0 {
				fail("组件没有可追溯的执行范围证据")
			}
			c.Facts["runtime_subject_key"] = component.SubjectKey
			c.Facts["runtime_host_key"] = s.RuntimeHostKey
			if component.EvidenceID == "" || !containsString(f.EvidenceIDs, component.EvidenceID) {
				fail("发现未引用本轮组件证据")
			}
			if !containsString(f.RuntimeTargetKeys, component.SubjectKey) {
				fail("发现未绑定此组件主体")
			}
			if !component.Persistent || component.SubjectKey == "" || component.ScopeClass != "host" {
				fail("组件未绑定可比较的主机安装")
			}
			if component.Ownership != "unowned" {
				fail("源码运行组件归属未核验或已改为包管理安装")
			}
			if component.Component == "python" && component.StandardLibraryState != "verified" {
				fail("Python 标准库、扩展或加载路径尚未完整核验，不能由核心版本证明整体修复")
			}
			if component.State != "consistent" || len(component.Gaps) > 0 {
				fail("组件有未核验实例或版本冲突：" + strings.Join(component.Gaps, ","))
			}
			if component.InstanceCount == 0 || component.InstanceCount != len(component.Instances) {
				fail("组件实例未完整保留")
			}
			builds := map[string]inventory.RuntimeBuild{}
			for _, build := range component.Builds {
				builds[build.ID] = build
			}
			methods, hashes, metadata := []string{}, []string{}, []string{}
			for _, instance := range component.Instances {
				build, ok := builds[instance.BuildID]
				if !ok || build.VersionState != "corroborated" || build.Version != f.Installed || build.SHA256 == "" || build.MetadataDigest == "" || build.FileIdentity == "" || build.Method != inventory.RuntimeVersionMethod(f.Component) || build.Method == "" {
					fail("实际运行文件及同视图元数据版本未完整佐证")
				}
				if instance.ProcessKey == "" || instance.LivenessKey == "" || !containsString(s.ProcessLiveness, instance.LivenessKey) || instance.StartTicks == "" || instance.CodeState != "current" || instance.MappingState != "current" || instance.BootID == "" || s.ProcessSweep == nil || instance.BootID != s.ProcessSweep.Clock.BootID {
					fail("旧实例、映射或启动身份尚未排除")
				}
				if f.Component != "php" && !inventory.RuntimeGenerationComplete(build, instance) {
					fail("缺少代码代际先于进程启动的单调时钟证据")
				}
				methods = appendUnique(methods, build.Method)
				hashes = appendUnique(hashes, build.SHA256)
				metadata = appendUnique(metadata, build.MetadataDigest)
			}
			sort.Strings(methods)
			sort.Strings(hashes)
			sort.Strings(metadata)
			c.Facts["runtime_methods"] = strings.Join(methods, ",")
			c.Facts["binary_sha256s"] = strings.Join(hashes, ",")
			c.Facts["metadata_digests"] = strings.Join(metadata, ",")
			if s.ProcessSweep != nil {
				c.ProcessObservedStart, c.ProcessObservedEnd = s.ProcessSweep.StartedAt, s.ProcessSweep.EndedAt
				c.RuntimeProofID = identity("runtime-proof-v1", component.SubjectKey, component.EvidenceID, s.ProcessSweep.EvidenceID, s.PackageDBIdentity, s.RuntimeHostKey)
			}
		}
		for _, ref := range f.References {
			if sources[ref.SHA256] && !ref.Retrieved.IsZero() {
				c.SourceHashes = appendUnique(c.SourceHashes, ref.SHA256)
			}
		}
		if len(c.SourceHashes) == 0 {
			fail("没有本轮有效的上游来源回执")
		}
		if len(c.EvidenceIDs) == 0 {
			fail("没有本轮组件证据")
		}
		if len(missing) > 0 {
			c.State, c.Detail = "unchecked", strings.Join(missing, "；")
		}
		sort.Strings(c.SourceHashes)
		sort.Strings(c.EvidenceIDs)
		sort.Strings(c.AssetIDs)
		c.EvidenceCount = len(c.EvidenceIDs)
		c.EvidenceDigest = hash([]byte(strings.Join(c.EvidenceIDs, "\n")))
		c.ID = identity("runtime-coverage-v1", f.ID, id, c.State, c.Detail, c.EvidenceDigest, strings.Join(c.SourceHashes, ","), c.CollectedAt.String())
		result = append(result, c)
	}
	return result
}

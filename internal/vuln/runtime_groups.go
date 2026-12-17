package vuln

import "donghuang/internal/inventory"

type phpRuntimeGroup struct {
	version                               string
	assets, evidence, components, targets []string
	stale, oldMappings                    bool
	unscoped                              int
}

func phpRuntimeGroups(s inventory.Snapshot) (map[string]*phpRuntimeGroup, []Coverage) {
	return upstreamRuntimeGroups(s, "php")
}

func upstreamRuntimeGroups(s inventory.Snapshot, component string) (map[string]*phpRuntimeGroup, []Coverage) {
	groups := map[string]*phpRuntimeGroup{}
	coverage := []Coverage{}
	if s.RuntimeCollection != nil || s.RuntimeComponents != nil {
		for _, c := range s.RuntimeComponents {
			if c.Component != component {
				continue
			}
			if c.Ownership == "package" {
				if component != "php" {
					coverage = append(coverage, Coverage{Kind: "runtime_component", Component: component, RuntimeComponentIDs: []string{c.ID}, TargetKeys: []string{c.SubjectKey}, EvidenceIDs: []string{c.EvidenceID}, State: "unchecked", ReasonCode: "package_content_origin_unverified", Detail: "仅确认包数据库路径归属；发行来源及启动器/核心内容尚未完整核验，未转用上游范围下结论"})
				}
				continue
			}
			gap := Coverage{Kind: "runtime_component", Component: component, RuntimeComponentIDs: []string{c.ID}, AssetIDs: append([]string{}, c.AssetIDs...), TargetKeys: []string{c.SubjectKey}, EvidenceIDs: []string{c.EvidenceID}, State: "unchecked", ReasonCode: "runtime_version_unverified", Detail: "运行组件的版本、范围或归属尚未核验"}
			identities := true
			for _, instance := range c.Instances {
				identities = identities && instance.ProcessKey != "" && instance.LivenessKey != "" && instance.BootID != "" && instance.StartTicks != "" && instance.BuildID != ""
			}
			if !identities || s.RuntimeHostKey == "" || c.Ownership != "unowned" || !c.Persistent || c.ScopeClass != "host" || c.SubjectKey == "" || c.InstanceCount == 0 || c.InstanceCount != len(c.Instances) {
				gap.ReasonCode = "runtime_subject_unverified"
				gap.Detail = "运行组件尚无完整的主机主体、实例或源码归属证据；没有按文件名猜测漏洞"
				coverage = append(coverage, gap)
				continue
			}
			valid := false
			for _, b := range c.Builds {
				if b.VersionState != "corroborated" || !upstreamRelease.MatchString(b.Version) || b.SHA256 == "" || b.MetadataDigest == "" || b.Method != inventory.RuntimeVersionMethod(component) {
					continue
				}
				instances := 0
				stale, oldMappings := false, false
				for _, instance := range c.Instances {
					if instance.BuildID != b.ID {
						continue
					}
					instances++
					stale = stale || instance.CodeState != "current"
					oldMappings = oldMappings || instance.MappingState != "current"
				}
				if instances == 0 {
					continue
				}
				g := groups[b.Version]
				if g == nil {
					g = &phpRuntimeGroup{version: b.Version}
					groups[b.Version] = g
				}
				g.stale, g.oldMappings = g.stale || stale, g.oldMappings || oldMappings
				valid = true
				g.components = appendUnique(g.components, c.ID)
				g.targets = appendUnique(g.targets, c.SubjectKey)
				g.evidence = appendUnique(g.evidence, c.EvidenceID)
				for _, id := range c.AssetIDs {
					g.assets = appendUnique(g.assets, id)
				}
				g.stale = g.stale || c.State == "stale" || c.State == "conflict" || containsString(c.Gaps, "unbound_same_path_instance")
			}
			if !valid {
				coverage = append(coverage, gap)
			}
		}
	} else if component == "php" {
		// Legacy snapshots are accepted only by their existing listener contract.
		// They are never converted into new installation subjects after the fact.
		for _, a := range s.Assets {
			if len(a.Packages) != 0 {
				continue
			}
			for _, p := range a.Processes {
				r := p.SourceRuntime
				if r == nil || r.Component != "php" {
					continue
				}
				if r.State != "verified" || !upstreamRelease.MatchString(r.Version) || r.EvidenceID == "" || r.SHA256 == "" || p.StartTicks == "" || p.StartTicks != r.StartTicks || p.PID != r.PID {
					coverage = append(coverage, Coverage{Component: "php", AssetIDs: []string{a.ID}, State: "unchecked", Detail: "运行 PHP 版本未核验：" + r.Reason})
					continue
				}
				g := groups[r.Version]
				if g == nil {
					g = &phpRuntimeGroup{version: r.Version}
					groups[r.Version] = g
				}
				g.assets = appendUnique(g.assets, a.ID)
				g.evidence = appendUnique(g.evidence, r.EvidenceID)
				g.stale = g.stale || r.CodeState != "current"
				g.oldMappings = g.oldMappings || p.RuntimeState != "current"
			}
		}
	}
	for version, g := range groups {
		if len(g.assets) == 0 && len(g.components) == 0 {
			delete(groups, version)
			continue
		}
		// Producers lend immutable evidence to multiple CVE records. Any later
		// append must allocate instead of modifying another published finding.
		g.assets = g.assets[:len(g.assets):len(g.assets)]
		g.components = g.components[:len(g.components):len(g.components)]
		g.targets = g.targets[:len(g.targets):len(g.targets)]
		g.evidence = g.evidence[:len(g.evidence):len(g.evidence)]
	}
	return groups, coverage
}

func bindRuntimeGroup(base Finding, g *phpRuntimeGroup, s inventory.Snapshot) []Finding {
	if len(g.components) == 0 {
		return []Finding{base}
	}
	out := []Finding{}
	for _, component := range s.RuntimeComponents {
		if !containsString(g.components, component.ID) {
			continue
		}
		f := base
		f.ID = identity("runtime-"+base.Component+"-v3", f.Vulnerability, g.version, component.SubjectKey)
		f.RuntimeSubjectKey = component.SubjectKey
		f.RuntimeComponentIDs = []string{component.ID}
		f.RuntimeTargetKeys = []string{component.SubjectKey}
		f.RuntimeHostKey = s.RuntimeHostKey
		f.SubjectKind = "source_runtime"
		// Local observation does not depend on advisory availability. Capture it
		// now so a partial feed cannot erase the original process obligation.
		f.RuntimeObservations = runtimeComponentObservations(s, f)
		f.AssetIDs = append([]string{}, component.AssetIDs...)
		f.AssetIDs = f.AssetIDs[:len(f.AssetIDs):len(f.AssetIDs)]
		f.DirectAssetIDs = f.AssetIDs
		f.EvidenceIDs = []string{component.EvidenceID}
		f.References = f.References[:len(f.References):len(f.References)]
		f.Conditions = append([]Condition{}, base.Conditions...)
		for i := range f.Conditions {
			f.Conditions[i].EvidenceIDs = []string{component.EvidenceID}
		}
		stale, mapping := component.State == "stale" || component.State == "conflict" || containsString(component.Gaps, "unbound_same_path_instance"), false
		for _, instance := range component.Instances {
			stale = stale || instance.CodeState != "current"
			mapping = mapping || instance.MappingState != "current"
		}
		if f.Status == "not_affected" && (stale || mapping) || f.Status == "suspected" && stale {
			f.Status, f.ReasonCode, f.Reason = "unknown", "runtime_stale", "该安装的旧实例或运行映射尚未排除；其他安装的健康状态不能代替此目标复测"
			f.RuntimeStale = true
		}
		if mapping {
			f.Conditions = append(f.Conditions, Condition{Description: "该安装仍有旧映射或映射未核验，需在维护窗口核对并复扫", Status: "unknown", EvidenceIDs: []string{component.EvidenceID}})
		}
		out = append(out, f)
	}
	return out
}

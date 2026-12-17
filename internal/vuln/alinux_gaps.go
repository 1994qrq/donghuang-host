package vuln

import (
	"sort"
	"strings"

	"donghuang/internal/inventory"
)

func rpmEvidenceID(p inventory.Package) string {
	return identity("rpm", p.Name, p.Version, p.Architecture, p.SourceRPM, p.Vendor, p.Signature, p.Module)
}

func alinuxComponentGap(s inventory.Snapshot, p inventory.Package, path, reason string, matches map[string][]alinuxThreshold, src Source, origin AlinuxOrigin) Coverage {
	c := Coverage{Kind: "component_gap", Path: path, Ecosystem: "alinux", Component: p.Name, Version: p.Version, Architecture: p.Architecture, CollectedAt: s.CollectedAt, State: "unchecked", ReasonCode: reason, EvidenceIDs: []string{rpmEvidenceID(p)}, SeverityCounts: map[string]int{}, Facts: map[string]string{"vendor": p.Vendor, "signature_hint": p.Signature, "source_rpm": p.SourceRPM, "module": p.Module}}
	c.Detail = map[string]string{
		"module_unverified":             "安装组件属于未核验模块流，其公告适用性尚未判定",
		"version_unverified":            "安装EVR缺失或无效，无法判定公告适用性",
		"package_provenance_unknown":    "厂商、签名线索或发行版标记未核验，不能按同名包下漏洞结论",
		"repository_membership_unknown": "完整官方索引未收录此精确构建；这不证明它恶意或不受影响",
		"repository_identity_conflict":  "官方索引对同一构建身份给出不同包摘要，来源冲突需核验",
		"origin_index_unavailable":      "官方构建索引未完全获取，该组件来源本轮未核对",
		"no_published_fix_record":       "已核对的公告未列出本包名和架构；仅有已发布修复源，不能排除漏洞",
	}[reason]
	if reason == "kernel_branch_unverified" {
		c.Detail = "本机内核版本分支或发行版release方案尚未核验，不能跨分支套用修复阈值"
	}
	for _, a := range s.Assets {
		for _, ap := range append(append([]inventory.Package{}, a.Packages...), a.RuntimePackages...) {
			if ap.Name == p.Name && ap.Version == p.Version && ap.Architecture == p.Architecture {
				c.AssetIDs = appendUnique(c.AssetIDs, a.ID)
			}
		}
	}
	c.TargetKeys = inventory.TargetKeys(s, c.AssetIDs)
	if path == "alinux_kernel" && s.Kernel != nil {
		c.AssetIDs = nil
		c.TargetKeys = nil
		if s.Kernel.SubjectKey != "" {
			c.TargetKeys = []string{s.Kernel.SubjectKey}
		}
		if s.Kernel.EvidenceID != "" {
			c.EvidenceIDs = appendUnique(c.EvidenceIDs, s.Kernel.EvidenceID)
		}
	}
	if src.SHA256 != "" {
		c.SourceHashes = appendUnique(c.SourceHashes, src.SHA256)
	}
	for _, sha := range origin.SourceHashes {
		c.SourceHashes = appendUnique(c.SourceHashes, sha)
	}
	for id, rows := range matches {
		c.AdvisoryIDs = append(c.AdvisoryIDs, id)
		if cvePattern.MatchString(id) {
			c.CVECount++
		} else {
			c.AdvisoryCount++
		}
		level := "unknown"
		for _, row := range rows {
			if severityWeight(severity(row.Advisory.Severity)) > severityWeight(level) {
				level = severity(row.Advisory.Severity)
			}
		}
		c.SeverityCounts[level]++
	}
	sort.Strings(c.AdvisoryIDs)
	sort.Strings(c.SourceHashes)
	sort.Strings(c.TargetKeys)
	sort.Strings(c.EvidenceIDs)
	c.Records = len(c.AdvisoryIDs)
	c.EvidenceCount = len(c.EvidenceIDs)
	c.EvidenceDigest = hash([]byte(strings.Join(c.EvidenceIDs, "\n")))
	c.ScopeKey = identity("alinux-component", path, p.Name, p.Version, p.Architecture, strings.Join(c.TargetKeys, ","))
	c.ID = identity("component-gap-v1", c.ScopeKey, c.ReasonCode, c.CollectedAt.String(), c.EvidenceDigest, strings.Join(c.SourceHashes, ","), strings.Join(c.AdvisoryIDs, ","))
	return c
}

// Only non-verdict candidates with exactly the same package evidence can be
// folded into an explicit gap. Ever-confirmed risk is never absorbed.
func absorbComponentUnknown(out *Snapshot, f Finding) bool {
	if f.Status != "unknown" || historicalRisk(f) {
		return false
	}
	componentReason := f.ReasonCode == "package_provenance_unknown" || f.ReasonCode == "repository_membership_unknown" || f.ReasonCode == "repository_identity_conflict" || f.ReasonCode == "origin_index_unavailable" || f.ReasonCode == "module_unverified" || f.ReasonCode == "version_unverified"
	if !componentReason {
		return false
	}
	for i := range out.Coverage {
		c := &out.Coverage[i]
		if c.Kind != "component_gap" || c.Path != f.Path || c.Component != f.Component || c.Version != f.Installed || f.Architecture != "" && c.Architecture != f.Architecture || !containsString(c.AdvisoryIDs, f.Vulnerability) {
			continue
		}
		if (f.ReasonCode == "module_unverified" || f.ReasonCode == "version_unverified") && c.ReasonCode != f.ReasonCode {
			continue
		}
		matched := false
		// The first ID in a gap must not be assumed to be the RPM ID after sort;
		// compare all evidence. Runtime-only equality is insufficient, so derive
		// the package evidence from the public fields captured in the gap.
		pkg := inventory.Package{Name: c.Component, Version: c.Version, Architecture: c.Architecture, SourceRPM: c.Facts["source_rpm"], Vendor: c.Facts["vendor"], Signature: c.Facts["signature_hint"], Module: c.Facts["module"]}
		matched = containsString(f.EvidenceIDs, rpmEvidenceID(pkg))
		if !matched {
			continue
		}
		if f.Path == "alinux_kernel" {
			if len(f.RuntimeTargetKeys) == 0 {
				continue
			}
			for _, key := range f.RuntimeTargetKeys {
				matched = matched && containsString(c.TargetKeys, key)
			}
		}
		if !matched {
			continue
		}
		c.AbsorbedIDs = appendUnique(c.AbsorbedIDs, f.ID)
		return true
	}
	return false
}

// After the first migration round the old candidate Findings no longer exist.
// Preserve their audit identifiers on subsequent observations of the same
// component/version/architecture/target scope; this never creates a verdict.
func carryComponentAbsorption(out *Snapshot, previous Snapshot) {
	prior := map[string][]Coverage{}
	for _, c := range previous.Coverage {
		if c.Kind == "component_gap" && c.ScopeKey != "" && len(c.AbsorbedIDs) > 0 {
			prior[c.ScopeKey] = append(prior[c.ScopeKey], c)
		}
	}
	for i := range out.Coverage {
		c := &out.Coverage[i]
		if c.Kind != "component_gap" || c.ScopeKey == "" {
			continue
		}
		seen := map[string]bool{}
		for _, id := range c.AbsorbedIDs {
			seen[id] = true
		}
		for _, before := range prior[c.ScopeKey] {
			if before.Path != c.Path || before.Component != c.Component || before.Version != c.Version || before.Architecture != c.Architecture {
				continue
			}
			same := true
			for _, key := range []string{"vendor", "signature_hint", "source_rpm", "module"} {
				same = same && before.Facts[key] == c.Facts[key]
			}
			if !same {
				continue
			}
			for _, id := range before.AbsorbedIDs {
				if !seen[id] {
					c.AbsorbedIDs = append(c.AbsorbedIDs, id)
					seen[id] = true
				}
			}
		}
	}
}

package vuln

import (
	"donghuang/internal/inventory"
	"slices"
	"sort"
	"strings"
)

func completeRuntimeDisplayGroup(group *Finding, members []Finding, s inventory.Snapshot, proofs map[string]Coverage) {
	group.RuntimeSubjectKey = "" // A presentation group is never one installation.
	group.RuntimeMembers = []RuntimeMemberAssessment{}
	group.UnassessedRuntimeIDs = []string{}
	versions, fixes := []string{}, []string{}
	complete := len(members) > 0
	for _, f := range members {
		group.RuntimeMembers = append(group.RuntimeMembers, RuntimeMemberAssessment{ID: f.ID, SubjectKey: f.RuntimeSubjectKey, ComponentIDs: append([]string{}, f.RuntimeComponentIDs...), Version: f.Installed, Status: f.Status, Reason: f.Reason})
		versions = appendUnique(versions, f.Installed)
		if f.Fixed != "" {
			for _, fix := range strings.Split(f.Fixed, " / ") {
				fixes = appendUnique(fixes, fix)
			}
		}
		complete = complete && f.Status == "not_affected" && currentRuntimeEvidence(f, s) && len(f.CoverageIDs) > 0
		for _, id := range f.CoverageIDs {
			proof, exists := proofs[id]
			complete = complete && exists && RuntimeProofBinds(f, proof) && proof.CollectedAt.Equal(s.CollectedAt)
		}
	}
	for _, component := range s.RuntimeComponents {
		if component.Component != group.Component || component.Ownership == "package" {
			continue
		}
		known := false
		for _, f := range members {
			known = known || containsString(f.RuntimeComponentIDs, component.ID) && containsString(f.EvidenceIDs, component.EvidenceID)
		}
		if !known || component.State != "consistent" || !component.Persistent {
			group.UnassessedRuntimeIDs = appendUnique(group.UnassessedRuntimeIDs, component.ID)
		}
	}
	if group.Status == "not_affected" && (!complete || len(group.UnassessedRuntimeIDs) > 0) {
		group.Status, group.ReasonCode, group.Reason = "unknown", "runtime_group_incomplete", "部分安装或历史成员缺少完整核验；已核对成员的不受影响结论不覆盖其他安装"
	}
	sort.Strings(versions)
	slices.SortFunc(fixes, CompareDeb)
	group.Installed = strings.Join(versions, " / ")
	group.Fixed = strings.Join(fixes, " / ")
	sort.Slice(group.RuntimeMembers, func(i, j int) bool { return group.RuntimeMembers[i].ID < group.RuntimeMembers[j].ID })
}

// RuntimeProofBinds validates the installation contract of a v3 runtime receipt.
// Callers additionally check collection freshness and source availability for
// their operation. A checked receipt from B cannot certify installation A.
func RuntimeProofBinds(f Finding, c Coverage) bool {
	if f.Path != "upstream_runtime" || f.RuntimeSubjectKey == "" || f.RuntimeHostKey == "" || f.RuntimeScopeUnknown || f.LegacyRuntime != nil || len(f.RuntimeComponentIDs) != 1 || len(f.RuntimeTargetKeys) != 1 || f.RuntimeTargetKeys[0] != f.RuntimeSubjectKey {
		return false
	}
	if c.State != "checked" || c.RuntimeProofVersion != 4 || c.RuntimeProofID == "" || c.Path != f.Path || c.Ecosystem != f.Ecosystem || c.Component != f.Component || c.Version != f.Installed || len(c.SourceHashes) == 0 || len(c.EvidenceIDs) == 0 {
		return false
	}
	if len(c.RuntimeComponentIDs) != 1 || c.RuntimeComponentIDs[0] != f.RuntimeComponentIDs[0] || len(c.TargetKeys) != 1 || c.TargetKeys[0] != f.RuntimeSubjectKey || c.Facts["runtime_subject_key"] != f.RuntimeSubjectKey || c.Facts["runtime_host_key"] != f.RuntimeHostKey {
		return false
	}
	for _, id := range c.EvidenceIDs {
		if !containsString(f.EvidenceIDs, id) {
			return false
		}
	}
	return c.ID == identity("runtime-coverage-v1", f.ID, c.RuntimeComponentIDs[0], c.State, c.Detail, c.EvidenceDigest, strings.Join(c.SourceHashes, ","), c.CollectedAt.String())
}

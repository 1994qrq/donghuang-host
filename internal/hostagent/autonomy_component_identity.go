package hostagent

import (
	"slices"
	"strings"

	"donghuang/internal/inventory"
	"donghuang/internal/vuln"
)

// Host discovery and a process-derived view can point at the same installed
// metadata. A path/name match alone is not enough, especially across containers.
// Keep the collector's individual records; coalesce only investigation work.
func componentInstallationAliases(s inventory.Snapshot) map[string]string {
	type installation struct{ id, kind string }
	groups := map[string][]installation{}
	for _, env := range s.AppEnvironments {
		if (env.ScopeKind != "host" && env.ScopeKind != "host_derived") || env.HostKey == "" || env.DirectoryIdentity == "" || env.Path == "" {
			continue
		}
		for _, d := range env.Dependencies {
			if d.ID == "" || d.State != "collected" || d.EvidenceID == "" || d.MetadataPath == "" || d.NormalizedName == "" {
				continue
			}
			key := autonomyDigest([]string{env.HostKey, env.DirectoryIdentity, env.Path, d.Path, d.MetadataPath, d.Ecosystem, d.NormalizedName, d.Version, d.Origin, d.EvidenceID})
			groups[key] = append(groups[key], installation{d.ID, env.ScopeKind})
		}
	}
	aliases, ambiguous := map[string]string{}, map[string]bool{}
	for _, group := range groups {
		canonical := ""
		for _, d := range group {
			if d.kind == "host" && (canonical == "" || d.id < canonical) {
				canonical = d.id
			}
		}
		if canonical == "" {
			continue
		}
		for _, d := range group {
			if prior, ok := aliases[d.id]; ok && prior != canonical {
				ambiguous[d.id] = true
			}
			aliases[d.id] = canonical
		}
	}
	for id, canonical := range aliases {
		if ambiguous[id] || ambiguous[canonical] {
			delete(aliases, id)
		}
	}
	return aliases
}

func aliasedComponentID(f *vuln.Finding, aliases map[string]string) string {
	copy := *f
	if canonical := aliases[f.AppInstallationID]; canonical != "" {
		copy.AppInstallationID = canonical
	}
	return componentID(&copy)
}

// These keys affect scheduling and the console's history grouping, never the
// identity of an execution target, a vulnerability record or a repair receipt.
func componentTaskAliases(s inventory.Snapshot) map[string]string {
	installations := componentInstallationAliases(s)
	out := map[string]string{}
	for _, env := range s.AppEnvironments {
		for _, d := range env.Dependencies {
			if canonical := installations[d.ID]; canonical != "" {
				f := vuln.Finding{Component: d.NormalizedName, Ecosystem: d.Ecosystem, AppInstallationID: d.ID}
				out[componentID(&f)] = aliasedComponentID(&f, installations)
			}
		}
	}
	return out
}

func canonicalComponentTask(id string, aliases map[string]string) string {
	if canonical := aliases[id]; canonical != "" {
		return canonical
	}
	return id
}

func componentFindingFacts(f *vuln.Finding, bindings map[string]string, installed map[string][]string) []any {
	var exposure, conditions []string
	for _, id := range componentAssets(f) {
		exposure = append(exposure, id+"/"+bindings[id])
	}
	for _, c := range f.Conditions {
		conditions = append(conditions, c.Description+"\x00"+c.Status)
	}
	return []any{f.ID, f.Vulnerability, f.Component, f.Architecture, f.Installed, f.SourceVersion, f.Fixed, f.Status, f.Severity, f.KEV, f.ReasonCode, f.SourceVerification, f.SourceConflictKind, f.RuntimeStale, f.RuntimeAssessment, f.RuntimeDisposition, f.NeedsRevalidation, f.PendingKernelVersion, f.KernelRestartReady, sortedFacts(exposure), sortedFacts(conditions), installed[f.Component]}
}

func componentEvidenceUnavailable(f *vuln.Finding) bool {
	return f.Status == "unknown" && slices.Contains([]string{"feed_unavailable", "evidence_missing", "app_advisory_unverified", "app_collection_incomplete", "runtime_evidence_incomplete"}, f.ReasonCode)
}

func (a *Agent) rememberAutonomyTaskLocked(t autonomyTask) {
	if a.autonomy.TaskHistory == nil {
		return
	}
	if t.WaitingEvidence {
		// A failed collection is not a new investigation and must not overwrite
		// the last inspected fingerprint, result or bounded retry allowance.
		if prior, ok := a.autonomy.TaskHistory[t.ID]; ok {
			prior.LastSeen = t.LastSeen
			a.autonomy.TaskHistory[t.ID] = prior
		}
		return
	}
	a.autonomy.TaskHistory[t.ID] = taskHistory(t)
}

func aliasedInvestigationGroup(task string, aliases map[string]string) string {
	if strings.HasPrefix(task, "vulnerability:") {
		task = canonicalComponentTask(task, aliases)
	}
	return vulnerabilityFamily(task)
}

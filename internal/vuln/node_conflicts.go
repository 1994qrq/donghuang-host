package vuln

// A secondary outage cannot erase a contradiction actually observed earlier.
// Clearing it requires comparable, fresh NVD exclusion for this installation and
// version; an empty response or a completed catalog with no matching CVE is not
// a retraction of the earlier assertion.
func preserveNodeSourceConflicts(current, nvd []Finding, coverage []Coverage, previous ...[]Finding) {
	for i := range current {
		f := &current[i]
		if f.Component != "nodejs" || f.Path != "upstream_runtime" || f.RuntimeSubjectKey == "" {
			continue
		}
		resolved := false
		positive := false
		for _, row := range nvd {
			if row.ID != f.ID {
				continue
			}
			positive = positive || row.NVDPositiveObserved || row.Status == "suspected" || row.ReasonCode == "version_hit_condition_unverified"
			versionOut := row.ReasonCode == "upstream_excluded" && row.Status == "not_affected" || row.ReasonCode == "version_scope_excluded"
			if !versionOut {
				continue
			}
			for _, c := range coverage {
				resolved = resolved || completeRuntimeQuery(c) && c.Version == f.Installed && len(f.RuntimeComponentIDs) == 1 && containsString(c.RuntimeComponentIDs, f.RuntimeComponentIDs[0])
			}
		}
		f.NVDPositiveObserved = positive
		if resolved && !positive {
			continue
		}
		for _, batch := range previous {
			for _, old := range batch {
				if !old.NVDPositiveObserved && old.SourceConflictKind != "cross_source" || old.Vulnerability != f.Vulnerability || old.Component != f.Component || old.RuntimeSubjectKey != f.RuntimeSubjectKey || old.RuntimeHostKey != f.RuntimeHostKey {
					continue
				}
				f.NVDPositiveObserved = true
				if old.SourceConflictKind == "cross_source" {
					f.SourceConflictKind = "cross_source"
				}
				if f.Status == "not_affected" {
					f.SourceConflictKind = "cross_source"
					f.Status, f.ReasonCode, f.Reason = "unknown", "conflict_unrecheckable", "此前已观察到 NVD 受影响范围；本轮尚无可比较的新 NVD 排除证据，不能因来源不可用或条目消失确认修复"
				}
				if nodeSeverityRank(old.Severity) > nodeSeverityRank(f.Severity) {
					f.Severity = old.Severity
				}
				for _, ref := range old.References {
					found := false
					for _, have := range f.References {
						found = found || have.URL == ref.URL && have.SHA256 == ref.SHA256 && have.Excerpt == ref.Excerpt && have.RecordKey == ref.RecordKey
					}
					if !found {
						f.References = append(append([]Reference{}, f.References...), ref)
					}
				}
			}
		}
	}
}

// Query completion and applicability parsing are independent: an unrelated
// malformed advisory must not erase a fresh, explicit exclusion for this CVE.
func completeRuntimeQuery(c Coverage) bool {
	return c.Kind == "runtime_query" && (c.State == "checked" || c.State == "checked_with_gaps" && c.Facts["query_complete"] == "true")
}

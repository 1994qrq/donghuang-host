package vuln

import (
	"encoding/json"
	"sort"
	"strings"
)

func nodeRecordSignature(text string) string {
	rows, err := decodeNodeCatalog([]byte(`{"record":` + text + `}`))
	if err != nil {
		return ""
	}
	var row nodeOfficialRecord
	if json.Unmarshal(rows["record"], &row) != nil || row.Vulnerable == "" || strings.TrimSpace(row.Description) == "" && strings.TrimSpace(row.Overview) == "" {
		return ""
	}
	env := append([]string{}, row.Environments...)
	sort.Strings(env)
	b, _ := json.Marshal([]any{row.Vulnerable, row.Patched, strings.TrimSpace(row.Description), strings.TrimSpace(row.Overview), row.Ref, env})
	return hash(b)
}

// A mutable catalog key alone is insufficient: require the same identity-bearing
// text, version constraints and environment on that exact record. A changed or
// truncated record is retained as unknown instead of being silently relabelled.
func nodeRecordContinuity(old Finding, current []Reference) bool {
	for _, before := range old.References {
		if before.URL != nodeOfficialURL || before.RecordKey != old.Vulnerability || before.SHA256 == "" {
			continue
		}
		signature := nodeRecordSignature(before.Excerpt)
		if signature == "" {
			continue
		}
		for _, now := range current {
			if now.URL == nodeOfficialURL && now.RecordKey == old.Vulnerability && now.SHA256 != "" && nodeRecordSignature(now.Excerpt) == signature {
				return true
			}
		}
	}
	return false
}

// Rebind only the comparison copy of a previous one-to-one, vendor-declared
// NODE-CORE -> CVE alias. Original receipts and previous snapshots stay immutable.
// Preserving all old process observations lets the ordinary generation guard
// prevent an identifier promotion from laundering a still-running old process.
func canonicalRuntimeAliasHistory(previous Snapshot, current []Finding, sources []Source) Snapshot {
	ready := map[string]bool{}
	for _, s := range sources {
		if s.URL == nodeOfficialURL && s.State == "ready" && s.SHA256 != "" {
			ready[s.SHA256] = true
		}
	}
	if len(ready) == 0 {
		return previous
	}
	previous.Findings = append([]Finding{}, previous.Findings...)
	for i := range previous.Findings {
		old := &previous.Findings[i]
		if old.Component != "nodejs" || old.Path != "upstream_runtime" || !strings.HasPrefix(old.Vulnerability, "NODE-CORE-") || old.RuntimeSubjectKey == "" || old.RuntimeHostKey == "" {
			continue
		}
		ids := map[string]bool{}
		for _, now := range current {
			if now.Component != "nodejs" || now.Path != old.Path || now.RuntimeSubjectKey != old.RuntimeSubjectKey || now.RuntimeHostKey != old.RuntimeHostKey || !cvePattern.MatchString(now.Vulnerability) || !containsString(now.Aliases, old.Vulnerability) {
				continue
			}
			for _, ref := range now.References {
				if ref.URL == nodeOfficialURL && ready[ref.SHA256] && nodeRecordContinuity(*old, []Reference{ref}) {
					ids[now.Vulnerability] = true
				}
			}
		}
		if len(ids) != 1 {
			continue
		}
		old.Aliases = appendUnique(append([]string{}, old.Aliases...), old.Vulnerability)
		for id := range ids {
			old.Vulnerability = id
		}
	}
	return previous
}

package vuln

import (
	"slices"
	"strings"
)

// OSV serves one vulnerability once per database: GitHub's record and the one
// of the language's own security team are separate advisories that name each
// other. An installation has the problem once.

// aliasRank decides which record keeps its number. GitHub rates severity, the
// PyPI database usually does not, and the choice has to be the same each round.
func aliasRank(id string) int {
	switch {
	case strings.HasPrefix(id, "GHSA-"):
		return 0
	case cvePattern.MatchString(id):
		return 1
	}
	return 2
}

func aliasBefore(a, b string) bool {
	if x, y := aliasRank(a), aliasRank(b); x != y {
		return x < y
	}
	return a < b
}

func cveNames(f *Finding) []string {
	out := []string{}
	for _, id := range append([]string{f.Vulnerability}, f.Aliases...) {
		if cvePattern.MatchString(id) {
			out = appendUnique(out, id)
		}
	}
	slices.Sort(out)
	return out
}

// sameAdvisory is deliberately narrow. An advisory that covers several CVEs is
// not the same as one that covers only the first of them.
func sameAdvisory(a, b *Finding) bool {
	x, y := cveNames(a), cveNames(b)
	if len(x) > 0 && len(y) > 0 {
		return slices.Equal(x, y)
	}
	return slices.Contains(a.Aliases, b.Vulnerability) || slices.Contains(b.Aliases, a.Vulnerability)
}

func advisoryRead(f *Finding) bool { return f.ReasonCode != "app_advisory_unverified" }

// Two records that disagree about this installation are both kept: the
// disagreement is something the owner has to see.
func sameVerdict(a, b *Finding) bool {
	return !advisoryRead(a) || !advisoryRead(b) || a.Status == b.Status && a.DiskAssessment == b.DiskAssessment && a.ReasonCode == b.ReasonCode
}

// laterFix returns the fix that satisfies both records.
func laterFix(ecosystem, a, b string) string {
	if a == "" {
		return b
	}
	if b == "" || a == b {
		return a
	}
	n, comparable := appVersionCompare(ecosystem, a, b)
	switch {
	case !comparable:
		return a + " / " + b
	case n < 0:
		return b
	}
	return a
}

// excludedBy reports that one record rules this version out by its published
// range, while the database named the version under the other number, whose
// record could not be read. The range of the unread one may be wider.
func excludedBy(read, unread *Finding, named map[string]bool) bool {
	return advisoryRead(read) && !advisoryRead(unread) && read.DiskAssessment == "not_affected" && named[unread.ID]
}

func foldAdvisory(kept *Finding, other Finding, named map[string]bool) {
	conflict, unread := excludedBy(kept, &other, named) || excludedBy(&other, kept, named), kept.Reason
	if advisoryRead(kept) {
		unread = other.Reason
	}
	if !advisoryRead(kept) && advisoryRead(&other) {
		kept.Status, kept.DiskAssessment, kept.ReasonCode, kept.Reason = other.Status, other.DiskAssessment, other.ReasonCode, other.Reason
		kept.Fixed = ""
	}
	if conflict {
		kept.Status, kept.DiskAssessment, kept.ReasonCode, kept.Reason = "unknown", "unknown", "app_source_conflict", unread
	}
	if advisoryRead(&other) {
		kept.Fixed = laterFix(kept.Ecosystem, kept.Fixed, other.Fixed)
	}
	if severityWeight(other.Severity) > severityWeight(kept.Severity) {
		kept.Severity = other.Severity
	}
	if kept.Summary == "" {
		kept.Summary = other.Summary
	}
	aliases := slices.Clone(kept.Aliases)
	for _, id := range append([]string{other.Vulnerability}, other.Aliases...) {
		if id != kept.Vulnerability {
			aliases = appendUnique(aliases, id)
		}
	}
	kept.Aliases = aliases
	refs := slices.Clone(kept.References)
	for _, ref := range other.References {
		if ref.URL == osvQueryURL {
			refs = withLatestReceipt(refs, ref)
		} else if !slices.Contains(refs, ref) {
			refs = append(refs, ref)
		}
	}
	kept.References = refs
	pending := slices.Clone(kept.PendingRuntimeProcesses)
	for _, observation := range other.PendingRuntimeProcesses {
		pending = appendRuntimeObservation(pending, observation)
	}
	kept.PendingRuntimeProcesses = pending
}

// foldAdvisories reports each vulnerability of an installation once. named
// holds the records whose number this round's version query returned.
func foldAdvisories(rows []Finding, named map[string]bool) []Finding {
	order := make([]int, 0, len(rows))
	for i := range rows {
		if rows[i].Path == "osv" && rows[i].AppInstallationID != "" {
			order = append(order, i)
		}
	}
	slices.SortStableFunc(order, func(a, b int) int {
		x, y := &rows[a], &rows[b]
		switch {
		case aliasBefore(x.Vulnerability, y.Vulnerability):
			return -1
		case aliasBefore(y.Vulnerability, x.Vulnerability):
			return 1
		}
		return 0
	})
	folded := map[int]bool{}
	byInstall := map[string][]int{}
	out := slices.Clone(rows)
	for _, i := range order {
		target := -1
		for _, k := range byInstall[out[i].AppInstallationID] {
			if sameAdvisory(&out[k], &out[i]) && sameVerdict(&out[k], &out[i]) {
				target = k
				break
			}
		}
		if target < 0 {
			byInstall[out[i].AppInstallationID] = append(byInstall[out[i].AppInstallationID], i)
			continue
		}
		foldAdvisory(&out[target], out[i], named)
		folded[i] = true
	}
	kept := out[:0]
	for i := range out {
		if !folded[i] {
			kept = append(kept, out[i])
		}
	}
	return kept
}

// foldedHistory rebinds the comparison copy of an earlier row to the record
// that speaks for it now. Without it the row that was folded away would come
// back as an earlier risk that this round did not look at, and the first
// sighting would be forgotten when GitHub publishes its record later.
func foldedHistory(previous Snapshot, current []Finding) Snapshot {
	now := map[string][]*Finding{}
	present := map[string]bool{}
	for i := range current {
		if f := &current[i]; f.Path == "osv" && f.AppInstallationID != "" {
			present[f.ID] = true
			now[f.AppInstallationID] = append(now[f.AppInstallationID], f)
		}
	}
	var rebound, rest []Finding
	for _, old := range previous.Findings {
		target := (*Finding)(nil)
		if old.Path == "osv" && old.AppInstallationID != "" && !present[old.ID] {
			for _, f := range now[old.AppInstallationID] {
				if slices.Contains(f.Aliases, old.Vulnerability) {
					if target != nil {
						target = nil
						break
					}
					target = f
				}
			}
		}
		if target == nil {
			rest = append(rest, old)
			continue
		}
		old.Aliases = appendUnique(slices.Clone(old.Aliases), old.Vulnerability)
		old.ID, old.Vulnerability = target.ID, target.Vulnerability
		rebound = append(rebound, old)
	}
	if len(rebound) == 0 {
		return previous
	}
	// The record's own row comes last, so that its history wins where only one
	// row per identity is looked at.
	previous.Findings = append(rebound, rest...)
	seen := map[string]int{}
	for i := range previous.Findings {
		f := &previous.Findings[i]
		if prior, ok := seen[f.ID]; ok && !previous.Findings[prior].FirstSeen.IsZero() && previous.Findings[prior].FirstSeen.Before(f.FirstSeen) {
			f.FirstSeen = previous.Findings[prior].FirstSeen
		}
		seen[f.ID] = i
	}
	return previous
}

// PublicID is the number to show an owner: the CVE when the record has one.
// The database's own number stays the key of the record.
func PublicID(f Finding) string {
	if strings.HasPrefix(f.Vulnerability, "CVE-") {
		return f.Vulnerability
	}
	for _, alias := range f.Aliases {
		if strings.HasPrefix(alias, "CVE-") {
			return alias
		}
	}
	return f.Vulnerability
}

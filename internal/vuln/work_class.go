package vuln

// A work class says what the owner can do about a record. Status alone cannot:
// "affected" covers both an upgrade that is ready to install and a problem the
// distribution has not fixed for anyone yet.
const (
	WorkRepair       = "repair"       // a fix or a restart is available now
	WorkSuspected    = "suspected"    // an upstream range matches; confirm first
	WorkAwaiting     = "awaiting"     // affected, and the distribution ships no fix
	WorkUndetermined = "undetermined" // evidence is missing
	WorkSettled      = "settled"      // nothing to do
)

// awaitingDiscount puts a record with no fix, or with the fix already installed,
// behind the ones an upgrade solves, without hiding its severity.
const awaitingDiscount = 15

func WorkClass(f Finding) string { return workClass(&f) }

func workClass(f *Finding) string {
	switch {
	case f.Status == "not_affected" || f.Status == "removed" || settledReason(f):
		return WorkSettled
	case f.Fixed == "" && (f.ReasonCode == "distro_pending" || f.ReasonCode == "distro_unfixed"):
		return WorkAwaiting
	case f.Status == "affected" || f.RuntimeStale:
		return WorkRepair
	case f.Status == "suspected":
		return WorkSuspected
	}
	return WorkUndetermined
}

// NeedsAction selects the default work list. A problem without a fix stays on
// it only when limiting access while waiting is worth the effort: it is known to
// be exploited, it is in a service's own package, or it is a serious one in a
// library a service loads. The rest is counted as awaiting.
func NeedsAction(f Finding) bool {
	switch workClass(&f) {
	case WorkRepair, WorkSuspected:
		return true
	case WorkAwaiting:
		serious := f.Severity == "critical" || f.Severity == "high"
		return f.KEV || len(f.DirectAssetIDs) > 0 || serious && len(f.AssetIDs) > 0
	case WorkUndetermined:
		return f.NeedsRevalidation || f.KEV
	}
	return false
}

// WorthInvestigating selects what the assistant spends its own budget on. A
// record nobody can act on, or one whose fix is already on disk, is left out.
func WorthInvestigating(f *Finding) bool {
	if f.Status == "unknown" && f.Severity != "high" && f.Severity != "critical" {
		return false
	}
	switch workClass(f) {
	case WorkRepair, WorkSuspected:
		return true
	case WorkAwaiting:
		return NeedsAction(*f)
	case WorkUndetermined:
		return !fixInstalled(f)
	}
	return false
}

// fixInstalled reports that every member already runs on a version with the
// fix, and only the proof that no process uses an older copy is missing. These
// reasons are reached from "not affected" and from nowhere else.
func fixInstalled(f *Finding) bool {
	if !DistroPath(f.Path) || f.Status != "unknown" {
		return false
	}
	installed := func(code string) bool {
		switch code {
		case "fixed_on_disk", "coverage_incomplete", "runtime_unverified", "runtime_stale", "distro_confirmed":
			return true
		}
		return false
	}
	for _, code := range f.ReasonCodes {
		if !installed(code) {
			return false
		}
	}
	return installed(f.ReasonCode)
}

// severityScore starts the priority. A problem nobody has rated is not known to
// be harmless, so it ranks above "low".
func severityScore(severity string) int {
	switch severity {
	case "critical":
		return 50
	case "high":
		return 40
	case "medium":
		return 25
	case "low":
		return 10
	}
	return 15
}

// workPriority adjusts a severity score to what can be done about the record.
func workPriority(f *Finding, score int) int {
	switch class := workClass(f); {
	case class == WorkSettled:
		return 0
	case f.KEV:
	case class == WorkAwaiting || fixInstalled(f) && !f.RuntimeStale:
		score = max(1, score-awaitingDiscount)
	}
	return min(score, 100)
}

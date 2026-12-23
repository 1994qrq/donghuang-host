package vuln

import "time"

func historicalRisk(f Finding) bool {
	return f.NeedsRevalidation || f.LastConfirmedStatus == "affected" || f.LastConfirmedStatus == "suspected" || f.Status == "affected" || f.Status == "suspected" || f.Status == "unknown" && (f.PreviousStatus == "affected" || f.PreviousStatus == "suspected")
}

// openProblem also covers verdicts the distribution gave without a fix.
func openProblem(f *Finding) bool {
	return historicalRisk(*f) || f.ReasonCode == "distro_pending" || f.ReasonCode == "distro_unfixed"
}

// settledReason marks verdicts that leave nothing to do although no receipt
// certifies a repair: the fix is installed, or the distribution rates the
// problem as having no real security impact.
func settledReason(f *Finding) bool {
	return f.Status == "unknown" && (f.ReasonCode == "fixed_on_disk" || f.ReasonCode == "distro_unimportant")
}

// Unavailable current evidence remains unknown, while unresolved earlier risk
// remains actionable. A source outage must not silently empty the work queue.
func carryConfirmedHistory(out *Snapshot, previous Snapshot, now time.Time) {
	old := map[string]*Finding{}
	for i := range previous.Findings {
		old[previous.Findings[i].ID] = &previous.Findings[i]
	}
	for i := range out.Findings {
		f := &out.Findings[i]
		before, ok := old[f.ID]
		if ok {
			f.LastConfirmedStatus, f.LastConfirmedAt = before.LastConfirmedStatus, before.LastConfirmedAt
			if f.LastConfirmedStatus == "" && (before.Status == "affected" || before.Status == "suspected" || before.Status == "not_affected") {
				f.LastConfirmedStatus, f.LastConfirmedAt = before.Status, before.LastSeen
				if f.LastConfirmedAt.IsZero() {
					f.LastConfirmedAt = previous.Completed
				}
			}
			if f.LastConfirmedStatus == "" && before.Status == "unknown" && (before.PreviousStatus == "affected" || before.PreviousStatus == "suspected") {
				// The exact old confirmation time is absent in this legacy shape.
				// Preserve the historical status without inventing a timestamp.
				f.LastConfirmedStatus = before.PreviousStatus
			}
		}
		if f.Status == "affected" || f.Status == "suspected" || f.Status == "not_affected" {
			f.LastConfirmedStatus, f.LastConfirmedAt = f.Status, now
		}
		// The date is kept apart from LastConfirmedAt, which moves with every scan.
		f.RepairedAt = time.Time{}
		if ok && (f.Status == "not_affected" || f.Status == "unknown" && f.ReasonCode == "fixed_on_disk") {
			if f.RepairedAt = before.RepairedAt; f.RepairedAt.IsZero() && openProblem(before) {
				f.RepairedAt = now
			}
		}
		f.NeedsRevalidation = f.Status == "unknown" && !settledReason(f) && (f.LastConfirmedStatus == "affected" || f.LastConfirmedStatus == "suspected")
	}
}

package vuln

import "time"

func historicalRisk(f Finding) bool {
	return f.NeedsRevalidation || f.LastConfirmedStatus == "affected" || f.LastConfirmedStatus == "suspected" || f.Status == "affected" || f.Status == "suspected" || f.Status == "unknown" && (f.PreviousStatus == "affected" || f.PreviousStatus == "suspected")
}

// Unavailable current evidence remains unknown, while unresolved earlier risk
// remains actionable. A source outage must not silently empty the work queue.
func carryConfirmedHistory(out *Snapshot, previous Snapshot, now time.Time) {
	old := map[string]Finding{}
	for _, f := range previous.Findings {
		old[f.ID] = f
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
		f.NeedsRevalidation = f.Status == "unknown" && (f.LastConfirmedStatus == "affected" || f.LastConfirmedStatus == "suspected")
	}
}

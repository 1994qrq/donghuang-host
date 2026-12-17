package hostagent

import "time"

func chatAlertTimes(alerts []Alert) map[string]time.Time {
	out := make(map[string]time.Time, len(alerts))
	for _, alert := range alerts {
		out[alert.ID] = alert.Time
	}
	return out
}

// Legacy conversations did not store the original evidence time. Project it
// from retained alerts only if all refs still exist and predate this inquiry.
// A later merged event must not rewrite the time of an earlier investigation.
func conversationObservedAt(c Conversation, alerts map[string]time.Time) time.Time {
	if !c.ObservedAt.IsZero() {
		return c.ObservedAt
	}
	if !c.autonomous() || c.Subject.Kind != "alert" {
		return time.Time{}
	}
	var latest time.Time
	refs := c.Refs
	if len(refs) == 0 {
		refs = []ChatRef{c.Subject}
	}
	for _, ref := range refs {
		if ref.Kind != "alert" {
			continue
		}
		at := alerts[ref.ID]
		if at.IsZero() || at.After(c.Created) {
			return time.Time{}
		}
		if at.After(latest) {
			latest = at
		}
	}
	return latest
}

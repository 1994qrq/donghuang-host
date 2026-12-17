package hostagent

import "time"

// This is a historical receipt associated by source and episode time, not a
// claim that the particular alert triggered it or that the kernel still blocks.
type alertSourceResponse struct {
	ReceiptID string    `json:"receipt_id"`
	Time      time.Time `json:"time"`
	Expires   time.Time `json:"expires,omitzero"`
}

func sourceResponseIndex(actions []ActionReceipt) map[string][]ActionReceipt {
	out := map[string][]ActionReceipt{}
	for _, r := range actions {
		if r.Kind == "block" && r.Status == "applied" && validIP(r.Source) && !r.Time.IsZero() {
			out[r.Source] = append(out[r.Source], r)
		}
	}
	return out
}

func alertWithSourceResponse(item AlertItem, receipts map[string][]ActionReceipt) AlertItem {
	if !validIP(item.Source) || item.Time.IsZero() {
		return item
	}
	var best *ActionReceipt
	for _, r := range receipts[item.Source] {
		if r.Time.After(item.Time.Add(5 * time.Minute)) {
			continue
		}
		if r.Time.Before(item.Time) && !r.Expires.IsZero() && !r.Expires.After(item.Time) {
			continue
		}
		if best == nil || r.Time.After(best.Time) {
			copy := r
			best = &copy
		}
	}
	if best != nil {
		item.SourceResponse = &alertSourceResponse{best.ID, best.Time, best.Expires}
	}
	return item
}

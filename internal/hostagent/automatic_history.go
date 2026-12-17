package hostagent

import "time"

// A source restriction follows a detection episode. Keep the original alert's
// action intact; a later restriction is a separate fact, not a rewritten past.
func sourceEpisode(al Alert) bool {
	switch al.Kind {
	case "web_probe", "web_recon", "web_honeypot", "web_login_failure", "web_blind_probe", "port_scan", "service_connect", "ssh_bruteforce":
		return true
	}
	return false
}

func relatedAutomaticAlerts(alerts []Alert, trigger Alert, at time.Time) []string {
	ids := []string{}
	for _, al := range alerts {
		if al.ID != trigger.ID && al.Source == trigger.Source && sourceEpisode(al) && !al.Time.After(at) && at.Sub(al.Time) <= reconWindow {
			ids = append(ids, al.ID)
			if len(ids) == 200 {
				break
			}
		}
	}
	return ids
}

func recordAutomaticBlock(state *State, trigger Alert, at time.Time) {
	if trigger.Action != "blocked" && trigger.Action != "failed" {
		return
	}
	status := "applied"
	if trigger.Action == "failed" {
		status = "failed"
	}
	state.Actions = append(state.Actions, ActionReceipt{
		ID:   sensorID("automatic-block", trigger.ID, at.UTC().Format(time.RFC3339Nano)),
		Kind: "block", Source: trigger.Source, AlertID: trigger.ID,
		RelatedAlertIDs: relatedAutomaticAlerts(state.Alerts, trigger, at),
		Reason:          trigger.Summary, Detail: trigger.ActionDetail, Status: status,
		Time: at.UTC(), Expires: trigger.Expires, Origin: "automatic", Permanent: trigger.PermanentBan,
	})
	if len(state.Actions) > 500 {
		state.Actions = state.Actions[len(state.Actions)-500:]
	}
}

// Older versions stored rule outcomes only on the triggering alert. Expose
// those as explicitly historical records without writing invented receipts.
func (a *Agent) automaticFollowupsLocked(target Alert) []ActionReceipt {
	out := []ActionReceipt{}
	if target.Source == "" || !sourceEpisode(target) {
		return out
	}
	known := map[string]bool{}
	for _, r := range a.state.Actions {
		if r.Kind == "block" && r.AlertID != "" && r.Origin == "automatic" {
			known[r.AlertID] = true
		}
		if r.Origin == "automatic" && r.AlertID != target.ID && stringIn(r.RelatedAlertIDs, target.ID) {
			out = append(out, r)
		}
	}
	for _, al := range a.state.Alerts {
		if al.ID == target.ID || known[al.ID] || al.ActionReused || al.Action != "blocked" || al.Source != target.Source || !sourceEpisode(al) {
			continue
		}
		if al.Time.Before(target.Time) || al.Time.Sub(target.Time) > reconWindow {
			continue
		}
		out = append(out, ActionReceipt{ID: "historical-" + al.ID, Kind: "block", Source: al.Source, AlertID: al.ID, Reason: al.Summary, Detail: "历史自动检测记录：" + al.ActionDetail, Status: "applied", Time: al.Time, Expires: al.Expires, Origin: "historical_rule", Permanent: al.PermanentBan})
	}
	return out
}

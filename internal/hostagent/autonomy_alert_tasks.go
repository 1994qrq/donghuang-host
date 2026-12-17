package hostagent

import (
	"slices"
	"strings"
)

func sourceInvestigationKind(kind string) bool {
	return attackShaped(kind) || kind == "web_blind_probe" || kind == "web_response_pattern" || kind == "web_error_burst" || kind == "service_connect"
}

// Related source alerts share one investigation. The real alert ID remains the
// task identity, so existing owner review and evidence bindings keep working.
func groupedAlertTasks(inputs []taskAlertInput) []autonomyTask {
	groups := map[string][]taskAlertInput{}
	for _, in := range inputs {
		key := "alert:" + in.ID
		if validIP(in.Source) && sourceInvestigationKind(in.Kind) {
			key = "source:" + canonicalIP(in.Source)
		}
		groups[key] = append(groups[key], in)
	}
	var tasks []autonomyTask
	for key, group := range groups {
		slices.SortFunc(group, func(l, r taskAlertInput) int {
			// Prefer an actual attack observation to a service-error symptom as
			// the representative, while keeping selection stable within a class.
			if attackShaped(l.Kind) != attackShaped(r.Kind) {
				if attackShaped(l.Kind) {
					return -1
				}
				return 1
			}
			return strings.Compare(l.ID, r.ID)
		})
		first := group[0]
		t := autonomyTask{ID: "alert:" + first.ID, Kind: "alert", FingerprintVersion: alertTaskFingerprintVersion, Label: clipRunes(first.Summary, 180), State: "queued", Detail: "已发现，等待取得本轮调查证据"}
		if strings.HasPrefix(key, "source:") {
			t.Source = canonicalIP(first.Source)
			t.Label = "来源 " + t.Source + " 的网络活动（" + itoa(len(group)) + " 条关联记录）"
		}
		var fingerprint []any
		for _, in := range group {
			if in.BlockedUntil.After(t.SourceBlockedUntil) {
				t.SourceBlockedUntil = in.BlockedUntil
			}
			t.SourceBlockedPermanent = t.SourceBlockedPermanent || in.BlockedPermanent
			t.Priority = max(t.Priority, taskPriority(in.Severity))
			if in.EvidenceTime.After(t.EvidenceTime) {
				t.EvidenceTime = in.EvidenceTime
			}
			fingerprint = append(fingerprint, []any{in.ID, in.Severity, in.FindingIDs, in.Compromise, in.EvidenceHash})
		}
		refs := slices.Clone(group)
		slices.SortFunc(refs, func(l, r taskAlertInput) int {
			if !l.EvidenceTime.Equal(r.EvidenceTime) {
				if l.EvidenceTime.After(r.EvidenceTime) {
					return -1
				}
				return 1
			}
			return strings.Compare(l.ID, r.ID)
		})
		for _, in := range refs {
			if len(t.Refs) < maxChatRefs {
				t.Refs = append(t.Refs, taskRef("alert", in.ID, in.Summary))
			}
		}
		t.Fingerprint = autonomyDigest(fingerprint)
		tasks = append(tasks, t)
	}
	return tasks
}

package hostagent

import (
	"encoding/json"
	"path/filepath"
	"time"
)

const alertTaskFingerprintVersion = 2

// v119 used only the alert's risk fields; v120 added original event references.
// A schema upgrade is not a newly observed attack. This bridge is deliberately
// limited to local, non-critical observations with complete older evidence. It
// reuses investigation history, never marks an alert resolved or grants action.
func migrateLocalAlertHistory(task autonomyTask, in taskAlertInput, history autonomyTaskHistory, priorCase *autonomyCase) (autonomyTaskHistory, bool) {
	if !legacyLocalAlertHistory(task, in, history) {
		return history, false
	}
	cutoff := history.LastChecked
	legacyFingerprint := autonomyDigest([]any{in.ID, in.Severity, in.FindingIDs, in.Compromise})
	legacyRiskMatches := history.Fingerprint == legacyFingerprint
	// Already-upgraded queued histories may have lost the old hash. Recover only
	// from their actual pre-v120 terminal case, not from model text or a path name.
	if !legacyRiskMatches {
		if history.Fingerprint != task.Fingerprint || priorCase == nil || priorCase.ID != history.LastCaseID || priorCase.TaskID != task.ID || priorCase.TaskFingerprint != "" || priorCase.Created.IsZero() || priorCase.Created.After(cutoff) || !priorCase.Updated.Equal(history.LastChecked) {
			return history, false
		}
		cutoff = priorCase.Created
		switch priorCase.State {
		case "no_action":
			history.State = "checked"
		case "unsupported":
			history.State = "unsupported"
		case "incomplete", "needs_owner", "needs_review", "sampled", "failed":
			history.State = "incomplete"
		default:
			return history, false
		}
	}
	switch history.State {
	case "queued", "checked", "sampled", "unsupported", "incomplete":
	default:
		return history, false
	}
	if in.EvidenceTime.After(cutoff) || in.AlertTime.After(cutoff) {
		return history, false
	}
	if history.State == "queued" {
		// The previous attempt remains incomplete; changing a fingerprint format
		// does not authorize endless retries of a historical observation.
		history.State = "incomplete"
	}
	history.Fingerprint = task.Fingerprint
	history.FingerprintVersion = alertTaskFingerprintVersion
	history.NextDue, history.RetryPending = time.Time{}, false
	return history, true
}

func legacyLocalAlertHistory(task autonomyTask, in taskAlertInput, history autonomyTaskHistory) bool {
	if task.Kind != "alert" || task.Source != "" || history.FingerprintVersion != 0 || history.LastChecked.IsZero() || history.LastCaseID == "" || history.State == "investigating" || in.Severity == "critical" || len(in.FindingIDs) != 0 || !in.EvidenceComplete || in.ProtectedChange {
		return false
	}
	switch in.Compromise {
	case "", "unknown", "not_observed", "unconfirmed":
	default:
		return false
	}
	switch in.Kind {
	case "suspicious_process", "temporary_script", "persistence_new", "persistence_changed", "persistence_removed", "file_integrity", "tunnel_tool", "ssh_forward":
	default:
		return false
	}
	return !in.EvidenceTime.IsZero() && !in.EvidenceTime.After(history.LastChecked) && !in.AlertTime.IsZero() && !in.AlertTime.After(history.LastChecked)
}

// Read only an exact retained reference, at most eight times per background
// reconciliation. No directory scan, no model call and no archive rewrite.
func (a *Agent) legacyAlertCase(task autonomyTask, in taskAlertInput, history autonomyTaskHistory, current *autonomyCase, budget *int) (*autonomyCase, bool) {
	if current != nil || !legacyLocalAlertHistory(task, in, history) || history.Fingerprint != task.Fingerprint || !repairID(history.LastCaseID) {
		return current, false
	}
	if *budget <= 0 {
		return nil, true
	}
	*budget--
	b, err := readLimited(filepath.Join(filepath.Dir(a.path), "autonomy-archive", history.LastCaseID+".json"), maxAutonomyCaseBytes)
	var x autonomyCase
	if err != nil || json.Unmarshal(b, &x) != nil || x.ID != history.LastCaseID {
		return nil, false
	}
	return &x, false
}

func investigationNeedsChangedEvidence(t autonomyTask) bool {
	return t.Component != nil || t.Kind == "alert"
}

// Configuration can change without a package/version change, so ordinary
// inventory investigations still get a daily refresh, not a new case every
// scheduler interval. New fingerprints and explicit retries remain immediate.
func inventoryInvestigation(t autonomyTask) bool { return t.Kind == "asset" || t.Kind == "packages" }

const inventoryInvestigationInterval = 24 * time.Hour

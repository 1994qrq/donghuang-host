package hostagent

import "encoding/json"

// These process-lifetime counters describe choices, not successful disk writes.
// Exactly one reason per nonbulk full-save decision. I/O/identity failures that
// stop the cursor are not fallbacks and remain in the existing failure ledger.
type deltaFallback uint8

const (
	deltaNone deltaFallback = iota
	deltaCheckpointDue
	deltaMissing
	deltaDifferentPath
	deltaNoBase
	deltaStale
	deltaTail
	deltaRecordLimit
	deltaFileBudget
	deltaOldStateHash
	deltaEventChanged
	deltaOtherField
	deltaClearedEffects
	deltaReplayMismatch
	deltaLineLimit
	deltaEncodeRejected
	deltaUpgradeActive
	deltaFallbackCount
)

var deltaFallbackNames = [deltaFallbackCount]string{"", "checkpoint_due", "delta_uninitialized", "different_state_path", "no_base_snapshot", "incorporated_old_generation", "uncommitted_tail", "record_limit", "file_headroom", "base_state_hash_changed", "retained_event_changed", "unpatchable_state_field", "block_effects_cleared", "replay_not_equivalent", "record_over_32k", "record_encoding_rejected", "upgrade_transaction_or_guard_unreadable"}

func (m *persistenceMetrics) deltaFallbackStatus() map[string]uint64 {
	out := make(map[string]uint64, int(deltaFallbackCount)-1)
	for i := deltaFallback(1); i < deltaFallbackCount; i++ {
		out[deltaFallbackNames[i]] = m.deltaFallback[i].Load()
	}
	return out
}

// Inspect only encoded fields already present in a rejected record. A field
// exceeding the entire line cap suffices on its own. Smaller combined fields,
// or events/effects with no oversized sensor, are not assigned to one sensor.
var deltaLargeFieldNames = [...]string{"combined_or_non_sensor", "audit", "recon", "clients", "port_sweeps", "other_sensor", "multiple_over_cap"}

func largeDeltaField(fields map[string]json.RawMessage) int {
	which := 0
	for k, v := range fields {
		if len(v) < maxStateDeltaLine {
			continue
		}
		if which != 0 {
			return 6
		}
		which = 5
		for i := 1; i <= 4; i++ {
			if k == deltaLargeFieldNames[i] {
				which = i
				break
			}
		}
	}
	return which
}

func (m *persistenceMetrics) deltaLargeStatus() map[string]uint64 {
	out := make(map[string]uint64, len(deltaLargeFieldNames))
	for i, k := range deltaLargeFieldNames {
		out[k] = m.deltaLargeField[i].Load()
	}
	return out
}

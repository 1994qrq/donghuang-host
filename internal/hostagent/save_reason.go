package hostagent

type saveReason uint8

const (
	saveOther saveReason = iota
	saveActionIntent
	saveActionReceipt
	saveAuditSensor
	saveAutonomyReceipt
	saveBehavior
	saveBlockEffects
	saveConfigChange
	saveCorrelationDelta
	saveEmergency
	saveExposureVerify
	saveJournalActionReceipt
	saveJournalAlert
	saveJournalCheckpoint
	saveJournalNonbulkEvent
	saveJournalSecurity
	saveMaintenance
	savePostureRefresh
	saveRemediation
	saveSensor
	saveServiceControl
	saveStartup
	saveTriage
	saveWebActionReceipt
	saveWebBatchCheckpoint
	saveWebBatchUrgent
	saveReasonCount
)

var saveReasonNames = [saveReasonCount]string{
	saveOther:                "other",
	saveActionIntent:         "action_intent",
	saveActionReceipt:        "action_receipt",
	saveAuditSensor:          "audit_sensor",
	saveAutonomyReceipt:      "autonomy_receipt",
	saveBehavior:             "behavior",
	saveBlockEffects:         "block_effects",
	saveConfigChange:         "config_change",
	saveCorrelationDelta:     "correlation_delta",
	saveEmergency:            "emergency",
	saveExposureVerify:       "exposure_verify",
	saveJournalActionReceipt: "journal_action_receipt",
	saveJournalAlert:         "journal_alert",
	saveJournalCheckpoint:    "journal_checkpoint",
	saveJournalNonbulkEvent:  "journal_nonbulk_event",
	saveJournalSecurity:      "journal_security",
	saveMaintenance:          "maintenance",
	savePostureRefresh:       "posture_refresh",
	saveRemediation:          "remediation",
	saveSensor:               "sensor",
	saveServiceControl:       "service_control",
	saveStartup:              "startup",
	saveTriage:               "triage",
	saveWebActionReceipt:     "web_action_receipt",
	saveWebBatchCheckpoint:   "web_batch_checkpoint",
	saveWebBatchUrgent:       "web_batch_urgent",
}

func (m *persistenceMetrics) saveReasons() (map[string]uint64, map[string]uint64) {
	writes, bytes := map[string]uint64{}, map[string]uint64{}
	for i, name := range saveReasonNames {
		writes[name] = m.perReason[i].writes.Load()
		bytes[name] = m.perReason[i].bytes.Load()
	}
	return writes, bytes
}

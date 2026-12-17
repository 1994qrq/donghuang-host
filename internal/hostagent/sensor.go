package hostagent

import (
	"context"
	"time"
)

func (a *Agent) WebSensorState(state string) {
	a.mu.Lock()
	a.webSensor = state
	a.assetRevision++
	a.touchReadModelLocked()
	a.mu.Unlock()
}
func (a *Agent) WebSensorDropped() {
	a.mu.Lock()
	a.webDropped++
	a.assetRevision++
	a.touchReadModelLocked()
	a.mu.Unlock()
}

// The optional HTTP module sends already-redacted evidence through a bounded
// in-process queue. It never supplies host firewall commands or raw credentials.
func (a *Agent) RecordSensorEvent(ctx context.Context, event Event) error {
	a.processMu.Lock()
	defer a.processMu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	a.mu.Lock()
	if !a.status.StorageOK {
		a.mu.Unlock()
		return ErrStorageUnavailable
	}
	state := a.stateCopyLocked(a.effectiveCursorLocked())
	a.mu.Unlock()
	if len(event.Detail) > 2000 {
		event.Detail = event.Detail[:2000]
	}
	state.Events = append(state.Events, event)
	state.Alerts = append(state.Alerts, Alert{ID: event.ID + "-alert", Time: event.Time, Kind: event.Kind, Source: event.Source, Severity: "medium", Summary: event.Summary, Evidence: []string{event.ID}, Action: "observe", ActionDetail: "来自同一进程内的 HTTP 模块；来源标识已脱敏，不用于直接封禁 IP"})
	trimAlerts(&state)
	trimEvents(&state)
	return a.commitEvidenceFor(saveSensor, state, time.Now())
}

// RecordHostObservation ingests one observation that did not come from the
// journal: a file change, a kernel event, anything a local sensor saw. It takes
// the same durable path as a journalled event — evidence first, then the alert
// that references it — so a sensor that is wrong is still auditable.
//
// The alert it raises is an observation, not an action. Nothing here can block
// an address: a file write has no address to block, and the remedy is a person
// looking at the file.
func (a *Agent) RecordHostObservation(ctx context.Context, ev Event, severity string) error {
	a.processMu.Lock()
	defer a.processMu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	a.mu.Lock()
	if !a.status.StorageOK {
		a.mu.Unlock()
		return ErrStorageUnavailable
	}
	if ev.Time.Before(a.state.Sensors.LearningUntil) {
		// Learning is for deciding what normal looks like; it is not a reason to
		// hide that a credential file changed. Mark it, do not drop it.
		ev.Category = "baseline"
	}
	state := a.stateCopyLocked(a.effectiveCursorLocked())
	if len(ev.Detail) > 2000 {
		ev.Detail = ev.Detail[:2000]
	}
	a.addObservationLocked(&state, ev, severity)
	a.mu.Unlock()
	return a.commitEvidenceFor(saveSensor, state, time.Now())
}

// RecordHostObservations is the batch form. A sensor that observes many small
// things — every process start on the host — must not rewrite the state once
// per observation. Unalerted batches share the ordinary checkpoint; an unclean
// restart can lose these in-memory observations until that checkpoint writes.
func (a *Agent) RecordHostObservations(ctx context.Context, events []Event, severity string) error {
	return a.recordHostObservationsAt(ctx, events, severity, time.Now())
}

func (a *Agent) recordHostObservationsAt(ctx context.Context, events []Event, severity string, now time.Time) error {
	a.processMu.Lock()
	defer a.processMu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(events) == 0 {
		return nil
	}
	a.mu.Lock()
	if !a.status.StorageOK {
		a.mu.Unlock()
		return ErrStorageUnavailable
	}
	learning := a.state.Sensors.LearningUntil
	state := a.stateCopyLocked(a.effectiveCursorLocked())
	added := 0
	for _, ev := range events {
		if ev.Time.Before(learning) {
			ev.Category = "baseline"
		}
		if len(ev.Detail) > 2000 {
			ev.Detail = ev.Detail[:2000]
		}
		if a.addObservationLocked(&state, ev, severity) {
			added++
		}
	}
	if added == 0 {
		a.mu.Unlock()
		return nil
	}
	proof := a.persistence.lastSuccessfulSave.Load()
	if severity == "" && !a.urgentEvidence && proof != nil && proof.Path == a.path && !evidenceCheckpointDue(now, a.lastCursorPersist, a.bulkCheckpointInterval()) {
		numberEvents(&state)
		a.pendingState = &state
		a.persistence.sensorDeferred.Add(uint64(added))
		a.mu.Unlock()
		return nil
	}
	a.mu.Unlock()
	return a.commitEvidenceFor(saveSensor, state, now)
}

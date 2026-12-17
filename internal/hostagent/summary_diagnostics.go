package hostagent

import (
	"context"
	"encoding/json"
	"errors"
	"time"
)

var errSummaryPanic = errors.New("summary builder panic")
var errSummaryHelper = errors.New("summary helper probe failed")

type summaryFailureRecord struct {
	Sequence          uint64     `json:"sequence"`
	Code              string     `json:"code"`
	Phase             string     `json:"phase"`
	AttemptStartedAt  time.Time  `json:"attempt_started_at"`
	FailedAt          time.Time  `json:"failed_at"`
	DurationMS        int64      `json:"duration_ms"`
	AttemptGeneration uint64     `json:"attempt_generation"`
	CurrentGeneration uint64     `json:"current_generation"`
	RecoveredAt       *time.Time `json:"recovered_at,omitempty"`
}

// Count and last record are one immutable atomic root, so a reader cannot pair
// a count with another failure's sequence. Only the latest record is retained.
type summaryDiagnostics struct {
	count uint64
	last  summaryFailureRecord
}

type summaryBuildFailure struct {
	cause  error
	record summaryFailureRecord
}

func (e *summaryBuildFailure) Error() string { return e.record.Code }
func (e *summaryBuildFailure) Unwrap() error { return e.cause }

func summaryFailurePhase(phase string) string {
	switch phase {
	case "summary_gate_wait", "starting", "state_lock_wait", "helper_hints", "group_lock_wait", "capture_lock_wait", "capture_input_changed", "vulnerability_groups", "basic", "vulnerability_work_index", "vulnerability_work_counts", "inbox", "posture", "remaining_state", "encoding":
		return phase
	default:
		return "unknown"
	}
}

func summaryFailureCode(err error, phase string) string {
	switch {
	case errors.Is(err, context.Canceled):
		return "cancelled"
	case errors.Is(err, context.DeadlineExceeded):
		return "deadline_exceeded"
	case errors.Is(err, ErrHostBusy):
		if phase == "summary_gate_wait" {
			return "summary_gate_busy"
		}
		return "state_lock_busy"
	case errors.Is(err, errReadModelsStopped):
		return "read_models_stopped"
	case errors.Is(err, errEvidencePreparing):
		return "evidence_preparing"
	case errors.Is(err, errSummarySize):
		return "response_too_large"
	case errors.Is(err, errSummaryShape):
		return "incomplete_response"
	case errors.Is(err, errSummaryValidity):
		return "invalid_validity"
	case errors.Is(err, errSummaryEncoding):
		return "encoding_failed"
	case errors.Is(err, errSummaryHelper):
		return "helper_failed"
	case errors.Is(err, errSummaryPanic):
		return "builder_panic"
	default:
		return "build_failed"
	}
}

func wrapSummaryFailure(err error, phase string, started time.Time, generation, current uint64) error {
	phase = summaryFailurePhase(phase)
	now := time.Now().UTC()
	return &summaryBuildFailure{cause: err, record: summaryFailureRecord{Code: summaryFailureCode(err, phase), Phase: phase,
		AttemptStartedAt: started.UTC(), FailedAt: now, DurationMS: max(0, now.Sub(started).Milliseconds()), AttemptGeneration: generation, CurrentGeneration: current}}
}

func (a *Agent) recordSummaryFailure(err error) {
	var failure *summaryBuildFailure
	if !errors.As(err, &failure) {
		wrapped := wrapSummaryFailure(err, "unknown", time.Now(), a.ReadModelGeneration(), a.ReadModelGeneration())
		failure = wrapped.(*summaryBuildFailure)
	}
	for {
		previous := a.summaryReads.diagnostics.Load()
		next := &summaryDiagnostics{last: failure.record}
		if previous != nil {
			next.count = previous.count
		}
		next.count++
		next.last.Sequence = next.count
		if a.summaryReads.diagnostics.CompareAndSwap(previous, next) {
			encoded, _ := json.Marshal(next.last)
			a.summaryReads.logDiagnostic("donghuang-summary refresh_failure=%s", encoded)
			return
		}
	}
}

func (a *Agent) recoverSummaryFailure(now time.Time) {
	for {
		previous := a.summaryReads.diagnostics.Load()
		if previous == nil || previous.last.RecoveredAt != nil {
			return
		}
		next := *previous
		at := now.UTC()
		next.last.RecoveredAt = &at
		if a.summaryReads.diagnostics.CompareAndSwap(previous, &next) {
			return
		}
	}
}

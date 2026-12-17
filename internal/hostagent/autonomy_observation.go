package hostagent

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"time"
)

func autonomyUnknownObservationOpen(x autonomyCase) bool {
	return x.State == "closed_unknown" && x.LateReceiptAt.IsZero() && x.ObservationEndedAt.IsZero()
}

func (a *Agent) unknownArchiveBindingValid(x autonomyCase) bool {
	key, exists := a.autonomy.UnknownClosures[x.JobID]
	return repairID(x.ID) && repairID(x.JobID) && exists && key != "" && key == x.CaseKey
}

func (a *Agent) repairObservationHasTerminalRootReceipt(jobID string, receipt map[string]any) bool {
	if receipt["state"] != "succeeded" && receipt["state"] != "failed" {
		return false
	}
	return a.repairObservationWorkerFinished(jobID)
}

func (a *Agent) repairObservationWorkerFinished(jobID string) bool {
	// Package work can outlive the first root controller response. The worker
	// owns its own durable completion flag; the public receipt does not have it.
	b, e := readLimited(filepath.Join(a.repairStatusDir(), "jobs", jobID, "package-worker.json"), 256<<10)
	if os.IsNotExist(e) {
		// A root terminal job is never reaccepted under the same ID. Missing
		// worker evidence here means there is no worker that can finish later;
		// it does not prove that no external effect occurred.
		return true
	}
	if e != nil {
		return false
	}
	var worker map[string]any
	return json.Unmarshal(b, &worker) == nil && worker["unit_finished"] == true && (worker["state"] == "succeeded" || worker["state"] == "failed")
}

// A root-owned terminal receipt for another binding cannot later become a
// legitimate result for this same immutable job ID. Keep the archive and replay
// key forever within their explicit retention budget; stop only its polling.
func (a *Agent) endUnknownObservationLocked(x *autonomyCase, reason string, receipt map[string]any, now time.Time) error {
	x.ObservationEndedAt, x.Updated = now, now
	x.ObservationEndReason = reason
	x.MismatchedTerminalReceipt = compactAutonomyReceipt(receipt)
	x.Verified = false
	x.Detail = "按未知结案记录保留；后台观察结束：" + reason + "。不应用不匹配回执，不认定成功或风险已修复；原始档案与防重放信息仍保留。"
	return a.saveClosedAutonomyCaseLocked(x)
}

func (a *Agent) readArchivedUnknownLocked(caseID, jobID string) (autonomyCase, error) {
	var x autonomyCase
	if !repairID(caseID) || !repairID(jobID) {
		return x, errors.New("归档观察绑定无效")
	}
	b, e := readLimited(filepath.Join(filepath.Dir(a.path), "autonomy-archive", caseID+".json"), maxAutonomyCaseBytes)
	if e != nil {
		return x, e
	}
	if json.Unmarshal(b, &x) != nil || x.ID != caseID || x.JobID != jobID || x.State != "closed_unknown" || !a.unknownArchiveBindingValid(x) {
		return x, errors.New("归档观察与原未知结案绑定不一致")
	}
	return x, nil
}

func (a *Agent) saveClosedAutonomyCaseLocked(x *autonomyCase) error {
	if a.autonomy.UnknownWatches[x.JobID] == x.ID {
		if e := a.writeObservedAutonomyCaseLocked(x); e != nil {
			a.recordUnknownWatchErrorLocked(x.JobID, true)
			_ = a.saveAutonomyLocked()
			return e
		}
		a.clearUnknownWatchErrorLocked(x.JobID, true)
		if !autonomyUnknownObservationOpen(*x) {
			delete(a.autonomy.UnknownWatches, x.JobID)
			delete(a.autonomy.UnknownWatchErrors, x.JobID)
		}
	}
	return a.saveAutonomyLocked()
}

func (a *Agent) writeObservedAutonomyCaseLocked(x *autonomyCase) error {
	if !a.unknownArchiveBindingValid(*x) {
		return errors.New("归档案件绑定无效")
	}
	b, e := json.Marshal(x)
	if e != nil {
		return e
	}
	if len(b) > maxAutonomyCaseBytes {
		return errors.New("归档案件超出原预算")
	}
	return a.writeConfigBytes(filepath.Join(filepath.Dir(a.path), "autonomy-archive", x.ID+".json"), b)
}

// Keep only job→archive references in the active store. Full case evidence and
// target bindings retain the existing protected, atomic archive representation.
// A small persistent cursor continues after restart, without scanning 4096
// receipts or dropping unknown results to make room for newer work.
func (a *Agent) reconcileArchivedUnknownLocked(now time.Time) {
	defer a.refreshUnknownWatchDetailLocked()
	if len(a.autonomy.UnknownWatches) == 0 {
		return
	}
	ids := make([]string, 0, len(a.autonomy.UnknownWatches))
	for id := range a.autonomy.UnknownWatches {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	start := 0
	for start < len(ids) && ids[start] <= a.autonomy.UnknownWatchCursor {
		start++
	}
	for n := 0; n < min(4, len(ids)); n++ {
		id := ids[(start+n)%len(ids)]
		caseID := a.autonomy.UnknownWatches[id]
		a.autonomy.UnknownWatchCursor = id
		x, e := a.readArchivedUnknownLocked(caseID, id)
		if e != nil {
			a.recordUnknownWatchErrorLocked(id, false)
			continue
		}
		a.clearUnknownWatchErrorLocked(id, false)
		if !autonomyUnknownObservationOpen(x) {
			delete(a.autonomy.UnknownWatches, id)
			delete(a.autonomy.UnknownWatchErrors, id)
			continue
		}
		_ = a.reconcileClosedAutonomyLocked(&x, now)
	}
	_ = a.saveAutonomyLocked()
}

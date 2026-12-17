package hostagent

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

const maxAutonomyCaseBytes = 256 << 10

// The complete durable receipt remains with its root executor. Keep bounded
// display facts and its digest in a case, not a second unbounded transcript.
func compactAutonomyReceipt(receipt map[string]any) map[string]any {
	if receipt == nil {
		return nil
	}
	b, _ := json.Marshal(receipt)
	if len(b) <= 4096 {
		return receipt
	}
	out := map[string]any{"receipt_sha256": autonomyDigest(receipt), "receipt_external": true, "receipt_bytes": len(b)}
	for _, key := range []string{"id", "origin", "state", "phase", "action", "verified", "mutation_started", "policy_sha256", "control_revision", "case_key", "detail", "error", "unit", "path"} {
		switch value := receipt[key].(type) {
		case string:
			out[key] = clipRunes(value, 240)
		case bool:
			out[key] = value
		}
	}
	return out
}

func (a *Agent) autonomyCaseWasClosedUnknown(key string) bool {
	if key == "" {
		return false
	}
	for _, prior := range a.autonomy.UnknownClosures {
		if key == prior {
			return true
		}
	}
	return false
}

func (a *Agent) canCloseUnknownAutonomy(x autonomyCase) bool {
	if x.State != "uncertain" || !repairID(x.JobID) {
		return false
	}
	if _, running := a.autonomyActionsRunning.Load(x.JobID); running {
		return false
	}
	if x.OperationKind == "action" && x.Action != nil && !isServiceAction(x.Action.Kind) && !isRemedyAction(x.Action.Kind) {
		a.mu.Lock()
		defer a.mu.Unlock()
		for _, entry := range a.state.Actions {
			if entry.ID == x.JobID {
				return entry.Kind != x.Action.Kind || entry.Status == "uncertain"
			}
		}
		return true
	}
	if x.OperationKind == "action" && x.Action != nil && (isServiceAction(x.Action.Kind) || isRemedyAction(x.Action.Kind)) {
		a.mu.Lock()
		controller, ok := a.services.(autonomousServiceController)
		a.mu.Unlock()
		if !ok {
			return false
		}
		receipt, err := controller.AutonomyReceipt(x.JobID)
		if pending, yes := controller.(autonomousServiceQueue); err != nil && yes && pending.AutonomyPending(x.JobID, x.PolicySHA, x.ControlRevision, x.CaseKey) {
			return false
		}
		if err != nil {
			missing, yes := controller.(autonomousServiceAbsence)
			return yes && missing.AutonomyMissing(x.JobID)
		}
		state, _ := receipt["state"].(string)
		terminal := state == "succeeded" || state == "failed"
		if !terminal && state != "unknown" {
			return false
		}
		if receipt != nil && !autonomyServiceReceiptMatches(x, receipt) {
			return terminal
		}
		return receipt != nil && receipt["state"] == "unknown"
	} else if x.OperationKind != "action" {
		request, receipt, err := a.readRepair(x.JobID)
		if err == nil {
			if !a.repairObservationWorkerFinished(x.JobID) {
				return false
			}
			state, _ := receipt["state"].(string)
			terminal := state == "succeeded" || state == "failed"
			if !terminal && state != "unknown" {
				return false
			}
			if request.PolicySHA != x.PolicySHA || request.ControlRevision != x.ControlRevision || request.CaseKey != x.CaseKey {
				return terminal
			}
			return receipt != nil && receipt["state"] == "unknown"
		}
		return a.repairAutonomyJobMissing(x.JobID)
	} else {
		return false
	}
}

func (a *Agent) repairAutonomyJobMissing(id string) bool {
	if !repairID(id) {
		return false
	}
	// A missing or non-directory source is unavailable, not evidence that its
	// jobs are absent. Existing empty job directories may already be accepted.
	for _, root := range []string{a.repairSpool(), a.repairArchive(), filepath.Join(a.repairStatusDir(), "jobs")} {
		info, e := os.Stat(root)
		if e != nil || !info.IsDir() {
			return false
		}
		if _, e = os.Lstat(filepath.Join(root, id)); !os.IsNotExist(e) {
			return false
		}
	}
	return true
}

func autonomyServiceReceiptMatches(x autonomyCase, receipt map[string]any) bool {
	return receipt["policy_sha256"] == x.PolicySHA && receipt["control_revision"] == x.ControlRevision && receipt["case_key"] == x.CaseKey
}

// Unknown closure releases scheduling, not receipt collection or evidence.
func (a *Agent) reconcileClosedAutonomyLocked(x *autonomyCase, now time.Time) error {
	if !autonomyUnknownObservationOpen(*x) {
		return nil
	}
	if _, busy := a.autonomyActionsRunning.Load(x.JobID); busy {
		return nil
	}
	if x.OperationKind == "action" {
		if x.Action == nil {
			return nil
		}
		if !isServiceAction(x.Action.Kind) && !isRemedyAction(x.Action.Kind) {
			a.mu.Lock()
			var found *ActionReceipt
			for _, entry := range a.state.Actions {
				if entry.ID == x.JobID && entry.Kind == x.Action.Kind && entry.Status != "pending" && entry.Status != "uncertain" {
					copy := entry
					found = &copy
					break
				}
			}
			a.mu.Unlock()
			if found != nil {
				x.ActionReceipt = found
				x.LateReceiptState = found.Status
				x.LateReceiptAt = now
				x.Updated = now
				x.Detail = "按未知结案记录保留；之后收到网络执行回执：" + found.Detail
				return a.saveClosedAutonomyCaseLocked(x)
			}
			return nil
		}
		a.mu.Lock()
		controller, ok := a.services.(autonomousServiceController)
		a.mu.Unlock()
		if !ok {
			return nil
		}
		receipt, e := controller.AutonomyReceipt(x.JobID)
		if e != nil || (receipt["state"] != "succeeded" && receipt["state"] != "failed") {
			return nil
		}
		if !autonomyServiceReceiptMatches(*x, receipt) {
			return a.endUnknownObservationLocked(x, "root服务作业已终止但授权绑定不一致，同一作业ID不会重新绑定执行", receipt, now)
		}
		copy := *x
		a.autonomyActionsRunning.Store(x.JobID, true)
		go func() {
			defer a.autonomyActionsRunning.Delete(copy.JobID)
			r, e := a.applyAutonomyServiceReceipt(copy, receipt)
			state, _ := receipt["state"].(string)
			detail := r.Detail
			if e != nil {
				state, detail = "uncertain", "迟到回执记录未确认："+e.Error()
			}
			a.finishAutonomyAction(copy.ID, state, detail, &r, receipt)
		}()
		return nil
	}
	request, receipt, e := a.readRepair(x.JobID)
	if e != nil || !a.repairObservationHasTerminalRootReceipt(x.JobID, receipt) {
		return nil
	}
	if request.PolicySHA != x.PolicySHA || request.ControlRevision != x.ControlRevision || request.CaseKey != x.CaseKey {
		return a.endUnknownObservationLocked(x, "root修复作业已终止但原请求授权绑定不一致，同一作业ID不会重新绑定执行", receipt, now)
	}
	x.NativeReceipt = compactAutonomyReceipt(receipt)
	x.LateReceiptState, _ = receipt["state"].(string)
	x.LateReceiptAt, x.Updated = now, now
	detail, _ := receipt["detail"].(string)
	x.Detail = "按未知结案记录保留；之后收到修复回执（不代表原风险已消除）：" + clipRunes(detail, 600)
	if receipt["state"] == "failed" && receipt["effect"] == "unknown" && receipt["result_known"] == false {
		x.ObservationEndedAt = now
		x.ObservationEndReason = "root作业已终止，存在的包管理worker也已确认结束；执行失败且实际影响未知，继续保留原证据，不重复执行"
		x.Detail += "；" + x.ObservationEndReason
	}
	return a.saveClosedAutonomyCaseLocked(x)
}

func (a *Agent) closeUnknownAutonomyLocked(w http.ResponseWriter, r *http.Request, id string, c *autonomyControl) error {
	var input struct {
		Confirmed bool      `json:"confirmed"`
		JobID     string    `json:"job_id"`
		Updated   time.Time `json:"updated_at"`
	}
	if err := decodeBody(w, r, &input); err != nil {
		return err
	}
	for i := range a.autonomy.Cases {
		x := &a.autonomy.Cases[i]
		if x.ID != id {
			continue
		}
		if !input.Confirmed || input.JobID != x.JobID || !input.Updated.Equal(x.Updated) {
			return errors.New("未知结案需要明确确认，且作业与记录版本必须保持一致")
		}
		if !a.canCloseUnknownAutonomy(*x) {
			return errors.New("该作业正在处理、已有确定回执或不属于未知状态，不能按未知结案")
		}
		if len(a.autonomy.UnknownClosures) >= 4096 {
			return errors.New("未知结案保留预算已达到，未清除审计或重放保护")
		}
		next := *c
		next.Revision, next.Updated = randomOr(time.Now().String()), time.Now().UTC()
		if err := a.writeAutonomyControl(next); err != nil {
			return err
		}
		*c = next
		a.supersedeActivationLocked(next.Revision)
		if a.autonomy.UnknownClosures == nil {
			a.autonomy.UnknownClosures = map[string]string{}
		}
		a.autonomy.UnknownClosures[x.JobID] = x.CaseKey
		// Closing immediately after an uncertain in-memory transition must not
		// avoid the sticky failure charge that a later save would have recorded.
		for i := range a.autonomy.Reservations {
			if a.autonomy.Reservations[i].CaseID == x.ID {
				a.autonomy.Reservations[i].Failed = true
			}
		}
		x.State, x.Updated, x.Acknowledged = "closed_unknown", next.Updated, next.Updated
		x.Verified = false
		x.Detail = "管理员按未知结案；保留原作业与证据，不代表执行成功或风险已修复，不自动重放。旧控制代次已失效，仅解除此条待对账阻塞，执行器失败预算仍保留。"
		return a.saveAutonomyLocked()
	}
	return errors.New("自主记录不存在")
}

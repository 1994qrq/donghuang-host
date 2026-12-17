package hostagent

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"sort"
	"time"
)

// Execution failures are different from investigation failures. A model timeout
// cannot describe what a root job did; only bound executor receipts can do so.
type autonomyExecutionBudget struct {
	Allowed     bool      `json:"allowed"`
	Code        string    `json:"code"`
	Detail      string    `json:"detail"`
	HourUsed    int       `json:"hour_used"`
	DayUsed     int       `json:"day_used"`
	Failures    int       `json:"failures"`
	MaxHour     int       `json:"max_per_hour"`
	MaxDay      int       `json:"max_per_day"`
	MaxFailures int       `json:"max_failures"`
	RetryAt     time.Time `json:"retry_at,omitzero"`
}

// A pure, bounded projection: HTTP never opens receipt/archive files.
func (a *Agent) autonomyExecutionBudgetLocked(p autonomyPolicy, now time.Time) autonomyExecutionBudget {
	v := autonomyExecutionBudget{Allowed: true, Code: "available", Detail: "执行额度可用；每个动作仍需通过当前授权、证据和执行器检查", MaxHour: p.Policy.MaxHour, MaxDay: p.Policy.MaxDay, MaxFailures: p.Policy.MaxFailures}
	hours, days, failed := []time.Time{}, []time.Time{}, []time.Time{}
	for _, r := range a.autonomy.Reservations {
		if !r.At.Add(24 * time.Hour).After(now) {
			continue
		}
		days = append(days, r.At.Add(24*time.Hour))
		if r.At.Add(time.Hour).After(now) {
			hours = append(hours, r.At.Add(time.Hour))
		}
		if r.Failed {
			failed = append(failed, r.At.Add(24*time.Hour))
		}
	}
	v.HourUsed, v.DayUsed, v.Failures = len(hours), len(days), len(failed)
	if v.MaxHour < 1 || v.MaxDay < 1 || v.MaxFailures < 1 {
		v.Allowed, v.Code, v.Detail = false, "missing", "自主执行预算缺失，尚不能启动处置"
		return v
	}
	for _, limit := range []struct {
		times       []time.Time
		max         int
		code, label string
	}{
		{hours, v.MaxHour, "hour_limit", "小时执行额度"}, {days, v.MaxDay, "day_limit", "日执行额度"}, {failed, v.MaxFailures, "failure_limit", "执行失败或影响未知上限"},
	} {
		if len(limit.times) < limit.max {
			continue
		}
		sort.Slice(limit.times, func(i, j int) bool { return limit.times[i].Before(limit.times[j]) })
		retry := limit.times[len(limit.times)-limit.max]
		if retry.After(v.RetryAt) {
			v.RetryAt = retry
		}
		v.Allowed, v.Code = false, limit.code
		v.Detail = fmt.Sprintf("%s已达到（%d/%d），新的 AI 自主处置暂缓；规则检测与已开启的自动封禁继续", limit.label, len(limit.times), limit.max)
	}
	if len(days) >= 4096 {
		v.Allowed, v.Code, v.Detail = false, "capacity", "执行额度记录达到容量上限，暂不提交新动作"
	}
	return v
}

// Background-only reconciliation also repairs legacy Failed flags. Old flags
// are cleared ONLY when every referenced job has a trustworthy terminal receipt.
// Requests per hour/day and the original intent time are never reset.
// Caller holds autonomyMu, NOT a.mu. Order is autonomyMu -> a.mu; receipt reads
// take only the short state lock to capture the controller or network receipt.
func (a *Agent) reconcileAutonomyBudgetLocked(now time.Time) bool {
	cases := map[string]autonomyCase{}
	for _, x := range a.autonomy.Cases {
		cases[x.ID] = x
	}
	changed, reads := false, 0
	count := len(a.autonomy.Reservations)
	start := a.autonomy.BudgetCursor
	if start < 0 || start >= count {
		start = 0
	}
	for n := 0; n < count; n++ {
		if reads >= 8 {
			break
		}
		i := (start + n) % count
		a.autonomy.BudgetCursor = (i + 1) % count
		r := &a.autonomy.Reservations[i]
		if !r.At.Add(24*time.Hour).After(now) || r.Outcome == "execution_failed" {
			continue
		}
		x, live := cases[r.CaseID]
		if !live {
			if !r.Failed || !repairID(r.CaseID) || now.Sub(r.CheckedAt) < time.Minute {
				continue
			}
			if reads >= 8 {
				break
			}
			reads++
			b, e := readLimited(filepath.Join(filepath.Dir(a.path), "autonomy-archive", r.CaseID+".json"), maxAutonomyCaseBytes)
			r.CheckedAt = now
			changed = true
			if e != nil || json.Unmarshal(b, &x) != nil || x.ID != r.CaseID {
				continue
			}
		}
		if !r.Failed && x.State != "failed" && x.State != "uncertain" {
			continue
		}
		key := autonomyDigest([]any{x.JobID, x.PreviousJobs, x.State})
		if r.OutcomeKey == key && r.Outcome == "no_failure" {
			continue
		}
		if live && r.OutcomeKey == key && now.Sub(r.CheckedAt) < time.Minute {
			continue
		}
		if live {
			if reads >= 8 {
				break
			}
			reads++
		}
		outcome := a.autonomyExecutionOutcome(x)
		r.Outcome, r.OutcomeKey, r.CheckedAt = outcome, key, now
		r.Failed = outcome != "no_failure"
		changed = true
	}
	return changed
}

func (a *Agent) autonomyExecutionOutcome(x autonomyCase) string {
	jobs := append([]string{}, x.PreviousJobs...)
	if x.JobID != "" {
		jobs = append(jobs, x.JobID)
	}
	if len(jobs) == 0 {
		return "unknown"
	}
	// Unknown or partial results never refund failure protection.
	outcome := "no_failure"
	for _, id := range jobs {
		if !repairID(id) {
			return "unknown"
		}
		var receipt map[string]any
		if x.OperationKind == "action" {
			if x.Action == nil || id != x.JobID {
				return "unknown"
			}
			if !isServiceAction(x.Action.Kind) && !isRemedyAction(x.Action.Kind) {
				a.mu.Lock()
				status := ""
				for _, r := range a.state.Actions {
					if r.ID == id && r.Kind == x.Action.Kind {
						status = r.Status
						break
					}
				}
				a.mu.Unlock()
				if status == "applied" {
					continue
				}
				if status == "failed" {
					return "execution_failed"
				}
				return "unknown"
			}
			a.mu.Lock()
			controller, ok := a.services.(autonomousServiceController)
			a.mu.Unlock()
			if !ok {
				return "unknown"
			}
			var err error
			receipt, err = controller.AutonomyReceipt(id)
			if err != nil || !autonomyServiceReceiptMatches(x, receipt) {
				return "unknown"
			}
		} else {
			r, result, err := a.readRepair(id)
			if err != nil || r.Operation != "autonomous" || r.PolicySHA != x.PolicySHA || r.ControlRevision != x.ControlRevision || r.ScopeID != x.ScopeID || r.CaseKey == "" || (id == x.JobID && r.CaseKey != x.CaseKey) || !a.repairObservationHasTerminalRootReceipt(id, result) {
				return "unknown"
			}
			receipt = result
		}
		if receipt["state"] == "succeeded" {
			continue
		}
		if receipt["state"] == "failed" && receipt["mutation_started"] == false && receipt["result_known"] == true && receipt["effect"] == "not_started" {
			continue
		}
		if receipt["state"] == "failed" && receipt["mutation_started"] == true {
			return "execution_failed"
		}
		outcome = "unknown"
	}
	return outcome
}

package hostagent

import (
	"fmt"
	"time"
)

// Derived under a.mu from one clock reading. A previous successful message is
// never used as the explanation for a failed freshness/state check.
type behaviorReadiness struct {
	Ready       bool      `json:"ready"`
	Reason      string    `json:"reason"`
	Detail      string    `json:"detail"`
	Phase       string    `json:"phase"`
	LastSuccess time.Time `json:"last_success"`
	DataAsOf    time.Time `json:"data_as_of"`
	AgeSeconds  *float64  `json:"age_seconds"`
}

func (a *Agent) behaviorReadinessLocked(now time.Time) behaviorReadiness {
	s := a.status
	v := behaviorReadiness{Phase: s.Behavior, LastSuccess: s.BehaviorLastScan, DataAsOf: s.BehaviorDataAsOf}
	if !s.BehaviorLastScan.IsZero() {
		age := now.Sub(s.BehaviorLastScan).Seconds()
		v.AgeSeconds = &age
	}
	switch {
	case s.Behavior == "error":
		v.Reason, v.Detail = "scan_failed", "主机行为采集或证据保存失败；请核对服务日志和存储"
	case s.BehaviorLastScan.IsZero():
		v.Reason, v.Detail = "awaiting_first_success", "尚无成功完成的主机行为扫描；当前阶段："+s.Behavior
	case now.Sub(s.BehaviorLastScan) < -2*time.Second:
		v.Reason, v.Detail = "clock_ahead", "最近成功时间晚于当前时钟；等待新一轮主机行为核验"
	case now.Sub(s.BehaviorLastScan) > 2*time.Minute:
		v.Reason, v.Detail = "evidence_stale", fmt.Sprintf("主机行为扫描已超过2分钟未成功完成（%.0f秒）；当前阶段：%s", *v.AgeSeconds, s.Behavior)
	case s.Behavior != "active" && s.Behavior != "scanning" && s.Behavior != "persisting":
		v.Reason, v.Detail = "collector_inactive", "主机行为采集尚未就绪；当前阶段："+s.Behavior
	default:
		v.Ready, v.Reason, v.Detail = true, "fresh", s.BehaviorDetail
	}
	return v
}

func (a *Agent) canSkipBehaviorWriteLocked(generation uint64) bool {
	return a.readStateGeneration == generation && a.status.StorageOK && a.pendingCursor == "" && a.pendingState == nil && !a.urgentEvidence
}

// Caller holds processMu and has proved the scan added no behavior evidence.
// Pending log batches remain private until the shared checkpoint actually writes.
func (a *Agent) canDeferBehaviorBatchLocked(generation uint64, now time.Time) bool {
	return a.readStateGeneration == generation && a.status.StorageOK && !a.urgentEvidence &&
		(a.pendingCursor != "" || a.pendingState != nil) &&
		!evidenceCheckpointDue(now, a.lastCursorPersist, a.bulkCheckpointInterval())
}

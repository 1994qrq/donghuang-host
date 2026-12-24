package hostagent

import (
	"encoding/json"
	"fmt"
	"time"
)

const (
	auditDeliveryReceived = "received"
	auditDeliveryWaiting  = "waiting"
	auditDeliveryMissing  = "missing"
	auditDeliveryUnknown  = "unknown"

	// The refresh timer runs every minute and systemd records each start in
	// audit, so a working input is never silent for this long.
	auditDeliveryQuiet = 10 * time.Minute
	// auditDeliveryBreak is how long following the journal may be interrupted
	// without starting that wait again.
	auditDeliveryBreak = time.Minute
)

// AuditDelivery answers a question AuditHealth cannot. Rules read back from the
// kernel prove what it will record; only a record read from the journal proves
// that the record reaches this process. Some distributions ship journald with
// the audit input disabled, and there every rule is loaded and nothing arrives.
type AuditDelivery struct {
	State  string `json:"state"`
	Detail string `json:"detail,omitempty"`
	// LastReceived is when this process last read an audit record. It is kept
	// in memory only, so it is absent until the first record after a restart.
	LastReceived *time.Time `json:"last_received,omitempty"`
}

func isAuditRecord(row map[string]json.RawMessage) bool {
	var transport string
	return json.Unmarshal(row["_TRANSPORT"], &transport) == nil && transport == "audit"
}

// auditIntake is what the journal follower has seen, copied out under the lock so
// the health report can be read from disk without holding it.
type auditIntake struct {
	received, followed time.Time
	connected          bool
}

func (a *Agent) auditIntakeLocked() auditIntake {
	return auditIntake{received: a.auditReceivedAt, followed: a.journalFollowedAt, connected: a.status.Collector == "connected"}
}

func (f auditIntake) delivery(health AuditHealth, now time.Time) AuditDelivery {
	var out AuditDelivery
	if !f.received.IsZero() {
		at := f.received.UTC()
		out.LastReceived = &at
	}
	switch {
	case health.State != "active" || health.Rules == 0:
		// The rules themselves are unproven; that is reported on its own.
		out.State = auditDeliveryUnknown
	case !f.received.IsZero() && now.Sub(f.received) < auditDeliveryQuiet:
		out.State = auditDeliveryReceived
	case !f.connected || f.followed.IsZero():
		out.State = auditDeliveryUnknown
		out.Detail = "日志采集尚未接通，无法判断审计记录是否送达"
	case now.Sub(f.followed) < auditDeliveryQuiet:
		out.State = auditDeliveryWaiting
		out.Detail = "规则已加载，正在等待第一条审计记录"
	default:
		out.State = auditDeliveryMissing
		out.Detail = fmt.Sprintf("内核规则已加载，但超过 %d 分钟没有收到任何审计记录。网站脚本写入、网站服务启动命令等检测目前没有数据来源。常见原因是系统日志未开启审计接收，请在服务器运行 sudo donghuang enable-audit", int(auditDeliveryQuiet/time.Minute))
	}
	return out
}

// siteAuditState is what may be claimed about write auditing for one site root.
func siteAuditState(health AuditHealth, delivery AuditDelivery, root string) string {
	switch {
	case !auditCoversRoot(health, root):
		return "unverified"
	case delivery.State == auditDeliveryMissing:
		return "not_received"
	case delivery.State != auditDeliveryReceived:
		return "awaiting_records"
	case health.siteProgramUnrecorded():
		return "older_processes"
	}
	return "kernel_verified"
}

// siteProgramUnrecorded reports whether a program that runs site code was
// started before the kernel began to record. The rule on the site directory is
// real then, and still nothing that program writes will ever match it.
func (h AuditHealth) siteProgramUnrecorded() bool {
	for _, row := range h.Unrecorded {
		if row.Site {
			return true
		}
	}
	return false
}

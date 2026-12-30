package hostagent

import (
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"time"
)

const maxAttentionItems = 5

// attentionProjection is an immutable view of retained, unreviewed raw alerts.
// It is not the derived inbox, an execution preview, or proof of kernel effects.
// The publisher assigns Epoch/Generation before its single atomic Store.
type attentionProjection struct {
	Epoch          string          `json:"epoch"`
	Generation     uint64          `json:"generation"`
	Watermark      uint64          `json:"watermark"`
	CapturedAt     time.Time       `json:"captured_at"`
	Counts         attentionCounts `json:"counts"`
	CountsComplete bool            `json:"counts_complete"`
	OmittedAlerts  int             `json:"omitted_alerts,omitempty"`
	ItemsTotal     int             `json:"items_total"`
	ItemsTruncated bool            `json:"items_truncated"`
	Items          []attentionItem `json:"items"`
	// Attacks is what came from outside this machine, whether or not it still
	// needs a decision. A blocked scan is not work, but it is what happened.
	Attacks []attentionItem `json:"attacks,omitempty"`
	Loss    attentionLoss   `json:"loss"`
}

type attentionCounts struct {
	Open       int `json:"open"`
	Critical   int `json:"critical"`
	Pending    int `json:"pending"`
	Unresolved int `json:"unresolved"`
	Incomplete int `json:"incomplete"`
	Urgent     int `json:"urgent"`
	Review     int `json:"review"`
}

type attentionItem struct {
	ID               string    `json:"id"`
	Kind             string    `json:"kind"`
	Severity         string    `json:"severity"`
	Title            string    `json:"title"`
	Summary          string    `json:"summary"`
	Time             time.Time `json:"time"`
	Source           string    `json:"source,omitempty"`
	Action           string    `json:"action"`
	Expires          time.Time `json:"expires,omitzero"`
	CorrelationState string    `json:"correlation_state"`
	Priority         string    `json:"priority"`
	// Block is what happened to this source at the firewall, which is a
	// different question from what happened to this alert. "blocked" on the
	// alert means a block was applied for it; Block says whether that source
	// is shut out right now, until when, and how many times it has been shut
	// out. Present only when the source on this item is a bare IP.
	Block    *attentionBlock `json:"block,omitempty"`
	sortTime time.Time
}

// attentionBlock is the per-source firewall state a reader actually asks for:
// is it blocked, for how long, and has it been blocked before.
type attentionBlock struct {
	Active      bool      `json:"active"`
	Until       time.Time `json:"until,omitzero"`
	Permanent   bool      `json:"permanent,omitempty"`
	Times       int       `json:"times"`
	LastBlocked time.Time `json:"last_blocked,omitzero"`
	PrevBlocked time.Time `json:"prev_blocked,omitzero"`
	PrevUntil   time.Time `json:"prev_until,omitzero"`
}

type attentionLoss struct {
	// Count is cumulative correlation-task retention loss, not current alerts.
	Count    uint64                 `json:"count"`
	LastAt   time.Time              `json:"last_at,omitzero"`
	Examples []attentionLossExample `json:"examples"`
}

type attentionLossExample struct {
	AlertID string `json:"alert_id"`
	Reason  string `json:"reason"`
}

// buildAttentionProjection is called on a detached immutable State, outside the
// live state lock. It visits at most the retained alert bound and five loss
// examples. It never reads events, computes correlation, or builds the inbox.
func buildAttentionProjection(state State, now time.Time) *attentionProjection {
	view := &attentionProjection{
		Watermark: state.EventSequence, CapturedAt: now.UTC(), CountsComplete: true,
		Items: make([]attentionItem, 0, maxAttentionItems+1),
		Loss: attentionLoss{Count: state.CorrelationLoss.Count, LastAt: state.CorrelationLoss.LastAt,
			Examples: make([]attentionLossExample, 0, maxAttentionItems)},
	}
	for i, example := range state.CorrelationLoss.Examples {
		if i == maxAttentionItems {
			break
		}
		reason := example.Reason
		switch reason {
		case "event_evicted", "alert_evicted", "evidence_missing":
		default:
			reason = "unknown"
		}
		view.Loss.Examples = append(view.Loss.Examples, attentionLossExample{attentionID(example.AlertID), reason})
	}
	alerts := displayAlerts(&state)
	if len(alerts) > maxHostAlerts {
		// Corrupt/oversized input must neither expand work nor claim complete zeros.
		view.CountsComplete, view.OmittedAlerts = false, len(alerts)-maxHostAlerts
		alerts = alerts[len(alerts)-maxHostAlerts:]
	}
	blocks := make(map[string]*attentionBlock, 8)
	for _, alert := range alerts {
		if alert.Kind == "maintenance_change" || !openReview(&state, alert.ID) {
			continue
		}
		view.Counts.Open++
		if alert.Severity == "critical" {
			view.Counts.Critical++
		}
		switch {
		case alert.CorrelationState == "pending":
			view.Counts.Pending++
		case strings.HasPrefix(alert.CorrelationState, "unresolved_"):
			view.Counts.Unresolved++
		case alert.CorrelationState == "incomplete":
			view.Counts.Incomplete++
		}
		if item, ok := attackRecord(&state, alert, now, blocks); ok {
			view.Attacks = append(view.Attacks, item)
		}
		priority := attentionPriority(&state, alert, now)
		if priority == "" {
			continue
		}
		if priority == "urgent" {
			view.Counts.Urgent++
		} else {
			view.Counts.Review++
		}
		view.ItemsTotal++
		kind, title := attentionTitle(alert.Kind)
		correlation := attentionCorrelationState(alert.CorrelationState)
		item := attentionItem{
			ID: attentionID(alert.ID), Kind: kind, Severity: attentionSeverity(alert.Severity),
			Title: title, Summary: attentionSummary(correlation), Time: alert.Time,
			Source: attentionSource(alert.Source), Action: attentionAction(alert.Action), Expires: alert.Expires,
			CorrelationState: correlation, Priority: priority, sortTime: alert.Time,
		}
		if item.Source != "" {
			block, ok := blocks[item.Source]
			if !ok {
				block = attentionBlockFor(&state, item.Source, now)
				blocks[item.Source] = block
			}
			item.Block = block
		}
		if alert.CorrelationUpdatedAt.After(item.sortTime) {
			item.sortTime = alert.CorrelationUpdatedAt
		}
		view.Items = append(view.Items, item)
		for i := len(view.Items) - 1; i > 0 && attentionBefore(view.Items[i], view.Items[i-1]); i-- {
			view.Items[i], view.Items[i-1] = view.Items[i-1], view.Items[i]
		}
		if len(view.Items) > maxAttentionItems {
			view.Items = view.Items[:maxAttentionItems]
		}
	}
	view.ItemsTruncated = view.ItemsTotal > len(view.Items)
	if len(view.Attacks) > maxAttackHistory {
		sort.Slice(view.Attacks, func(i, j int) bool { return view.Attacks[i].Time.After(view.Attacks[j].Time) })
		view.Attacks = view.Attacks[:maxAttackHistory]
	}
	return view
}

const maxAttackHistory = 3

var attackKinds = map[string]bool{"port_scan": true, "ssh_bruteforce": true, "web_probe": true, "web_recon": true, "web_honeypot": true}

// attackRecord is one line for the home timeline: who came at this machine and
// what happened to them. It is deliberately not part of the task list.
func attackRecord(state *State, alert Alert, now time.Time, blocks map[string]*attentionBlock) (attentionItem, bool) {
	if !attackKinds[alert.Kind] || !validIP(alert.Source) || !openReview(state, alert.ID) {
		return attentionItem{}, false
	}
	kind, title := attentionTitle(alert.Kind)
	item := attentionItem{ID: attentionID(alert.ID), Kind: kind, Severity: attentionSeverity(alert.Severity), Title: title,
		Summary: attentionSummary(attentionCorrelationState(alert.CorrelationState)), Time: alert.Time, Source: attentionSource(alert.Source),
		Action: attentionAction(alert.Action), Priority: "done", sortTime: alert.Time}
	if block, ok := blocks[item.Source]; ok {
		item.Block = block
	} else {
		item.Block = attentionBlockFor(state, item.Source, now)
		blocks[item.Source] = item.Block
	}
	_ = now
	return item, true
}

// attentionBlockFor answers "did we actually shut this source out, and for
// how long" from records the agent already keeps: the live block maps and the
// blocked alerts, which each carry the moment they were applied and the
// moment they expire. Blocks end by kernel rule expiry, so there is no
// separate release record to read; an alert's expires is its release time.
func attentionBlockFor(state *State, source string, now time.Time) *attentionBlock {
	ip, err := netip.ParseAddr(source)
	if err != nil || !ip.IsValid() {
		return nil
	}
	key := ip.Unmap().String()
	out := &attentionBlock{}
	if until, ok := state.ManualBlocks[key]; ok && (until.IsZero() || until.After(now)) {
		out.Active, out.Until, out.Permanent = true, until, until.IsZero()
	} else if until, ok := state.Blocks[key]; ok && until.After(now) {
		out.Active, out.Until = true, until
	}
	stamps := make([]time.Time, 0, 4)
	untilBy := make(map[time.Time]time.Time, 4)
	for _, alert := range state.Alerts {
		if alert.Action != "blocked" || alert.Source != key || alert.Time.IsZero() {
			continue
		}
		stamps = append(stamps, alert.Time)
		if !alert.Expires.IsZero() {
			untilBy[alert.Time] = alert.Expires
		}
	}
	out.Times = len(stamps)
	if out.Times == 0 && !out.Active {
		return nil
	}
	sort.Slice(stamps, func(i, j int) bool { return stamps[i].After(stamps[j]) })
	if len(stamps) > 0 {
		out.LastBlocked = stamps[0]
		if t, ok := untilBy[stamps[0]]; ok {
			out.Until = t
		}
	}
	if len(stamps) > 1 {
		out.PrevBlocked = stamps[1]
		out.PrevUntil = untilBy[stamps[1]]
	}
	return out
}

func attentionPriority(state *State, alert Alert, now time.Time) string {
	// Reuse the existing non-suppressible risk boundary. A recorded block must
	// never conceal critical alerts, intrusion indicators, or vulnerability evidence.
	if !suppressible(alert) || alert.Compromise == "confirmed" {
		return "urgent"
	}
	if alert.CorrelationState == "pending" || alert.CorrelationState == "incomplete" || strings.HasPrefix(alert.CorrelationState, "unresolved_") {
		return "review"
	}
	switch alert.Kind {
	case "port_scan", "ssh_bruteforce", "web_probe":
		if alert.Action == "blocked" {
			manual, hasManual := state.ManualBlocks[alert.Source]
			if alert.Expires.After(now) || state.Blocks[alert.Source].After(now) || hasManual && (manual.IsZero() || manual.After(now)) {
				return "" // Still counted in raw Open; not a new urgent task.
			}
		}
	}
	if alert.Severity == "high" {
		return "urgent"
	}
	return "review"
}

// attentionRank puts what came from outside this machine first: an attack that
// was blocked is still what happened here today, while a change made on the
// host waits until somebody gets to it.
func attentionRank(item attentionItem) int {
	outside := item.Source != "" && item.Source != "local"
	switch item.Priority {
	case "urgent":
		if outside {
			return 0
		}
		return 1
	}
	if outside {
		return 2
	}
	return 3
}

func attentionBefore(a, b attentionItem) bool {
	if x, y := attentionRank(a), attentionRank(b); x != y {
		return x < y
	}
	if x, y := attentionSeverityRank(a.Severity), attentionSeverityRank(b.Severity); x != y {
		return x > y
	}
	if !a.sortTime.Equal(b.sortTime) {
		return a.sortTime.After(b.sortTime)
	}
	return a.ID < b.ID
}

func attentionSeverityRank(value string) int {
	switch value {
	case "critical":
		return 5
	case "high":
		return 4
	case "medium":
		return 3
	case "low":
		return 2
	case "info":
		return 1
	default:
		return 0
	}
}

func attentionSeverity(value string) string {
	if attentionSeverityRank(value) == 0 {
		return "unknown"
	}
	return value
}

func attentionID(value string) string {
	if len(value) == 0 || len(value) > 160 {
		return ""
	}
	for _, c := range value {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return ""
		}
	}
	return value
}

func attentionSource(value string) string {
	if addr, err := netip.ParseAddr(value); err == nil {
		return addr.Unmap().String()
	}
	if value == "local" || value == "multiple" {
		return value
	}
	if strings.HasPrefix(value, "http:") && len(value) >= 13 && len(value) <= 69 {
		for _, c := range value[5:] {
			if !(c >= 'a' && c <= 'f' || c >= '0' && c <= '9') {
				return ""
			}
		}
		return value
	}
	return ""
}

func attentionAction(value string) string {
	switch value {
	case "", "observe", "protected", "pending", "failed", "blocked", "released", "stopped":
		return value
	default:
		return "unknown"
	}
}

func attentionCorrelationState(value string) string {
	switch value {
	case "", "pending", "incomplete", "at_event", "current_recheck", "completed_no_positive_match", "unresolved_evidence_changed", "unresolved_timeout":
		return value
	default:
		if strings.HasPrefix(value, "unresolved_") {
			return "unresolved_unknown"
		}
		return "unknown"
	}
}

func attentionSummary(state string) string {
	switch state {
	case "pending":
		return "关联正在处理；基础告警仍待核对。"
	case "incomplete":
		return "关联证据保留不完整；请核对现有告警和保留缺口。"
	case "unresolved_timeout":
		return "关联未能在期限内完成；基础告警仍待核对。"
	case "unresolved_evidence_changed":
		return "关联依据已变化，尚未形成可确认结果；基础告警仍待核对。"
	case "unresolved_unknown":
		return "关联尚未解决；请查看告警详情核对原因。"
	case "completed_no_positive_match":
		return "关联检查没有可确认的正向命中；不代表基础告警已处理。"
	default:
		return "请查看告警详情及证据；处置前仍需即时预览。"
	}
}

func attentionTitle(kind string) (string, string) {
	switch kind {
	case "ssh_bruteforce":
		return kind, "SSH 多次认证失败"
	case "port_scan":
		return kind, "端口探测告警"
	case "service_connect":
		return kind, "同一来源反复发起 TCP 连接"
	case "web_probe":
		return kind, "Web 探测告警"
	case "web_recon":
		return kind, "Web 路径访问异常，需核对证据"
	case "web_honeypot":
		return kind, "有人碰了攻击专用路径"
	case "web_blind_probe", "web_response_pattern":
		return kind, "响应长度反复变化，尚无独立攻击证据"
	case "web_shell":
		return kind, "Web 进程派生 Shell"
	case "web_script_write":
		return kind, "Web 目录新增脚本"
	case siteRewriteKind:
		return kind, "网站程序在反复改写同一类脚本"
	case "ssh_success_after_failures", "ssh_success_after_spray":
		return kind, "多次失败后出现 SSH 登录成功"
	case "ssh_spray":
		return kind, "SSH 密码喷洒迹象"
	case "lateral_scan":
		return kind, "主机异常横向探测"
	case "service_stopped":
		return kind, "服务已被紧急停止"
	case "suspicious_process":
		return kind, "可疑进程执行位置"
	case "persistence_changed", "persistence_removed":
		return kind, "系统持久化配置发生变化"
	case "tunnel_tool", "ssh_forward":
		return kind, "隧道或转发活动待核对"
	case "machine_speed":
		return kind, "短时间密集操作待核对"
	case "assistant_check":
		return kind, "巡检活动记录待核对"
	default:
		if label := kindLabels[kind]; label != "" {
			return kind, label
		}
		return "other", "主机安全告警待核对"
	}
}

// serveAttention performs one atomic load and encodes only the immutable,
// bounded projection. Live state locks and expensive summary workers are not
// on this request path. Authentication is provided by the existing v1 mux.
func (a *Agent) serveAttention(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		w.WriteHeader(http.StatusMethodNotAllowed)
		writeAPI(w, map[string]string{"code": "method_not_allowed"})
		return
	}
	view := a.attention.Load()
	if view == nil {
		w.Header().Set("Retry-After", "5")
		w.WriteHeader(http.StatusServiceUnavailable)
		writeAPI(w, map[string]any{"ready": false, "busy": true, "code": "attention_preparing", "error": "正在恢复当前告警记录，尚不能判断风险，请稍后重试"})
		return
	}
	writeAPI(w, view)
}

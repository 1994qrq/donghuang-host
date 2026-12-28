package hostagent

import (
	"net/http"
	"strconv"
	"strings"
	"time"
)

// EngagementStep is one stage of the most recent defensive engagement. A stage
// without a recorded basis is reported as pending or unavailable, never filled
// in: a receipt is not proof that an intrusion was stopped. The last stage
// reports what the kernel counted after a block, nothing more.
type EngagementStep struct {
	Key    string     `json:"key"`
	Title  string     `json:"title"`
	State  string     `json:"state"` // done | pending | unavailable
	Detail string     `json:"detail"`
	Time   *time.Time `json:"time,omitempty"`
	Refs   []string   `json:"refs,omitempty"`
}
type Engagement struct {
	Available  bool             `json:"available"`
	AlertID    string           `json:"alert_id,omitempty"`
	Headline   string           `json:"headline,omitempty"`
	Source     string           `json:"source,omitempty"`
	Severity   string           `json:"severity,omitempty"`
	Review     string           `json:"review,omitempty"`
	Count      int              `json:"count,omitempty"`
	Strategies []int            `json:"strategies"`
	Steps      []EngagementStep `json:"steps"`
	Basis      string           `json:"basis"`
}

// pickEngagementLocked prefers the newest alert that correlates a version risk
// with a probe, then the newest high-or-critical observation, then nothing.
func (a *Agent) pickEngagementLocked() (Alert, bool) {
	var fallback Alert
	found := false
	for i := len(a.state.Alerts) - 1; i >= 0; i-- {
		alert := a.state.Alerts[i]
		if alert.Kind == "maintenance_change" || alert.Severity == "info" || alert.Severity == "low" {
			continue
		}
		if len(alert.RiskEvidence) > 0 {
			return alert, true
		}
		if !found && alertSeverity(alert.Severity) >= alertSeverity("high") {
			fallback, found = alert, true
		}
	}
	return fallback, found
}

func (a *Agent) engagementLocked(now time.Time) Engagement {
	out := Engagement{Strategies: []int{}, Steps: []EngagementStep{}, Basis: "取自当前保留的告警、证据和操作回执；不是历史累计战绩，执行成功不代表入侵已被阻止。"}
	alert, ok := a.pickEngagementLocked()
	if !ok {
		return out
	}
	review := a.state.Reviews[alert.ID].Status
	if review == "" {
		review = "open"
	}
	out.Available, out.AlertID, out.Source, out.Severity, out.Review, out.Count = true, alert.ID, alert.Source, alert.Severity, review, max(1, alert.Count)
	out.Headline = alert.Summary
	out.Strategies = a.suggestedStrategiesLocked(alert)
	first := alert.FirstSeen
	if first.IsZero() {
		first = alert.Time
	}
	steps := []EngagementStep{{Key: "detect", Title: "发现探测", State: "done", Detail: kindLabel(alert.Kind) + "，来源 " + displaySource(alert.Source) + "，合并 " + itoa(out.Count) + " 次观察", Time: &first, Refs: []string{alert.ID}}}

	correlate := EngagementStep{Key: "correlate", Title: "关联资产与风险", State: "pending", Detail: "没有关联到具体服务资产或版本风险"}
	if len(alert.AssetContext) > 0 {
		c := alert.AssetContext[0]
		correlate.State = "done"
		correlate.Detail = "命中服务资产 " + strings.TrimSpace(c.Type+" "+c.Protocol+"/"+itoa(int(c.Port)))
	}
	if len(alert.RiskEvidence) > 0 {
		r := alert.RiskEvidence[0]
		correlate.State = "done"
		correlate.Detail += "；事发时存在版本风险 " + r.CVE + "（" + r.Component + "，" + r.Status + "）"
		if len(alert.RiskEvidence) > 1 {
			correlate.Detail += " 等 " + itoa(len(alert.RiskEvidence)) + " 项"
		}
		correlate.Refs = alert.FindingIDs
	}
	steps = append(steps, correlate)

	judge := EngagementStep{Key: "judge", Title: "系统判断", State: "done", Detail: "严重度 " + alert.Severity + "；同资产关联不代表漏洞已被利用，未确认失陷", Time: &alert.Time}
	steps = append(steps, judge)

	respond := EngagementStep{Key: "respond", Title: "处置", State: "pending", Detail: "等你决定怎么处理；可用的办法见下方"}
	var latest *ActionReceipt
	for _, action := range a.state.Actions {
		if exactAlertAction(alert, action) {
			action := action
			latest = &action
		}
	}
	if latest != nil {
		respond.Time = &latest.Time
		respond.Refs = []string{latest.ID}
		kernel := latest.Kind == "block" || latest.Kind == "release" || isPortAction(latest.Kind)
		switch {
		case latest.Status == "applied" && kernel:
			respond.State, respond.Detail = "done", actionLabel(latest.Kind)+" 已提交，内核已接受；"+latest.Detail
		case latest.Status == "applied":
			respond.State, respond.Detail = "done", "管理员已"+actionLabel(latest.Kind)+"；未执行任何网络动作"
		case latest.Status == "failed" || latest.Status == "uncertain":
			respond.Detail = actionLabel(latest.Kind) + " 未确认生效：" + latest.Detail
		default:
			respond.Detail = actionLabel(latest.Kind) + " 等待执行"
		}
	} else if review == "resolved" || review == "false_positive" || review == "suppressed" {
		respond.State, respond.Detail = "done", "管理员已标记为 "+reviewLabel(review)+"，未执行网络动作"
	}
	steps = append(steps, respond)

	verify := EngagementStep{Key: "verify", Title: "效果", State: "unavailable", Detail: "没有封禁这个来源，所以没有拦截效果可以核对"}
	blocked := alert.Action == "blocked" || latest != nil && latest.Kind == "block" && latest.Status == "applied"
	effect, counted := a.currentBlockEffectsLocked()[alert.Source]
	switch {
	case !blocked:
	case plainBlockSets.Load():
		verify.Detail = "已封禁；这台主机的内核不支持计数，无法核对拦下了多少"
	case !counted:
		verify.State, verify.Detail = "pending", "已封禁，正在读取内核计数"
	case effect.Packets > 0:
		verify.State, verify.Time = "done", &effect.Updated
		verify.Detail = "封禁期间内核丢弃了该来源 " + strconv.FormatUint(effect.Packets, 10) + " 个数据包：它还在尝试，但已经进不来"
	default:
		verify.State, verify.Time = "done", &effect.Updated
		verify.Detail = "封禁后这个来源没有再发来数据包"
	}
	steps = append(steps, verify)
	out.Steps = steps
	return out
}

func (a *Agent) serveEngagement(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != http.MethodGet {
		return false
	}
	a.mu.Lock()
	out := a.engagementLocked(time.Now())
	a.mu.Unlock()
	writeAPI(w, out)
	return true
}

func itoa(n int) string { return strconv.Itoa(n) }
func displaySource(s string) string {
	if s == "" || s == "local" {
		return "本机行为"
	}
	return s
}

var kindLabels = map[string]string{"exposure_new": "新出现对外监听", "exposure_widened": "监听范围扩大到本机之外", "exposure_program_changed": "同一端口换了程序在监听", "exposure_identified": "端口的监听程序已确认", "exposure_narrowed": "监听范围收窄", "service_auth_attack": "有人在猜某个服务的密码（服务自己记下了拒绝）", "service_login_after_failures": "多次密码被拒后有人登录成功", "process_exec": "进程已执行（内核记录）", "file_integrity": "自启动项或登录凭据文件被改动", "web_honeypot": "有人碰了只为攻击者准备的路径", siteRewriteKind: "网站程序在反复改写同一类脚本", "web_blind_probe": "响应长度模式（历史记录）", "web_response_pattern": "响应长度反复变化", "web_recon": "有人在长时间踩点网站", "web_probe": "有人在试探网站", "port_scan": "有人在扫描端口", "service_connect": "同一来源反复发起 TCP 连接", "ssh_bruteforce": "有人在猜 SSH 密码", "ssh_success_after_failures": "多次输错后登录成功", "web_shell": "网站程序启动了命令行", "assistant_check": "AI 巡检期间启动过命令行（旧记录）", "web_script_write": "网站目录出现新脚本", "web_egress": "网站程序主动连接外部", "web_upload_script": "一次上传写入了网站脚本", webMailKind: "网站寄出了邮件", "web_exposure_local": "有网站文件在本机可以读到，外部能否读到未确认", "suspicious_process": "运行中的程序需要核对来源", "persistence_new": "新增了开机自启项", "persistence_changed": "自启项或登录密钥被修改", "temporary_script": "临时目录里的脚本被运行", "web_error_burst": "网站错误突然增多", "web_login_failure": "有人连续猜登录密码", webLoginAfterGuesses: "连续猜网站密码之后被放行", "persistence_removed": "开机自启项被删除", "service_stopped": "AI 紧急停止了服务",
	"machine_speed": "账号在以机器的速度执行命令", "ssh_spray": "很多地址在同时猜 SSH 密码", "ssh_success_after_spray": "轮流猜密码后有人登录成功", "lateral_scan": "这台服务器在连接内网多台机器",
	"outbound_probe": "连接了内网机器的管理端口", "tunnel_tool": "隧道程序在运行", "ssh_forward": "SSH 开了转发端口"}

func kindLabel(kind string) string {
	if v, ok := kindLabels[kind]; ok {
		return v
	}
	return kind
}
func actionLabel(kind string) string {
	switch kind {
	case "block":
		return "临时封禁来源"
	case "release":
		return "撤销封禁"
	case "restrict_port":
		return "限制端口来源"
	case "limit_rate":
		return "按来源限速"
	case "release_port":
		return "回滚端口限制"
	case "resolve":
		return "标记为已处理"
	case "false_positive":
		return "标记为误报"
	case "reopen":
		return "重新打开"
	case "allowlist":
		return "加入管理白名单"
	case "bulk_resolve":
		return "批量标记为已处理"
	case "bulk_false_positive":
		return "批量标记为误报"
	case "suppression_create":
		return "创建忽略规则"
	}
	return kind
}
func reviewLabel(s string) string {
	switch s {
	case "resolved":
		return "已处理"
	case "false_positive":
		return "误报"
	case "suppressed":
		return "已抑制"
	}
	return s
}

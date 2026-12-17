package hostagent

import (
	"strings"
	"time"
)

// StrategyCapability is the shared host capability contract. A planned strategy
// has no action kinds and can never be submitted to an executor via this catalog.
type StrategyCapability struct {
	ID            int            `json:"id"`
	Name          string         `json:"name"`
	Purpose       string         `json:"purpose"`
	Stage         string         `json:"stage"`
	Available     bool           `json:"available"`
	Mode          string         `json:"mode"`
	Scope         string         `json:"scope"`
	ActionKinds   []string       `json:"action_kinds"`
	Recovery      string         `json:"recovery"`
	Evidence      string         `json:"evidence"`
	Prerequisites []string       `json:"prerequisites"`
	Runs          int            `json:"runs"`
	Applied       int            `json:"applied"`
	Failed        int            `json:"failed"`
	Active        int            `json:"active"`
	LastUsed      *time.Time     `json:"last_used,omitempty"`
	LastReceipt   *ActionReceipt `json:"last_receipt,omitempty"`
}

var strategyNames = []string{"瞒天过海", "围魏救赵", "借刀杀人", "以逸待劳", "趁火打劫", "声东击西", "无中生有", "暗度陈仓", "隔岸观火", "笑里藏刀", "李代桃僵", "顺手牵羊", "打草惊蛇", "借尸还魂", "调虎离山", "欲擒故纵", "抛砖引玉", "擒贼擒王", "釜底抽薪", "混水摸鱼", "金蝉脱壳", "关门捉贼", "远交近攻", "假道伐虢", "偷梁换柱", "指桑骂槐", "假痴不癫", "上屋抽梯", "树上开花", "反客为主", "美人计", "空城计", "反间计", "苦肉计", "连环计", "走为上计"}
var strategyPurposes = []string{"隐藏非必要的服务信息", "将匹配活动交给隔离诱饵", "调用受授权的外部执行器", "限制持续请求的速率", "收紧高风险业务功能", "在诱饵中投放后续线索", "生成经过审核的假资产", "将后续交互隔离到诱饵", "保留证据，持续观察", "在隔离环境中模拟成功", "由可抛弃沙箱承接交互", "从已确认事件积累检测候选", "用受控探针发现异常访问", "复用清理过的历史服务外观", "为活动分配独立诱饵场景", "在预算内延续隔离交互", "布置带标识的假线索", "关联有证据支持的共同活动", "通过协议执行点移除利用条件", "降低隔离扫描的确定性", "按预案迁移到安全承载点", "临时或永久限制指定来源的访问", "结合可信情报与本地证据", "经配置过的可信入口接入", "将诱饵对象映射为合成数据", "用受支持挑战辨别自动访问", "对外最小响应，对内保留证据", "撤销失陷权限并隔离活动", "让假资产与业务外观一致", "按证据切换隔离交互阶段", "呈现无真实权限的高价值假目标", "限制敏感服务端口的允许来源", "用假线索关联后续访问", "在隔离环境展示受控假破绽", "编排有授权和退出条件的多步动作", "按逐服务授权预案停止损失"}

// strategyForAction is also used for suggestions, graph links and statistics.
// It must not infer success from a policy name or an HTTP status code.
func strategyForAction(kind string) int {
	switch kind {
	case "block", "release":
		return 22
	case "restrict_port", "release_port":
		return 32
	case "limit_rate":
		return 4
	case "stop_service", "start_service":
		return 36
	case "quarantine_file", "restore_file", "kill_process", "disable_unit", "enable_unit":
		return 28
	}
	return 0
}

// strategyOfReceiptLocked attributes a receipt to the strategy that created
// the policy. A rollback belongs to the strategy of the policy it removes, so
// withdrawing a rate limit is never counted as a use of another strategy.
func (a *Agent) strategyOfReceiptLocked(r ActionReceipt) int {
	if r.Kind == "release_port" && r.RestrictionID != "" {
		for _, earlier := range a.state.Actions {
			if earlier.RestrictionID == r.RestrictionID && (earlier.Kind == "limit_rate" || earlier.Kind == "restrict_port") {
				return strategyForAction(earlier.Kind)
			}
		}
	}
	return strategyForAction(r.Kind)
}

func (a *Agent) strategyCatalogLocked(now time.Time) []StrategyCapability {
	out := make([]StrategyCapability, len(strategyNames))
	for i, name := range strategyNames {
		out[i] = StrategyCapability{ID: i + 1, Name: name, Purpose: strategyPurposes[i], Stage: "planned", Mode: "unavailable", Scope: "待定义并验收的主机适配", ActionKinds: []string{}, Prerequisites: []string{"需要受支持的执行器和目标环境验收"}, Recovery: "尚未提供主机执行器", Evidence: "暂无主机执行回执"}
	}
	observe := &out[8]
	observe.Available = true
	observe.Stage = "available"
	observe.Mode = "observation"
	observe.Scope = "已采集的主机日志、网络和行为证据"
	observe.Recovery = "只观察；不新增处置动作"
	observe.Evidence = "事件 ID、传感器来源和采集时间"
	observe.Prerequisites = []string{"相应传感器已启用且健康"}
	for _, id := range []int{4, 22, 32} {
		s := &out[id-1]
		s.Stage = "available"
		s.Available = true
		s.Mode = "manual"
		s.Scope = "主机 INPUT 流量"
		s.Prerequisites = []string{"网络监测与证据存储健康", "配置管理来源保护", "影响预览和管理员确认"}
		s.Evidence = "预览目标、作用范围、开始/截止时间、内核执行结果和操作回执；执行成功不等于复测有效"
		if id == 22 {
			s.ActionKinds = []string{"block", "release"}
			s.Recovery = "临时封禁到期解除；永久封禁须由管理员解除。仅解除本程序的来源限制，不能恢复已中断的业务连接。"
			if a.config.ForwardMonitor {
				s.Scope += "；已配置的 FORWARD 路径"
			}
			if a.config.Mode == "enforce" {
				s.Mode = "ssh_auto_and_manual"
				if a.config.AutoBlockWeb {
					s.Mode = "auto_and_manual"
				}
			}
		} else if id == 4 {
			s.ActionKinds = []string{"limit_rate", "release_port"}
			s.Scope = "主机 INPUT 指定 TCP / UDP 端口的每来源新连接速率"
			s.Prerequisites = append(s.Prerequisites, "只限制新连接速率，不限制已建立连接，也不能抵御大量不同地址的分布式攻击")
			s.Recovery = "可撤销或自动到期；管理来源与豁免来源不受限。恢复访问条件，已被丢弃的连接尝试不会重发。"
		} else {
			s.ActionKinds = []string{"restrict_port", "release_port"}
			s.Scope = "主机 INPUT 的指定 TCP / UDP 端口"
			s.Recovery = "可撤销；临时策略到期解除，持久策略直到明确解除。保留管理来源，恢复访问条件不保证原会话恢复。"
		}
	}
	// Explicit recovery boundaries for future actions. These are specification,
	// not enabled features, and carry no executor verbs or switches.
	out[27].Recovery = "断外连可撤销网络限制；终止进程不可还原原运行态；文件隔离需单独确认身份、哈希、证据副本和恢复条件。"
	out[27].Prerequisites = []string{"具体服务/进程/文件身份与动作级预授权", "独立入侵证据", "保护管理链路", "目标重校验；终止进程需人工确认"}
	out[35].Recovery = "可尝试重新启动已授权服务；不能恢复停止前的业务现场或已丢失数据。"
	out[35].Prerequisites = []string{"逐服务、逐动作授权", "依赖与业务影响预览", "独立确认及恢复条件"}
	// 走为上计: stopping a service exists only where the root helper is installed.
	if a.services != nil && a.services.Available() {
		s := &out[35]
		s.Stage, s.Available, s.Mode = "available", true, "manual"
		if a.config.EmergencyStop {
			s.Mode = "ai_emergency_and_manual"
		}
		s.Purpose = "停止被攻破的服务，先止损"
		s.Scope = "由 systemd 管理的单个独立服务；SSH、网络、日志和东皇钟自身永不停止"
		s.ActionKinds = []string{"stop_service"}
		s.Evidence = "目标服务、触发告警、AI 判断或管理员确认、执行结果和恢复回执"
		s.Prerequisites = []string{"停服务助手已安装", "人工停止需要影响预览和确认", "AI 紧急停止需要在设置中开启，且同时满足被攻破和严重风险两个条件"}
		s.Active = len(a.state.Sensors.Stopped)
	}
	// 上屋抽梯: taking away what an intruder left behind exists where the root
	// helper of this version is installed.
	if a.services != nil && a.services.Available() && a.services.Can("quarantine") {
		s := &out[27]
		s.Stage, s.Available, s.Mode = "available", true, "manual"
		s.Purpose = "隔离恶意文件、结束恶意进程、禁用被添加的自启项"
		s.Scope = "不属于任何软件包的普通文件、单个进程、后来添加的 systemd 服务或定时器；系统文件、关键服务和登录密钥永不触碰"
		s.ActionKinds = []string{"quarantine_file", "kill_process", "disable_unit"}
		s.Evidence = "目标路径与指纹、进程身份、单元名、管理员确认、执行结果和恢复回执"
		s.Prerequisites = []string{"处置助手已安装", "影响预览和管理员确认", "AI 只能提出建议，不能自行执行"}
		s.Recovery = "隔离的文件和禁用的自启项可以在控制台恢复；结束的进程不能恢复原运行状态。"
		s.Active = len(a.state.Sensors.Quarantine) + len(a.state.Sensors.Disabled)
	}
	recorded := automaticBlockAlerts(a.state.Actions)
	for _, action := range a.state.Actions {
		id := a.strategyOfReceiptLocked(action)
		if id == 0 {
			continue
		}
		s := &out[id-1]
		s.Runs++
		if action.Status == "applied" {
			s.Applied++
		} else if action.Status != "pending" {
			s.Failed++
		}
		if s.LastUsed == nil || action.Time.After(*s.LastUsed) {
			v := action
			at := action.Time
			s.LastUsed = &at
			s.LastReceipt = &v
		}
	}
	for _, alert := range a.state.Alerts {
		if alert.Action == "blocked" && !alert.ActionReused && !recorded[alert.ID] {
			s := &out[21]
			s.Runs++
			s.Applied++
			if s.LastUsed == nil || alert.Time.After(*s.LastUsed) {
				at := alert.Time
				s.LastUsed = &at
			}
		}
	}
	out[21].Active = len(a.activeBlocksLocked(now))
	for _, p := range a.activePortRestrictionsLocked(now) {
		if p.Mode == portModeRate {
			out[3].Active++
		} else {
			out[31].Active++
		}
	}
	return out
}

func (a *Agent) strategyCatalog() map[string]any {
	a.mu.Lock()
	defer a.mu.Unlock()
	return map[string]any{"items": a.strategyCatalogLocked(time.Now().UTC()), "revision": a.revision, "read_only": a.status.Replay, "retention": "使用记录来自当前保留的告警和操作回执；并非历史累计战果", "mode": a.config.Mode}
}

func (a *Agent) suggestedCapabilitiesLocked(alert Alert) []StrategyCapability {
	catalog := a.strategyCatalogLocked(time.Now().UTC())
	out := []StrategyCapability{}
	for _, id := range a.suggestedStrategiesLocked(alert) {
		out = append(out, catalog[id-1])
	}
	return out
}

func automaticBlockAlerts(receipts []ActionReceipt) map[string]bool {
	recorded := make(map[string]bool)
	for _, receipt := range receipts {
		if receipt.Status == "applied" && receipt.Kind == "block" && receipt.Origin == "automatic" && receipt.AlertID != "" {
			recorded[receipt.AlertID] = true
		}
	}
	return recorded
}

func (a *Agent) outcomesLocked() map[string]any {
	detected, blocked, applied, historical := 0, 0, 0, 0
	recorded := automaticBlockAlerts(a.state.Actions)
	for _, receipt := range a.state.Actions {
		if receipt.Status != "applied" {
			continue
		}
		switch receipt.Kind {
		case "block", "restrict_port", "limit_rate":
			applied++
		}
	}
	for _, alert := range a.state.Alerts {
		if alert.Kind == "web_probe" || alert.Kind == "web_recon" || alert.Kind == "web_honeypot" || alert.Kind == "port_scan" || alert.Kind == "ssh_bruteforce" || alert.Kind == "web_login_failure" || alert.Kind == "service_connect" || alert.Kind == "web_blind_probe" {
			detected++
		}
		if alert.Action == "blocked" && !alert.ActionReused && !recorded[alert.ID] {
			historical++
		}
	}
	for _, e := range a.state.Events {
		if e.Kind == "web_rule_hit" && (containsModuleBlock(e.Detail)) {
			blocked++
		}
	}
	sources, proven, packets := a.blockTotalsLocked()
	out := map[string]any{"detected_alerts": detected, "rule_blocked_requests": blocked, "applied_actions": applied + historical, "applied_receipts": applied, "historical_blocks_without_receipt": historical, "verified_effects": nil, "blocked_sources": sources, "dropped_packets": nil, "scope": "按当前保留的记录统计", "verification_detail": "这台主机的内核不支持按来源计数，无法统计封禁后拦下了多少"}
	if !plainBlockSets.Load() {
		// What the kernel counted, not what a rule was meant to do.
		out["verified_effects"], out["dropped_packets"] = proven, packets
		out["verification_detail"] = "封禁期间内核实际丢弃的该来源数据包；为 0 表示封禁后它没有再来"
	}
	return out
}

func containsModuleBlock(detail string) bool {
	// Sensor metadata is produced by the trusted in-process HTTP adapter.
	// Count only the exact action fragment, not the presence of a signal.
	return strings.Contains(detail, "模块动作 block；") || strings.Contains(detail, "模块动作 rate_limit；")
}

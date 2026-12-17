package hostagent

import (
	"encoding/json"
	"errors"
	"net/netip"
	"sort"
	"time"
)

// These are derived from durable receipts, never from the model or a person's
// adopted/dismissed preference. They are not persisted in conversations.
type SuggestionExecution struct {
	Protection    *SourceProtection `json:"source_protection,omitempty"`
	RepairJobID   string            `json:"repair_job_id,omitempty"`
	Settle        *ActionRequest    `json:"settle,omitempty"`
	State         string            `json:"state"`
	Detail        string            `json:"detail"`
	Receipt       *ActionReceipt    `json:"receipt,omitempty"`
	Recovery      *ActionRequest    `json:"recovery,omitempty"`
	RecoveryLabel string            `json:"recovery_label,omitempty"`
}
type RelatedAlert struct {
	ID          string `json:"id"`
	Summary     string `json:"summary"`
	Fingerprint string `json:"fingerprint"`
}

func canonicalIP(s string) string {
	ip, err := netip.ParseAddr(s)
	if err != nil {
		return s
	}
	return ip.Unmap().String()
}
func sameActionTarget(s ChatAction, r ActionRequest) bool {
	if s.Kind != r.Kind {
		return false
	}
	switch s.Kind {
	case "block", "release":
		return canonicalIP(s.Source) == canonicalIP(r.Source)
	case "restrict_port", "limit_rate":
		return s.AssetID != "" && s.AssetID == r.AssetID
	case "stop_service":
		return s.AssetID != "" && s.AssetID == r.AssetID || s.Unit != "" && s.Unit == r.Unit
	case "start_service", "enable_unit":
		return s.Unit != "" && s.Unit == r.Unit
	case "release_port":
		return s.RestrictionID != "" && s.RestrictionID == r.RestrictionID
	case "restore_file":
		return s.QuarantineID != "" && s.QuarantineID == r.QuarantineID
	case "resolve", "false_positive":
		return s.AlertID != "" && s.AlertID == r.AlertID
	case "quarantine_file":
		return s.Path != "" && s.Path == r.Path
	case "kill_process":
		return s.PID > 1 && s.PID == r.PID
	case "disable_unit":
		return s.Unit != "" && s.Unit == r.Unit
	}
	return false
}
func (a *Agent) validateSuggestionAction(r ActionRequest) error {
	if r.ConversationID == "" && r.SuggestionID == "" {
		return nil
	}
	if r.ConversationID == "" || r.SuggestionID == "" || r.RecoveryOf != "" {
		return errors.New("建议与执行请求关联无效")
	}
	a.chatMu.Lock()
	defer a.chatMu.Unlock()
	i := a.chatIndexLocked(r.ConversationID)
	if i >= 0 {
		for _, m := range a.chats[i].Messages {
			for _, s := range m.Suggestions {
				if s.ID == r.SuggestionID && s.Action != nil && sameActionTarget(*s.Action, r) {
					return nil
				}
			}
		}
	}
	return errors.New("建议不存在或执行对象与建议不一致，请重新打开对话")
}
func bindActionReceipt(entry *ActionReceipt, r ActionRequest) {
	entry.ConversationID, entry.SuggestionID, entry.RecoveryOf = r.ConversationID, r.SuggestionID, r.RecoveryOf
	entry.AssetID, entry.Path, entry.PID, entry.Unit = r.AssetID, r.Path, r.PID, r.Unit
}

func plainProbe(al Alert) bool {
	if len(al.RiskEvidence) > 0 || len(al.FindingIDs) > 0 || al.Severity == "critical" || al.Compromise != "" && al.Compromise != "unknown" && al.Compromise != "not_observed" && al.Compromise != "unconfirmed" {
		return false
	}
	switch al.Kind {
	case "port_scan", "ssh_bruteforce", "web_probe", "web_login_failure", "service_connect", "web_blind_probe":
		return true
	}
	return false
}
func alertFingerprint(al Alert) string { b, _ := json.Marshal(al); return sensorID(string(b)) }
func (a *Agent) assetUnitLocked(id string) string {
	for _, asset := range a.inventory.Assets {
		if asset.ID == id {
			return stoppableUnit(asset)
		}
	}
	return ""
}
func (a *Agent) samePortAssetLocked(id string, p ActionPreview) bool {
	for _, asset := range a.inventory.Assets {
		if asset.ID == id {
			return asset.Namespace == "host" && asset.Port == p.Port && asset.Protocol == p.Protocol
		}
	}
	return id == p.AssetID
}

// Only effects with a clear coverage boundary settle historical observations.
// Vulnerabilities and independent host-compromise evidence remain open.
func (a *Agent) relatedAlertsLocked(r ActionRequest, p ActionPreview) []RelatedAlert {
	out := []RelatedAlert{}
	if !r.LinkRelated {
		return out
	}
	for _, al := range a.state.Alerts {
		if !openReview(&a.state, al.ID) || !plainProbe(al) {
			continue
		}
		covered := false
		switch r.Kind {
		case "block":
			covered = canonicalIP(al.Source) == p.Source
		case "restrict_port":
			if len(al.AssetIDs) != 1 || !a.samePortAssetLocked(al.AssetIDs[0], p) || !validIP(al.Source) {
				continue
			}
			ip, _ := netip.ParseAddr(al.Source)
			covered = !a.config.Protected(ip)
			for _, raw := range p.AllowedSources {
				prefix, err := netip.ParsePrefix(raw)
				if err == nil && prefix.Contains(ip) {
					covered = false
				}
			}
		case "stop_service":
			unit := a.assetUnitLocked(r.AssetID)
			covered = len(al.AssetIDs) == 1 && (al.AssetIDs[0] == r.AssetID || unit != "" && a.assetUnitLocked(al.AssetIDs[0]) == unit)
		}
		if covered {
			out = append(out, RelatedAlert{ID: al.ID, Summary: al.Summary, Fingerprint: alertFingerprint(al)})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}
func settleRelated(state *State, entry *ActionReceipt, related []RelatedAlert) {
	if entry.Status != "applied" {
		return
	}
	if state.Reviews == nil {
		state.Reviews = map[string]AlertReview{}
	}
	for _, candidate := range related {
		for _, al := range state.Alerts {
			if al.ID == candidate.ID && openReview(state, al.ID) && alertFingerprint(al) == candidate.Fingerprint {
				state.Reviews[al.ID] = AlertReview{Status: "resolved", Reason: "已执行防护并处理本次探测记录；不代表漏洞已修复或主机已安全", Time: entry.Time, ActionID: entry.ID}
				entry.RelatedAlertIDs = append(entry.RelatedAlertIDs, al.ID)
			}
		}
	}
}

// A reverse action is bound to the precise original receipt AND current object.
// An old conversation must never release a later manual or automatic block.
func (a *Agent) recoveryLocked(entry ActionReceipt) (*ActionRequest, string) {
	if !a.status.StorageOK || a.status.Replay {
		return nil, "当前存储不可用或处于回放，不能申请恢复"
	}
	if entry.Status != "applied" {
		return nil, "只有成功回执才能申请恢复"
	}
	r := &ActionRequest{RecoveryOf: entry.ID, Reason: "管理员确认恢复处置 " + entry.ID}
	now := time.Now()
	switch entry.Kind {
	case "block":
		if a.status.Network != "active" {
			return nil, "网络执行器未就绪，请先核对实际规则"
		}
		until, present := a.state.ManualBlocks[entry.Source]
		if !present || !manualBlocked(a.state.ManualBlocks, entry.Source, now) || !until.Equal(entry.Expires) {
			return nil, "原封禁已解除、到期或被替换"
		}
		if a.state.Blocks[entry.Source].After(now) {
			return nil, "还有自动封禁，请到防护页核对当前全部限制"
		}
		for i := len(a.state.Actions) - 1; i >= 0; i-- {
			v := a.state.Actions[i]
			if v.Source == entry.Source && (v.Kind == "block" || v.Kind == "release" || v.Kind == "allowlist") && v.Status != "failed" {
				if v.ID != entry.ID {
					return nil, "该来源处置已变化，请核对最新回执"
				}
				break
			}
		}
		r.Kind, r.Source = "release", entry.Source
		return r, "预览解除封禁…"
	case "restrict_port", "limit_rate":
		if a.status.Network != "active" {
			return nil, "网络执行器未就绪，请先核对实际规则"
		}
		p, ok := a.state.PortRestrictions[entry.RestrictionID]
		if !ok || !portRestrictionActive(p, now) || !p.Created.Equal(entry.Time) {
			return nil, "原端口限制已解除、到期或被替换"
		}
		r.Kind, r.RestrictionID = "release_port", entry.RestrictionID
		return r, "预览解除端口限制…"
	case "stop_service":
		return nil, "停止前的进程和会话不可还原；如需重新启动，请到防护页核对服务"
	case "kill_process":
		return nil, "结束进程不可撤销；重新启动不能恢复原进程及未保存数据"
	case "quarantine_file", "disable_unit":
		return nil, "请到防护页核对原对象后申请文件或自启项恢复；不恢复进程和运行状态"
	}
	return nil, "此动作不提供自动撤销"
}
func (a *Agent) decorateActionPreviewLocked(r ActionRequest, p *ActionPreview) {
	a.sourcePreviewLocked(r, p)
	if !p.Allowed {
		return
	}
	if r.ConversationID != "" {
		for _, e := range a.state.Actions {
			if e.ConversationID == r.ConversationID && e.SuggestionID == r.SuggestionID && e.Status != "failed" {
				p.Allowed = false
				p.Reason = "本建议已经提交执行，请查看原回执；新的处置需要重新核查"
				return
			}
		}
	}
	if r.RecoveryOf != "" {
		found := false
		for _, entry := range a.state.Actions {
			if entry.ID == r.RecoveryOf {
				reverse, why := a.recoveryLocked(entry)
				if reverse == nil || reverse.Kind != r.Kind || reverse.Source != p.Source && r.Kind == "release" || reverse.RestrictionID != r.RestrictionID {
					p.Allowed = false
					p.Reason = "原处置已变化，不能恢复：" + why
					return
				}
				found = true
				break
			}
		}
		if !found {
			p.Allowed = false
			p.Reason = "原执行回执已不在保留记录中，不能从旧建议恢复"
			return
		}
	}
	if r.Kind != "resolve_covered" {
		p.RelatedAlerts = a.relatedAlertsLocked(r, *p)
	}
	b, _ := json.Marshal(p.RelatedAlerts)
	// Bind the resolved target as well as its historical evidence. Inventory
	// can replace a service behind an unchanged asset ID without a config edit.
	p.EvidenceHash = sensorID(p.EvidenceHash, string(b), p.Scope, p.Source, p.AssetID, p.Protocol, itoa(int(p.Port)))
}
func lifecycleTicketRequired(r ActionRequest) bool {
	return r.LinkRelated || r.RecoveryOf != "" || r.ExistingActionID != "" || r.SourceStateHash != ""
}
func (a *Agent) consumeLifecycleTicketLocked(r ActionRequest, p ActionPreview) error {
	if !lifecycleTicketRequired(r) {
		return nil
	}
	ticket, ok := a.portPreviews[r.PreviewToken]
	if !ok || !ticket.Expires.After(time.Now()) || ticket.Digest != portDigest(r, p) {
		return errors.New("目标或相关记录在预览后发生变化，请重新预览确认")
	}
	delete(a.portPreviews, r.PreviewToken)
	return nil
}

func requestForChatAction(s ChatAction) ActionRequest {
	return ActionRequest{Kind: s.Kind, Source: s.Source, AssetID: s.AssetID, AlertID: s.AlertID, Path: s.Path, PID: s.PID, Unit: s.Unit, Port: s.Port, Protocol: s.Protocol, RestrictionID: s.RestrictionID, QuarantineID: s.QuarantineID, AllowedSources: append([]string{}, s.AllowedSources...), Permanent: s.Permanent, TTL: s.TTL, RatePerSecond: s.RatePerSecond}
}
func receiptMatchesChat(e ActionReceipt, s ChatAction) bool {
	if e.Kind != s.Kind {
		return false
	}
	r := ActionRequest{Kind: e.Kind, Source: e.Source, AssetID: e.AssetID, AlertID: e.AlertID, Path: e.Path, PID: e.PID, Unit: e.Unit}
	// Old file/service receipts used Source as their human-readable target.
	if r.Path == "" && e.Kind == "quarantine_file" {
		r.Path = e.Source
	}
	if r.Unit == "" && e.Kind == "disable_unit" {
		r.Unit = e.Source
	}
	return sameActionTarget(s, r)
}
func (a *Agent) suggestionExecutionLocked(cID string, s ChatSuggestion) *SuggestionExecution {
	if s.Action == nil {
		return nil
	}
	r := requestForChatAction(*s.Action)
	out := &SuggestionExecution{State: "ready", Detail: "尚未执行；采纳记录不代表实际执行"}
	var bound, latest *ActionReceipt
	for i := len(a.state.Actions) - 1; i >= 0; i-- {
		e := a.state.Actions[i]
		if e.ConversationID == cID && e.SuggestionID == s.ID && bound == nil {
			v := e
			bound = &v
		}
		if latest == nil && receiptMatchesChat(e, *s.Action) && e.Status == "applied" {
			v := e
			latest = &v
		}
	}
	active := false
	activeID := ""
	switch r.Kind {
	case "block":
		active = manualBlocked(a.state.ManualBlocks, canonicalIP(r.Source), time.Now()) || a.state.Blocks[canonicalIP(r.Source)].After(time.Now())
	case "restrict_port":
		for _, p := range a.state.PortRestrictions {
			if (p.AssetID == r.AssetID || a.samePortAssetLocked(r.AssetID, ActionPreview{Port: p.Port, Protocol: p.Protocol})) && portRestrictionActive(p, time.Now()) {
				active = true
				activeID = p.ID
			}
		}
	case "stop_service":
		unit := a.assetUnitLocked(r.AssetID)
		for _, v := range a.state.Sensors.Stopped {
			if v.AssetID == r.AssetID || unit != "" && unit == v.Unit {
				active = true
				activeID = v.ActionID
			}
		}
	case "quarantine_file":
		for _, v := range a.state.Sensors.Quarantine {
			if v.Path == r.Path {
				active = true
				activeID = v.ActionID
			}
		}
	case "disable_unit":
		v, ok := a.state.Sensors.Disabled[r.Unit]
		active = ok
		activeID = v.ActionID
	case "resolve", "false_positive":
		active = !openReview(&a.state, r.AlertID)
	case "release":
		active = latest != nil && !manualBlocked(a.state.ManualBlocks, canonicalIP(r.Source), time.Now()) && !a.state.Blocks[canonicalIP(r.Source)].After(time.Now())
	}
	if activeID != "" {
		latest = nil
		for _, e := range a.state.Actions {
			if e.ID == activeID && e.Status == "applied" {
				v := e
				latest = &v
				break
			}
		}
	}
	if active {
		out.State, out.Detail, out.Receipt = "active", "同一对象已有生效处置，无需重复执行。历史记录保留。", latest
		if latest != nil {
			scope := ActionRequest{Kind: "resolve_covered", ExistingActionID: latest.ID, LinkRelated: true, Reason: "确认已有防护覆盖的旧探测记录"}
			if p := a.previewCoveredLocked(scope); p.Allowed && len(p.RelatedAlerts) > 0 {
				out.Settle = &scope
			}
			out.Recovery, out.RecoveryLabel = a.recoveryLocked(*latest)
			if out.Recovery == nil {
				out.Detail += out.RecoveryLabel
				out.RecoveryLabel = ""
			}
		}
	} else if bound != nil || latest != nil {
		e := bound
		if e == nil {
			e = latest
		}
		out.Receipt = e
		switch e.Status {
		case "applied":
			out.State, out.Detail = "completed", "这项处置已有执行回执；限制可能已解除或到期。新的风险请重新核查后提出新建议。"
		case "failed":
			out.State, out.Detail = "failed", "上次执行失败，可重新预览；失败回执已保留。"
		default:
			out.State, out.Detail = "uncertain", "执行结果尚未确认，请先核对实际状态，不重复执行。"
		}
	}
	if r.Kind == "kill_process" && out.State == "completed" {
		out.Detail = "进程已结束，不可撤销；原 PID 可能被新进程复用，不再从旧建议执行。"
	}
	if out.State == "ready" && s.Status == "adopted" {
		out.State, out.Detail = "uncertain", "旧记录曾标记采纳，但缺少可匹配的执行回执。请先核对系统状态，不从旧建议重复执行。"
	}
	if sourceAction(r.Kind) {
		state := a.sourceProtectionLocked(r.Source, time.Now())
		out.Protection = &state
		if state.State == "unknown" {
			out.State, out.Detail = "uncertain", state.Detail
			out.Recovery = nil
			out.Settle = nil
		}
		if state.State == "active" && r.Kind == "block" {
			out.State, out.Detail = "active", state.Detail
			out.Recovery = state.Release
			out.Settle = state.Settle
		}
	}
	return out
}
func (a *Agent) withActionExecutions(c Conversation) Conversation {
	return a.withRepairExecutions(a.withOnlyActionExecutions(c))
}
func (a *Agent) withOnlyActionExecutions(c Conversation) Conversation {
	a.mu.Lock()
	for mi := range c.Messages {
		for si := range c.Messages[mi].Suggestions {
			s := &c.Messages[mi].Suggestions[si]
			s.Execution = a.suggestionExecutionLocked(c.ID, *s)
			if e := s.Execution; e != nil && e.State == "completed" && e.Receipt != nil && (e.Receipt.ConversationID != c.ID || e.Receipt.SuggestionID != s.ID) && e.Receipt.Time.Before(c.Messages[mi].Time) {
				// A new proposal after the previous action ended addresses new evidence.
				s.Execution = &SuggestionExecution{State: "ready", Detail: "此前处置已结束，本次新建议须重新预览确认", Protection: e.Protection}
			}
		}
	}
	a.mu.Unlock()
	return c
}

// Restore file contents and, when requested, start a new instance of the same
// services. This cannot undo package transactions, commands or process memory.
func fileRecoveryEligible(p RepairPlan) bool {
	return p.ContainerAction == nil && p.PackageAction == nil && p.RestoreBackupID == "" && len(p.Changes) > 0 && len(p.Commands) == 0
}

// Legacy receipts can settle covered observations without repeating execution.
func (a *Agent) previewCoveredLocked(r ActionRequest) ActionPreview {
	p := ActionPreview{Revision: a.revision, Kind: r.Kind, Scope: "关联处理已生效防护覆盖的旧探测记录", Ports: []uint16{}, Warnings: []string{"只归档本次预览列出的记录，不更改防火墙；漏洞、入侵迹象和新增证据仍需核验"}}
	if !r.LinkRelated {
		p.Reason = "需要预览关联范围"
		return p
	}
	for _, entry := range a.state.Actions {
		if entry.ID == r.ExistingActionID && entry.Status == "applied" {
			live := false
			switch entry.Kind {
			case "block":
				live = a.status.StorageOK && a.status.Network == "active" && a.manualReceiptCurrentLocked(entry, time.Now())
			case "restrict_port":
				reverse, _ := a.recoveryLocked(entry)
				live = reverse != nil
			case "stop_service":
				live = a.state.Sensors.Stopped[entry.Source].ActionID == entry.ID
			}
			if !live {
				p.Reason = "原防护已到期、解除或被替换，不能据此归档"
				return p
			}
			p.Source, p.AssetID, p.Port, p.Protocol, p.AllowedSources = entry.Source, entry.AssetID, entry.Port, entry.Protocol, entry.AllowedSources
			p.RelatedAlerts = a.relatedAlertsLocked(ActionRequest{Kind: entry.Kind, AssetID: entry.AssetID, LinkRelated: true}, p)
			// A receipt proves coverage of observations already present when the
			// rule was applied. Later probes (including changed/merged alerts) need
			// fresh review; they may indicate continued activity or a coverage gap.
			older := p.RelatedAlerts[:0]
			for _, candidate := range p.RelatedAlerts {
				for _, alert := range a.state.Alerts {
					if alert.ID == candidate.ID && !alert.Time.After(entry.Time) {
						older = append(older, candidate)
						break
					}
				}
			}
			p.RelatedAlerts = older
			p.Allowed = len(p.RelatedAlerts) > 0
			if !p.Allowed {
				p.Reason = "没有可以关联处理的旧探测记录"
			}
			return p
		}
	}
	p.Reason = "未找到可确认的原执行回执"
	return p
}

package hostagent

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"
)

type AlertReview struct {
	ActionID string    `json:"action_id,omitempty"`
	Status   string    `json:"status"`
	Reason   string    `json:"reason,omitempty"`
	Time     time.Time `json:"time"`
}

type ActionReceipt struct {
	ConversationID  string    `json:"conversation_id,omitempty"`
	SuggestionID    string    `json:"suggestion_id,omitempty"`
	RecoveryOf      string    `json:"recovery_of,omitempty"`
	RelatedAlertIDs []string  `json:"related_alert_ids,omitempty"`
	AssetID         string    `json:"asset_id,omitempty"`
	Path            string    `json:"path,omitempty"`
	PID             int       `json:"pid,omitempty"`
	Unit            string    `json:"unit,omitempty"`
	Port            uint16    `json:"port,omitempty"`
	Protocol        string    `json:"protocol,omitempty"`
	AllowedSources  []string  `json:"allowed_sources,omitempty"`
	RatePerSecond   int       `json:"rate_per_second,omitempty"`
	RestrictionID   string    `json:"restriction_id,omitempty"`
	ID              string    `json:"id"`
	Kind            string    `json:"kind"`
	Source          string    `json:"source,omitempty"`
	AlertID         string    `json:"alert_id,omitempty"`
	Reason          string    `json:"reason"`
	Status          string    `json:"status"`
	Detail          string    `json:"detail"`
	Time            time.Time `json:"time"`
	Expires         time.Time `json:"expires,omitempty"`
	Origin          string    `json:"origin"`
	Permanent       bool      `json:"permanent,omitempty"`
}

type ActionRequest struct {
	emergency          *emergencyCase // in-process only; cannot be supplied by a client
	autonomous         bool           // internal authorization path; never accepted from JSON
	autonomousJobID    string
	autonomousEventIDs []string // original native evidence, never accepted from JSON
	SourceStateHash    string   `json:"source_state_hash,omitempty"`
	ExistingActionID   string   `json:"existing_action_id,omitempty"`
	ConversationID     string   `json:"conversation_id,omitempty"`
	SuggestionID       string   `json:"suggestion_id,omitempty"`
	RecoveryOf         string   `json:"recovery_of,omitempty"`
	LinkRelated        bool     `json:"link_related,omitempty"`
	Port               uint16   `json:"port,omitempty"`
	Protocol           string   `json:"protocol,omitempty"`
	AssetID            string   `json:"asset_id,omitempty"`
	AllowedSources     []string `json:"allowed_sources,omitempty"`
	RatePerSecond      int      `json:"rate_per_second,omitempty"`
	RestrictionID      string   `json:"restriction_id,omitempty"`
	Unit               string   `json:"unit,omitempty"`
	// Path, PID and QuarantineID name the target of a remedy on the host itself.
	Path         string `json:"path,omitempty"`
	PID          int    `json:"pid,omitempty"`
	QuarantineID string `json:"quarantine_id,omitempty"`
	PreviewToken string `json:"preview_token,omitempty"`
	Kind         string `json:"kind"`
	Source       string `json:"source"`
	AlertID      string `json:"alert_id"`
	Reason       string `json:"reason"`
	TTL          int    `json:"ttl_seconds"`
	Confirmed    bool   `json:"confirmed"`
	Permanent    bool   `json:"permanent,omitempty"`
}

type ActionPreview struct {
	Outcome          string              `json:"outcome,omitempty"`
	Protection       *SourceProtection   `json:"source_protection,omitempty"`
	RelatedAlerts    []RelatedAlert      `json:"related_alerts,omitempty"`
	Port             uint16              `json:"port,omitempty"`
	Protocol         string              `json:"protocol,omitempty"`
	AssetID          string              `json:"asset_id,omitempty"`
	AllowedSources   []string            `json:"allowed_sources,omitempty"`
	RatePerSecond    int                 `json:"rate_per_second,omitempty"`
	ProtectedSources []string            `json:"protected_sources,omitempty"`
	RecentClients    []ClientObservation `json:"recent_clients,omitempty"`
	PreviewToken     string              `json:"preview_token,omitempty"`
	EvidenceHash     string              `json:"evidence_hash,omitempty"`
	Revision         uint64              `json:"revision"`
	Allowed          bool                `json:"allowed"`
	Reason           string              `json:"reason,omitempty"`
	Source           string              `json:"source"`
	Kind             string              `json:"kind"`
	Scope            string              `json:"scope"`
	Ports            []uint16            `json:"observed_ports"`
	TTL              int                 `json:"ttl_seconds"`
	Permanent        bool                `json:"permanent,omitempty"`
	Warnings         []string            `json:"warnings"`
	// Details are facts about the target shown above the warnings.
	Details []string `json:"details,omitempty"`
}

func cloneBlockHistory(input map[string]BlockHistory) map[string]BlockHistory {
	if input == nil {
		return nil
	}
	out := make(map[string]BlockHistory, len(input))
	for k, v := range input {
		out[k] = v
	}
	return out
}

func cloneBlocks(input map[string]time.Time) map[string]time.Time {
	out := make(map[string]time.Time, len(input))
	for key, value := range input {
		out[key] = value
	}
	return out
}
func cloneReviews(input map[string]AlertReview) map[string]AlertReview {
	out := make(map[string]AlertReview, len(input))
	for key, value := range input {
		out[key] = value
	}
	return out
}
func numberEvents(state *State) {
	if state.Reviews == nil {
		state.Reviews = map[string]AlertReview{}
	}
	applySuppressions(state, time.Now())
	trimAlerts(state)
	trimEvents(state)
	for _, event := range state.Events {
		if event.Sequence > state.EventSequence {
			state.EventSequence = event.Sequence
		}
	}
	for i := range state.Events {
		if state.Events[i].Sequence == 0 {
			state.EventSequence++
			state.Events[i].Sequence = state.EventSequence
		}
	}
	if state.Reviews == nil {
		state.Reviews = map[string]AlertReview{}
	}
	if len(state.Reviews) > maxHostAlerts {
		retained := make(map[string]bool, len(state.Alerts))
		for _, alert := range state.Alerts {
			retained[alert.ID] = true
		}
		for id := range state.Reviews {
			if !retained[id] {
				delete(state.Reviews, id)
			}
		}
	}
}
func permittedManualBlocks(c Config, blocks map[string]time.Time, now time.Time) map[string]time.Time {
	out := map[string]time.Time{}
	if !c.NetworkMonitor {
		return out
	}
	for source, expires := range blocks {
		ip, err := netip.ParseAddr(source)
		if err == nil && ip.Zone() == "" && !c.Protected(ip) && (expires.IsZero() || expires.After(now.Add(time.Second)) && !expires.After(now.Add(time.Hour))) {
			out[ip.Unmap().String()] = expires
		}
	}
	return out
}

// A missing map key is not a permanent block. Only a present zero expiry has
// this meaning, and only in the explicitly administrator-controlled map.
func manualBlocked(blocks map[string]time.Time, source string, now time.Time) bool {
	until, exists := blocks[source]
	return exists && (until.IsZero() || until.After(now))
}

func (a *Agent) previewActionLocked(request ActionRequest) (p ActionPreview) {
	defer func() { a.decorateActionPreviewLocked(request, &p) }()
	p = ActionPreview{Revision: a.revision, Kind: request.Kind, Source: request.Source, TTL: request.TTL, Scope: "本机所有入站连接", Ports: []uint16{}, Warnings: []string{}}
	p.Permanent = request.Permanent
	if request.autonomous && (autonomyNeedsOwner(request.Kind) || request.Permanent) {
		p.Reason = "此动作必须由管理员确认，自主路径不得撤销防护或创建永久限制"
		return p
	}
	if request.Permanent && request.Kind != "block" && request.Kind != "restrict_port" {
		p.Reason = "持久有效期只适用于来源封禁或端口来源限制"
		return p
	}
	if a.config.ForwardMonitor {
		p.Scope += "及启用的转发路径"
	}
	if a.status.Replay {
		p.Reason = "离线回放不执行操作"
		return p
	}
	if !a.status.StorageOK {
		p.Reason = "证据存储异常，暂停写操作"
		return p
	}
	if len(request.Reason) > 500 || len(request.AlertID) > 160 {
		p.Reason = "说明或告警标识过长"
		return p
	}
	if request.AlertID != "" {
		found := false
		for _, alert := range a.state.Alerts {
			if alert.ID == request.AlertID {
				found = true
				if p.Source == "" {
					p.Source = alert.Source
				}
				break
			}
		}
		if !found {
			p.Reason = "告警已不在保留记录中"
			return p
		}
	}
	if request.Kind == "false_positive" || request.Kind == "resolve" || request.Kind == "reopen" {
		if request.AlertID == "" {
			p.Reason = "需要指定告警"
			return p
		}
		p.Allowed = true
		p.Scope = "告警处理状态"
		p.Warnings = append(p.Warnings, "此操作保留原始证据，不自动解除已有封禁")
		return p
	}
	if isPortAction(request.Kind) {
		return a.previewPortLocked(request)
	}
	if request.Kind == "resolve_covered" {
		return a.previewCoveredLocked(request)
	}
	if isServiceAction(request.Kind) {
		preview, _ := a.previewServiceLocked(request)
		return preview
	}
	ip, err := netip.ParseAddr(p.Source)
	if err != nil || ip.Zone() != "" {
		p.Reason = "请输入有效的 IPv4 或 IPv6 地址"
		return p
	}
	p.Source = ip.Unmap().String()
	ports := map[uint16]bool{}
	for _, event := range a.state.Events {
		if event.Source == p.Source && event.Port > 0 && !ports[event.Port] {
			ports[event.Port] = true
			if len(p.Ports) < 32 {
				p.Ports = append(p.Ports, event.Port)
			}
		}
	}
	switch request.Kind {
	case "block":
		if a.config.Protected(ip) {
			p.Reason = "该来源属于管理白名单或本地保留范围"
			return p
		}
		policy := a.config.Clone()
		policy.Mode = "enforce"
		if policy.Validate() != nil {
			p.Reason = "请在「设置 → 防护模式」启用网络监测，并在「防护 → IP 白名单」添加实际管理来源"
			return p
		}
		if request.Permanent && request.TTL != 0 || !request.Permanent && (request.TTL < 30 || request.TTL > 3600) {
			p.Reason = "临时封禁须为 30～3600 秒"
			return p
		}
		manualUntil, manualExists := a.state.ManualBlocks[p.Source]
		if (a.state.Blocks[p.Source].After(time.Now()) || manualBlocked(a.state.ManualBlocks, p.Source, time.Now())) && (!request.Permanent || manualExists && manualUntil.IsZero()) {
			p.Reason = "该来源已有生效限制，无需重复封禁。请查看当前限制和可用操作。"
			p.Outcome = "already_active"
			return p
		}
		if len(permittedManualBlocks(a.config, a.state.ManualBlocks, time.Now())) >= 1024 {
			p.Reason = "人工封禁数量已达上限"
			return p
		}
		p.Warnings = append(p.Warnings, "同一出口 IP 后的其他用户也可能受影响", "这是管理员确认的手动操作，不会开启自动封禁")
		if request.Permanent {
			p.Warnings = append(p.Warnings, "永久封禁不会自动到期，重启后仍会恢复；可在防护页手动解除")
		}
	case "release":
		if !a.state.Blocks[p.Source].After(time.Now()) && !manualBlocked(a.state.ManualBlocks, p.Source, time.Now()) {
			p.Reason = "未找到该来源的有效封禁"
			return p
		}
		p.Warnings = append(p.Warnings, "仅撤销东皇钟的来源限制，其他防火墙规则继续有效")
	case "allowlist":
		if a.config.Protected(ip) {
			p.Reason = "该来源已经在受保护范围内"
			return p
		}
		if len(a.config.ManagementAllowlist) >= 64 {
			p.Reason = "管理白名单已达上限"
			return p
		}
		p.Scope = "该来源的单地址管理白名单"
		p.Warnings = append(p.Warnings, "会撤销该来源的东皇钟封禁，并阻止后续对它自动封禁")
	default:
		p.Reason = "不支持的操作"
		return p
	}
	p.Allowed = true
	return p
}

func (a *Agent) PreviewAction(request ActionRequest) ActionPreview {
	if err := a.validateSuggestionAction(request); err != nil {
		return ActionPreview{Kind: request.Kind, Reason: err.Error()}
	}
	if isRemedyAction(request.Kind) {
		preview, _ := a.previewRemedy(request)
		return preview
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	p := a.previewActionLocked(request)
	if p.Allowed && (isPortAction(request.Kind) || lifecycleTicketRequired(request)) {
		a.issuePortPreviewLocked(request, &p)
	}
	return p
}

func (a *Agent) PerformAction(ctx context.Context, request ActionRequest, expected uint64, runner CommandRunner) (ActionReceipt, error) {
	if err := a.validateSuggestionAction(request); err != nil {
		return ActionReceipt{}, err
	}
	if isPortAction(request.Kind) {
		return a.performPortAction(ctx, request, expected, runner)
	}
	if isServiceAction(request.Kind) {
		return a.performService(ctx, request, expected, "manual")
	}
	if isRemedyAction(request.Kind) {
		return a.performRemedy(ctx, request, expected)
	}
	a.processMu.Lock()
	defer a.processMu.Unlock()
	if err := ctx.Err(); err != nil {
		return ActionReceipt{}, err
	}
	if !request.Confirmed && !request.autonomous {
		return ActionReceipt{}, errors.New("需要先核对影响并确认操作")
	}
	a.mu.Lock()
	if expected == 0 || expected != a.revision {
		if request.SourceStateHash != "" || sourceAction(request.Kind) && request.PreviewToken != "" {
			err := a.sourceConflictLocked(request, "配置或当前限制已变化，请重新核对影响。")
			a.mu.Unlock()
			return ActionReceipt{}, err
		}
		a.mu.Unlock()
		return ActionReceipt{}, ErrHostConfigConflict
	}
	preview := a.previewActionLocked(request)
	if !preview.Allowed {
		a.mu.Unlock()
		if preview.Protection != nil {
			return ActionReceipt{}, &actionStateError{preview}
		}
		return ActionReceipt{}, errors.New(preview.Reason)
	}
	if request.autonomous && request.Kind == "block" {
		if _, err := a.freshSourceEvidenceLocked(request.Source, request.autonomousEventIDs, time.Now()); err != nil {
			a.mu.Unlock()
			return ActionReceipt{}, err
		}
	}
	if err := a.consumeLifecycleTicketLocked(request, preview); err != nil {
		a.mu.Unlock()
		if preview.Protection != nil {
			preview.Allowed = false
			preview.Outcome = "changed"
			preview.Reason = err.Error()
			return ActionReceipt{}, &actionStateError{preview}
		}
		return ActionReceipt{}, err
	}
	if a.revision == ^uint64(0) {
		a.mu.Unlock()
		return ActionReceipt{}, errors.New("配置版本超限")
	}
	before := a.stateCopyLocked(a.effectiveCursorLocked())
	config := a.config.Clone()
	a.mu.Unlock()
	bytes := make([]byte, 16)
	if _, err := rand.Read(bytes); err != nil {
		return ActionReceipt{}, err
	}
	entry := ActionReceipt{ID: hex.EncodeToString(bytes), Kind: request.Kind, Source: preview.Source, AlertID: request.AlertID, Reason: strings.TrimSpace(request.Reason), Status: "pending", Detail: "管理员已确认，等待执行", Time: time.Now().UTC(), Origin: "manual"}
	if request.autonomous {
		entry.ID, entry.Origin, entry.Detail = request.autonomousJobID, "autonomous", "整机授权与实时证据已核对，等待执行"
	}
	bindActionReceipt(&entry, request)
	if entry.Reason == "" {
		entry.Reason = "管理员人工确认"
	}
	entry.Permanent = request.Permanent
	if request.Kind == "block" && !request.Permanent {
		entry.Expires = time.Now().Add(time.Duration(request.TTL) * time.Second).UTC()
	}
	pending := before
	pending.Actions = append(pending.Actions, entry)
	if len(pending.Actions) > 500 {
		pending.Actions = pending.Actions[len(pending.Actions)-500:]
	}
	if err := a.commitEvidenceFor(saveActionIntent, pending, time.Now()); err != nil {
		return entry, err
	}
	if runner == nil {
		runner = NFTRunner{Path: "/usr/sbin/nft"}
	}
	var operationErr error
	var updatedAuto, updatedManual map[string]time.Time
	var appliedFirewall *Firewall
	if request.Kind == "allowlist" {
		ip, _ := netip.ParseAddr(preview.Source)
		bits := 128
		if ip.Is4() {
			bits = 32
		}
		config.ManagementAllowlist = append(config.ManagementAllowlist, netip.PrefixFrom(ip, bits).String())
		operationErr = a.updateConfigLocked(ctx, config, expected, runner, false)
	} else if request.Kind == "block" || request.Kind == "release" {
		updatedAuto = permittedBlocks(config, before.Blocks, time.Now())
		updatedManual = permittedManualBlocks(config, before.ManualBlocks, time.Now())
		if request.Kind == "block" {
			updatedManual[preview.Source] = entry.Expires
			if request.Permanent {
				delete(updatedAuto, preview.Source)
			}
		} else {
			delete(updatedAuto, preview.Source)
			delete(updatedManual, preview.Source)
		}
		firewall := &Firewall{Config: config, Runner: runner, ManualBlocks: updatedManual, PortRestrictions: permittedPortRestrictions(config, before.PortRestrictions, time.Now())}
		var rules string
		rules, operationErr = firewall.Prepare(ctx, updatedAuto)
		if operationErr == nil {
			if applyErr := firewall.Apply(ctx, rules); applyErr != nil {
				recovery, cancel := context.WithTimeout(context.Background(), 20*time.Second)
				old := &Firewall{Config: config, Runner: runner, ManualBlocks: permittedManualBlocks(config, before.ManualBlocks, time.Now()), PortRestrictions: permittedPortRestrictions(config, before.PortRestrictions, time.Now())}
				oldRules, restoreErr := old.Prepare(recovery, permittedBlocks(config, before.Blocks, time.Now()))
				if restoreErr == nil {
					restoreErr = old.Apply(recovery, oldRules)
				}
				cancel()
				if restoreErr != nil {
					a.mu.Lock()
					a.firewall = nil
					a.status.Network = "error"
					a.status.NetworkDetail = "人工操作回滚未能确认，暂停新处置"
					a.touchReadModelLocked()
					a.mu.Unlock()
					operationErr = configOperation("操作失败且回滚未确认，请核对网络状态", errors.Join(applyErr, restoreErr), true)
				} else {
					operationErr = configOperation("操作未生效，已恢复原有规则", applyErr, false)
				}
			} else {
				appliedFirewall = firewall
			}
		}
	}
	a.mu.Lock()
	if a.revision == expected {
		a.revision++
		a.touchReadModelLocked()
	}
	state := a.stateCopyLocked(a.effectiveCursorLocked())
	if operationErr == nil {
		entry.Status = "applied"
		entry.Detail = "操作已执行并记录"
		if request.Kind == "block" {
			entry.Detail += sharedSourceWarning
		}
		if appliedFirewall != nil {
			state.Blocks = updatedAuto
			state.ManualBlocks = updatedManual
			a.setNetworkLocked(appliedFirewall)
			releaseWithdrawnAlerts(&state, updatedAuto, time.Now())
		}
		if request.Kind == "false_positive" || request.Kind == "resolve" || request.Kind == "reopen" {
			status := map[string]string{"false_positive": "false_positive", "resolve": "resolved", "reopen": "open"}[request.Kind]
			ids := []string{request.AlertID}
			if request.Kind != "reopen" {
				ids = operationalReviewIDs(&state, ids)
			}
			for _, id := range ids {
				state.Reviews[id] = AlertReview{Status: status, Reason: entry.Reason, Time: time.Now().UTC()}
			}
			if len(ids) > 1 {
				entry.RelatedAlertIDs = append(entry.RelatedAlertIDs, ids[1:]...)
			}
			if request.Kind == "false_positive" {
				// An automatic permanent ban must not outlive the owner's call.
				// Withdrawing it in the state alone would leave the kernel rule
				// in place, so the batch is rebuilt before the state is saved.
				before := state
				withdrawFalsePositiveBan(&state, state.Reviews, time.Now().UTC())
				if len(state.ManualBlocks) != len(before.ManualBlocks) {
					fw := &Firewall{Config: config, Runner: runner, ManualBlocks: state.ManualBlocks, PortRestrictions: permittedPortRestrictions(config, state.PortRestrictions, time.Now())}
					var releaseErr error
					var rules string
					if rules, releaseErr = fw.Prepare(ctx, state.Blocks); releaseErr == nil {
						releaseErr = fw.Apply(ctx, rules)
					}
					if releaseErr != nil {
						state.ManualBlocks = before.ManualBlocks
						entry.Status, entry.Detail = "uncertain", "误报已记下，但撤销自动永久封禁的内核规则未确认："+releaseErr.Error()
					} else {
						a.setNetworkLocked(fw)
						entry.Detail = "操作已执行并记录；该来源的自动永久封禁已撤销"
					}
				}
			}
		}
	} else {
		entry.Status = "failed"
		entry.Detail = "操作未完成，请查看执行错误"
		var op *ConfigOperationError
		if errors.As(operationErr, &op) && op.Applied {
			entry.Status = "uncertain"
			entry.Detail = op.Message
		}
	}
	settleRelated(&state, &entry, preview.RelatedAlerts)
	for i := range state.Actions {
		if state.Actions[i].ID == entry.ID {
			state.Actions[i] = entry
			break
		}
	}
	a.mu.Unlock()
	if err := a.commitEvidenceFor(saveActionReceipt, state, time.Now()); err != nil {
		return entry, configOperation("操作已尝试，但执行回执写入失败；请核对实际状态", err, operationErr == nil)
	}
	if operationErr != nil {
		return entry, fmt.Errorf("处置失败: %w", operationErr)
	}
	return entry, nil
}

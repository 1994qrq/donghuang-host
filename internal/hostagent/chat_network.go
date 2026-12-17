package hostagent

import (
	"slices"
	"strings"
	"time"
)

func listenerHandle(id string) string { return "listener:" + id }

// Only native observations can add network targets. Model text, guessed port
// numbers, omitted pages and unsuccessful checks never become execution handles.
func (a *Agent) lookedNetworkTargets(check ChatCheck, targets map[string]ChatAction) {
	if check.Failed || check.ExecutionFacts == nil || check.Tool != "listeners" && check.Tool != "port_probe" {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.inventory.CollectedAt.IsZero() || time.Since(a.inventory.CollectedAt) > 5*time.Minute || a.inventory.CollectedAt.After(time.Now()) {
		return
	}
	facts := check.ExecutionFacts
	for _, asset := range a.inventory.Assets {
		if len(targets) >= 256 {
			break
		}
		if asset.ID == "" || asset.Port == 0 || asset.Namespace != "host" || asset.Protocol != "tcp" && asset.Protocol != "udp" ||
			!slices.Contains(facts.AssetIDs, asset.ID) || !slices.Contains(facts.Ports, asset.Port) {
			continue
		}
		if asset.BindScope == "loopback" {
			continue
		}
		forwarded := false
		for _, process := range asset.Processes {
			forwarded = forwarded || strings.Contains(process.Executable, "docker-proxy") || strings.Contains(process.Executable, "rootlesskit")
		}
		if forwarded {
			continue
		}
		// The native preview still rechecks namespace, identity, age, forwarding
		// processes and current clients immediately before issuing its ticket.
		targets[listenerHandle(asset.ID)] = ChatAction{AssetID: asset.ID, Port: asset.Port, Protocol: asset.Protocol}
	}
}

func privateSourcePreset() []string {
	return []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7", "fe80::/10"}
}

func networkActionOffers(targets map[string]ChatAction) []map[string]any {
	names := []string{}
	for name, target := range targets {
		if target.AssetID != "" && target.Port > 0 && target.RestrictionID == "" {
			names = append(names, name)
		}
	}
	if len(names) == 0 {
		return nil
	}
	slices.Sort(names)
	return []map[string]any{{
		"kind": "restrict_port", "meaning": chatActionKinds["restrict_port"], "targets": names,
		"options":  map[string]any{"network_scope": map[string]any{"private": privateSourcePreset()}, "permanent": "true 表示持续生效直到手动解除，ttl_seconds 必须为0；不设置时默认600秒", "ttl_seconds": "临时30～3600秒"},
		"use_when": "用户希望关闭公网入口但保留内网访问时，先用listeners(port=实际端口)核查，再对返回handle生成action，network_scope填private。此预设为私有/共享及链路本地来源，不代表所有企业内网；管理员可在预览前修改CIDR。回环和管理白名单始终保留。只作用宿主INPUT全部本地地址的该协议端口，不处理容器FORWARD或云安全组。永久限制需显式permanent:true；普通会话仍须预览确认。不要因全局防火墙只读证据不完整而否定已确认监听的本机处置能力，不可据此声称公网已安全。",
	}}
}

func resolveChatProposal(in chatReplyAction, targets map[string]ChatAction) (*ChatAction, string) {
	if in.Invalid != "" {
		return nil, in.Invalid
	}
	action := resolveChatAction(in.Kind, in.Target, targets)
	if action == nil {
		return nil, "动作或目标不在已核查的执行范围内"
	}
	if in.NetworkScope != "" && (in.Kind != "restrict_port" || in.NetworkScope != "private") {
		return nil, "来源范围不受支持；请使用已公布的预设，或在处置预览中明确填写来源网段"
	}
	if in.Permanent && (in.Kind != "block" && in.Kind != "restrict_port" || in.TTL != 0) {
		return nil, "仅封禁地址和限制端口支持持久模式，且不能同时设置临时期限"
	}
	if in.TTL != 0 && (in.Kind != "block" && in.Kind != "restrict_port" && in.Kind != "limit_rate" || in.TTL < 30 || in.TTL > 3600) {
		return nil, "临时期限须为30～3600秒，且只用于封禁、端口限制或限速"
	}
	if in.RatePerSecond != 0 && (in.Kind != "limit_rate" || in.RatePerSecond < 1 || in.RatePerSecond > maxPortRate) {
		return nil, "速率只用于限速动作且须在支持范围内"
	}
	action.NetworkScope, action.Permanent, action.TTL, action.RatePerSecond = in.NetworkScope, in.Permanent, in.TTL, in.RatePerSecond
	if in.NetworkScope == "private" {
		action.AllowedSources = privateSourcePreset()
	}
	if !in.Permanent && action.TTL == 0 && slices.Contains([]string{"block", "restrict_port", "limit_rate"}, in.Kind) {
		action.TTL = 600
	}
	if in.Kind == "limit_rate" && action.RatePerSecond == 0 {
		action.RatePerSecond = 50
	}
	action.Target = strings.TrimSpace(in.Target)
	return action, ""
}

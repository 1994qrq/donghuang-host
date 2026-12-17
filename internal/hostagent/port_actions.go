package hostagent

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"donghuang/internal/inventory"
)

type PortRestriction struct {
	ID             string    `json:"id"`
	AssetID        string    `json:"asset_id"`
	Protocol       string    `json:"protocol"`
	Port           uint16    `json:"port"`
	AllowedSources []string  `json:"allowed_sources"`
	Created        time.Time `json:"created_at"`
	Expires        time.Time `json:"expires"`
	Permanent      bool      `json:"permanent,omitempty"`
	// Mode is "allow_sources" (default: only AllowedSources reach the port) or
	// "rate_limit" (every source may connect, but new connections per source
	// are capped; AllowedSources are then exempt from the cap).
	Mode          string `json:"mode,omitempty"`
	RatePerSecond int    `json:"rate_per_second,omitempty"`
}

const (
	portModeAllow = "allow_sources"
	portModeRate  = "rate_limit"
	maxPortRate   = 1000
)

// isPortAction reports whether the action kind is handled by the port-policy
// executor (source allow-list, per-source rate limit and their rollback).
func isPortAction(kind string) bool {
	return kind == "restrict_port" || kind == "limit_rate" || kind == "release_port"
}

type portPreviewTicket struct {
	Digest  string
	Expires time.Time
}

func validPolicyID(id string) bool {
	if len(id) != 32 {
		return false
	}
	_, err := hex.DecodeString(id)
	return err == nil && id == strings.ToLower(id)
}
func canonicalSources(raw []string) ([]string, error) {
	if len(raw) > 32 {
		return nil, errors.New("最多允许 32 个来源网段")
	}
	out := []string{}
	for _, value := range raw {
		value = strings.TrimSpace(value)
		if !strings.Contains(value, "/") {
			ip, err := netip.ParseAddr(value)
			if err != nil {
				return nil, errors.New("允许来源须为 IP 或 CIDR")
			}
			bits := 128
			if ip.Is4() {
				bits = 32
			}
			value = netip.PrefixFrom(ip, bits).String()
		}
		p, err := netip.ParsePrefix(value)
		if err != nil || p.Bits() == 0 || p != p.Masked() || p.Addr().Is4In6() {
			return nil, errors.New("允许来源须为规范 CIDR，不能允许整个互联网")
		}
		out = appendString(out, p.String())
	}
	sort.Strings(out)
	return out, nil
}
func clonePortRestrictions(input map[string]PortRestriction) map[string]PortRestriction {
	out := map[string]PortRestriction{}
	for k, v := range input {
		v.AllowedSources = append([]string{}, v.AllowedSources...)
		out[k] = v
	}
	return out
}

// Old records with a zero expiry are invalid. Only an explicit permanent
// source-allow policy is durable until release; rate limits remain finite.
func portRestrictionActive(p PortRestriction, now time.Time) bool {
	if p.Permanent {
		return p.Expires.IsZero() && (p.Mode == "" || p.Mode == portModeAllow) && p.RatePerSecond == 0
	}
	return p.Expires.After(now) && !p.Expires.After(now.Add(time.Hour))
}

func hasPermanentPortRestriction(policies map[string]PortRestriction) bool {
	for _, p := range policies {
		if p.Permanent && portRestrictionActive(p, time.Now()) {
			return true
		}
	}
	return false
}
func permittedPortRestrictions(c Config, input map[string]PortRestriction, now time.Time) map[string]PortRestriction {
	out := map[string]PortRestriction{}
	policy := c.Clone()
	policy.Mode = "enforce"
	if !c.NetworkMonitor || policy.Validate() != nil {
		return out
	}
	keys := []string{}
	for k := range input {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	used := map[string]bool{}
	for _, id := range keys {
		p := input[id]
		scope := p.Protocol + ":" + strconv.Itoa(int(p.Port))
		allowed, err := canonicalSources(p.AllowedSources)
		modeOK := p.Mode == "" && p.RatePerSecond == 0 || p.Mode == portModeAllow && p.RatePerSecond == 0 || p.Mode == portModeRate && p.RatePerSecond >= 1 && p.RatePerSecond <= maxPortRate
		if !modeOK || len(out) >= 16 || !validPolicyID(id) || p.ID != id || p.Port == 0 || p.Protocol != "tcp" && p.Protocol != "udp" || err != nil || !portRestrictionActive(p, now) || used[scope] {
			continue
		}
		p.AllowedSources = allowed
		out[id] = p
		used[scope] = true
	}
	return out
}
func portSetLine(p PortRestriction, now time.Time) string {
	if p.Permanent && portRestrictionActive(p, now) {
		return fmt.Sprintf(" set pr_%s { type inet_service; elements = { %d }; }\n", p.ID, p.Port)
	}
	remaining := p.Expires.Sub(now).Milliseconds()
	elements := ""
	if remaining > 0 {
		elements = fmt.Sprintf("%d timeout %dms", p.Port, remaining)
	}
	return fmt.Sprintf(" set pr_%s { type inet_service; flags timeout; elements = { %s }; }\n", p.ID, elements)
}

// managementLoss names the first management entry this edit removes that an
// active port restriction does not otherwise admit, so the refusal can point
// at one address and one port instead of blocking every edit. An address that
// is already inside the restriction's allowed sources loses nothing and may be
// removed while the restriction stays in place.
func managementLoss(active map[string]PortRestriction, before, after []string) (entry string, port int, protocol string) {
	covers := func(addr netip.Addr, list []string) bool {
		for _, raw := range list {
			if p, err := netip.ParsePrefix(raw); err == nil && p.Contains(addr) {
				return true
			}
		}
		return false
	}
	for _, old := range before {
		p, err := netip.ParsePrefix(old)
		if err != nil || covers(p.Addr(), after) {
			continue
		}
		// Deterministic order: a map is not, and the message must not change
		// between two identical attempts.
		ids := make([]string, 0, len(active))
		for id := range active {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		for _, id := range ids {
			r := active[id]
			if !covers(p.Addr(), r.AllowedSources) {
				return old, int(r.Port), r.Protocol
			}
		}
	}
	return "", 0, ""
}

func managementRetained(before, after []string) bool {
	for _, old := range before {
		p, err := netip.ParsePrefix(old)
		if err != nil {
			return false
		}
		covered := false
		for _, raw := range after {
			v, e := netip.ParsePrefix(raw)
			covered = covered || e == nil && v.Bits() <= p.Bits() && v.Contains(p.Addr())
		}
		if !covered {
			return false
		}
	}
	return true
}
func (a *Agent) previewPortLocked(r ActionRequest) ActionPreview {
	p := ActionPreview{Revision: a.revision, Kind: r.Kind, TTL: r.TTL, Permanent: r.Permanent, RatePerSecond: r.RatePerSecond, Port: r.Port, Protocol: r.Protocol, AssetID: r.AssetID, Scope: "本机 INPUT 指定协议与端口的全部地址（IPv4 / IPv6），不修改 FORWARD / Docker 转发", Ports: []uint16{}, Warnings: []string{}, ProtectedSources: append([]string{}, a.config.ManagementAllowlist...)}
	if a.status.Replay || !a.status.StorageOK || !a.config.NetworkMonitor || a.status.Network != "active" {
		p.Reason = "需要健康的存储与已启用的主机网络执行器"
		return p
	}
	policy := a.config.Clone()
	policy.Mode = "enforce"
	if policy.Validate() != nil {
		p.Reason = "请先配置真实的管理来源白名单"
		return p
	}
	active := permittedPortRestrictions(a.config, a.state.PortRestrictions, time.Now())
	if r.Kind == "release_port" {
		v, ok := active[r.RestrictionID]
		if !ok {
			p.Reason = "该端口限制不存在或已到期"
			return p
		}
		p.Port, p.Protocol, p.AssetID, p.AllowedSources, p.RatePerSecond = v.Port, v.Protocol, v.AssetID, v.AllowedSources, v.RatePerSecond
		p.Permanent = v.Permanent
		b, _ := json.Marshal(v)
		p.EvidenceHash = sensorID(string(b))
		p.Allowed = true
		p.Warnings = append(p.Warnings, "仅撤销指定的东皇钟端口来源限制，其他防火墙规则保持有效")
		return p
	}
	if len(active) >= 16 {
		p.Reason = "最多同时限制 16 个端口"
		return p
	}
	if r.Permanent && (r.Kind != "restrict_port" || r.TTL != 0) || !r.Permanent && (r.TTL < 30 || r.TTL > 3600) {
		p.Reason = "临时期限须为 30～3600 秒；只有端口来源限制支持显式持久模式，且期限须为零"
		return p
	}
	if r.Kind == "limit_rate" && (r.RatePerSecond < 1 || r.RatePerSecond > maxPortRate) {
		p.Reason = "每个来源的新连接速率须为 1～1000 次/秒"
		return p
	}
	if r.Kind != "limit_rate" && r.RatePerSecond != 0 {
		p.Reason = "只有限速策略可以设置速率"
		return p
	}
	allowed, err := canonicalSources(r.AllowedSources)
	if err != nil {
		p.Reason = err.Error()
		return p
	}
	p.AllowedSources = allowed
	if time.Since(a.inventory.CollectedAt) > 5*time.Minute {
		p.Reason = "监听资产证据已过期，请等待重新采集"
		return p
	}
	found := false
	for _, asset := range a.inventory.Assets {
		if asset.ID != r.AssetID {
			continue
		}
		if asset.Namespace != "host" || asset.Protocol != "tcp" && asset.Protocol != "udp" || asset.Port == 0 {
			p.Reason = "仅支持主机网络命名空间中的 TCP/UDP 监听"
			return p
		}
		if asset.BindScope == "loopback" {
			p.Reason = "回环连接必须保留，请选择对外监听的服务入口"
			return p
		}
		for _, pr := range asset.Processes {
			if strings.Contains(pr.Executable, "docker-proxy") || strings.Contains(pr.Executable, "rootlesskit") {
				p.Reason = "容器转发入口不在本动作范围内"
				return p
			}
		}
		p.Port, p.Protocol = asset.Port, asset.Protocol
		p.EvidenceHash = inventory.EvidenceHash(asset)
		found = true
		break
	}
	if !found {
		p.Reason = "目标监听资产已变化或不存在"
		return p
	}
	if r.Port != 0 && r.Port != p.Port || r.Protocol != "" && r.Protocol != p.Protocol {
		p.Reason = "协议/端口与选定资产不一致"
		return p
	}
	for _, v := range active {
		if v.Port == p.Port && v.Protocol == p.Protocol {
			p.Reason = "该协议与端口已有生效限制，请先回滚"
			return p
		}
	}
	for _, client := range a.state.Sensors.Clients {
		if client.Port == p.Port && time.Since(client.LastSeen) < 30*time.Minute && len(p.RecentClients) < 64 {
			p.RecentClients = append(p.RecentClients, client)
		}
	}
	clients := map[string]ClientObservation{}
	for _, client := range p.RecentClients {
		clients[client.Source] = client
	}
	for _, client := range currentPortClients(a.sensorRoot, p.Protocol, p.Port) {
		v := clients[client.Source]
		v.Source, v.Port = client.Source, client.Port
		v.Connections += client.Connections
		v.LastSeen = time.Now().UTC()
		clients[client.Source] = v
	}
	p.RecentClients = nil
	for _, client := range clients {
		ip, e := netip.ParseAddr(client.Source)
		if e != nil {
			continue
		}
		// Port policies preserve loopback and explicit management prefixes;
		// IP-block protection of other reserved ranges is not a port exemption.
		client.Protected = ip.IsLoopback()
		for _, raw := range a.config.ManagementAllowlist {
			prefix, e := netip.ParsePrefix(raw)
			client.Protected = client.Protected || e == nil && prefix.Contains(ip)
		}
		client.Allowed = client.Protected
		for _, raw := range allowed {
			prefix, _ := netip.ParsePrefix(raw)
			client.Allowed = client.Allowed || prefix.Contains(ip)
		}
		p.RecentClients = append(p.RecentClients, client)
	}
	sort.Slice(p.RecentClients, func(i, j int) bool { return p.RecentClients[i].LastSeen.After(p.RecentClients[j].LastSeen) })
	if len(p.RecentClients) > 64 {
		p.RecentClients = p.RecentClients[:64]
	}
	p.Ports = []uint16{p.Port}
	p.Allowed = true
	if r.Kind == "limit_rate" {
		p.Warnings = append(p.Warnings, fmt.Sprintf("每个来源地址对该端口的新连接超过 %d 次/秒（允许短时突发）将被丢弃", r.RatePerSecond), "只限制新建连接的速率：不限制已建立连接的流量，也不能抵御来自大量不同地址的分布式攻击", "共享出口（NAT）后的多个用户共用一个来源地址，可能被一并限速", "管理白名单、回环和你添加的豁免来源不受限速；此手动操作不会开启自动封禁", "到期由内核自动恢复，即使代理停止也不会永久限速")
		if len(allowed) == 0 {
			p.Warnings = append(p.Warnings, "未添加豁免来源：除管理白名单和回环外，所有来源都受限速")
		}
		return p
	}
	p.Warnings = append(p.Warnings, "将中断不在允许名单内的现有连接，并影响同端口后来启动的服务", "管理白名单与回环连接始终保留；此手动操作不会开启自动封禁", "最近来源是采集到的访问记录，不能据此自动认定合法；未观测来源也可能受影响")
	if r.Permanent {
		p.Warnings = append(p.Warnings, "持久来源限制不会自动到期，直到明确解除；代理重启会恢复已保存的策略，不保证整机启动到代理恢复前没有窗口")
	} else {
		p.Warnings = append(p.Warnings, "到期由内核自动恢复，即使代理停止也不会永久封锁端口")
	}
	if len(allowed) == 0 {
		p.Warnings = append(p.Warnings, "未添加额外允许来源：届时仅保留管理白名单和回环连接")
	}
	return p
}

func socketEndpoint(raw string) (netip.Addr, uint16, bool) {
	host, port, ok := strings.Cut(raw, ":")
	if !ok || (len(host) != 8 && len(host) != 32) {
		return netip.Addr{}, 0, false
	}
	b := make([]byte, len(host)/2)
	for i := 0; i < len(host); i += 8 {
		v, e := strconv.ParseUint(host[i:i+8], 16, 32)
		if e != nil {
			return netip.Addr{}, 0, false
		}
		binary.NativeEndian.PutUint32(b[i/2:i/2+4], uint32(v))
	}
	ip, ok := netip.AddrFromSlice(b)
	p, e := strconv.ParseUint(port, 16, 16)
	return ip.Unmap(), uint16(p), ok && e == nil
}
func currentPortClients(root, protocol string, port uint16) []ClientObservation {
	out := []ClientObservation{}
	for _, suffix := range []string{"", "6"} {
		b, e := sensorRead(root, "/proc/net/"+protocol+suffix, 4<<20)
		if e != nil {
			continue
		}
		for _, line := range strings.Split(string(b), "\n") {
			f := strings.Fields(line)
			if len(f) < 4 || f[3] != "01" {
				continue
			}
			_, local, ok := socketEndpoint(f[1])
			peer, remote, peerOK := socketEndpoint(f[2])
			if ok && peerOK && local == port && remote > 0 && !peer.IsUnspecified() {
				out = append(out, ClientObservation{Source: peer.String(), Port: port, Connections: 1})
				if len(out) >= 256 {
					return out
				}
			}
		}
	}
	return out
}
func portDigest(r ActionRequest, p ActionPreview) string {
	r.Confirmed = false
	r.PreviewToken = ""
	r.AllowedSources, _ = canonicalSources(r.AllowedSources)
	b, _ := json.Marshal(r)
	return sensorID(string(b), strconv.FormatUint(p.Revision, 10), p.EvidenceHash)
}
func (a *Agent) issuePortPreviewLocked(r ActionRequest, p *ActionPreview) {
	if a.portPreviews == nil {
		a.portPreviews = map[string]portPreviewTicket{}
	}
	now := time.Now()
	for k, v := range a.portPreviews {
		if !v.Expires.After(now) {
			delete(a.portPreviews, k)
		}
	}
	if len(a.portPreviews) >= 128 {
		p.Allowed = false
		p.Reason = "待确认预览过多，请稍后重试"
		return
	}
	var b [24]byte
	if _, err := rand.Read(b[:]); err != nil {
		p.Allowed = false
		p.Reason = "无法生成确认凭证"
		return
	}
	p.PreviewToken = hex.EncodeToString(b[:])
	a.portPreviews[p.PreviewToken] = portPreviewTicket{Digest: portDigest(r, *p), Expires: now.Add(2 * time.Minute)}
}
func (a *Agent) performPortAction(ctx context.Context, r ActionRequest, expected uint64, runner CommandRunner) (ActionReceipt, error) {
	a.processMu.Lock()
	defer a.processMu.Unlock()
	if err := ctx.Err(); err != nil {
		return ActionReceipt{}, err
	}
	if !r.Confirmed && !r.autonomous {
		return ActionReceipt{}, errors.New("必须先预览影响并由管理员确认")
	}
	a.mu.Lock()
	if expected == 0 || expected != a.revision {
		a.mu.Unlock()
		return ActionReceipt{}, ErrHostConfigConflict
	}
	p := a.previewActionLocked(r)
	ticket, ok := a.portPreviews[r.PreviewToken]
	if !p.Allowed || !ok || !ticket.Expires.After(time.Now()) || ticket.Digest != portDigest(r, p) {
		a.mu.Unlock()
		return ActionReceipt{}, errors.New("预览已失效或请求发生变化，请重新核对影响")
	}
	delete(a.portPreviews, r.PreviewToken)
	before := a.stateCopyLocked(a.effectiveCursorLocked())
	config := a.config.Clone()
	a.mu.Unlock()
	var bytes [16]byte
	if _, err := rand.Read(bytes[:]); err != nil {
		return ActionReceipt{}, err
	}
	id := hex.EncodeToString(bytes[:])
	if r.autonomous {
		id = r.autonomousJobID
	}
	now := time.Now().UTC()
	entry := ActionReceipt{ID: id, Kind: r.Kind, AlertID: r.AlertID, Reason: r.Reason, Status: "pending", Detail: "管理员已确认，等待内核执行", Time: now, Origin: "manual", Port: p.Port, Protocol: p.Protocol, AllowedSources: p.AllowedSources, RestrictionID: r.RestrictionID, Permanent: r.Permanent}
	if r.autonomous {
		entry.Origin, entry.Detail = "autonomous", "整机授权与实时证据已核对，等待内核执行"
	}
	bindActionReceipt(&entry, r)
	entry.AssetID = p.AssetID
	next := permittedPortRestrictions(config, before.PortRestrictions, now)
	if r.Kind != "release_port" {
		entry.RestrictionID = id
		if !r.Permanent {
			entry.Expires = now.Add(time.Duration(r.TTL) * time.Second)
		}
		policy := PortRestriction{ID: id, AssetID: p.AssetID, Protocol: p.Protocol, Port: p.Port, AllowedSources: p.AllowedSources, Created: now, Expires: entry.Expires, Permanent: entry.Permanent, Mode: portModeAllow}
		if r.Kind == "limit_rate" {
			policy.Mode, policy.RatePerSecond = portModeRate, r.RatePerSecond
			entry.RatePerSecond = r.RatePerSecond
		}
		next[id] = policy
	} else {
		delete(next, r.RestrictionID)
	}
	pending := before
	pending.Actions = append(pending.Actions, entry)
	if len(pending.Actions) > 500 {
		pending.Actions = pending.Actions[len(pending.Actions)-500:]
	}
	if err := a.commitEvidenceFor(saveActionIntent, pending, now); err != nil {
		return entry, err
	}
	if runner == nil {
		runner = NFTRunner{Path: "/usr/sbin/nft"}
	}
	f := &Firewall{Config: config, Runner: runner, ManualBlocks: permittedManualBlocks(config, before.ManualBlocks, time.Now()), PortRestrictions: next}
	rules, operationErr := f.Prepare(ctx, permittedBlocks(config, before.Blocks, time.Now()))
	uncertain := false
	if operationErr == nil {
		operationErr = f.Apply(ctx, rules)
		if operationErr != nil {
			recovery, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			old := &Firewall{Config: config, Runner: runner, ManualBlocks: permittedManualBlocks(config, before.ManualBlocks, time.Now()), PortRestrictions: permittedPortRestrictions(config, before.PortRestrictions, time.Now())}
			oldRules, err := old.Prepare(recovery, permittedBlocks(config, before.Blocks, time.Now()))
			if err == nil {
				err = old.Apply(recovery, oldRules)
			}
			cancel()
			uncertain = err != nil
			if err != nil {
				operationErr = errors.Join(operationErr, err)
			}
		}
	}
	a.mu.Lock()
	a.revision++
	a.touchReadModelLocked()
	state := a.stateCopyLocked(a.effectiveCursorLocked())
	if operationErr == nil {
		entry.Status = "applied"
		entry.Detail = "内核已接受端口来源策略；期限届满后自动恢复"
		if entry.Permanent {
			entry.Detail = "内核已接受持久端口来源策略；不会自动到期，直到明确解除"
		}
		if r.Kind == "release_port" {
			entry.Detail = "内核已解除指定端口限制；其他策略保持有效"
		}
		if r.Kind == "limit_rate" {
			entry.Detail = "内核已接受按来源限速策略；期限届满后自动恢复"
		}
		state.PortRestrictions = next
		a.setNetworkLocked(f)
	} else {
		entry.Status = "failed"
		entry.Detail = "端口策略未完成，原规则已恢复"
		if uncertain {
			entry.Status = "uncertain"
			entry.Detail = "执行或回滚未确认，请检查内核；新限制最迟到期自动失效"
			if hasPermanentPortRestriction(before.PortRestrictions) || hasPermanentPortRestriction(next) {
				entry.Detail = "执行或回滚未确认，请检查内核；持久端口限制可能仍然生效，不会自动到期"
			}
			a.firewall = nil
			a.status.Network = "error"
			a.status.NetworkDetail = entry.Detail
			a.touchReadModelLocked()
		}
	}
	settleRelated(&state, &entry, p.RelatedAlerts)
	for i := range state.Actions {
		if state.Actions[i].ID == id {
			state.Actions[i] = entry
		}
	}
	a.mu.Unlock()
	if err := a.commitEvidenceFor(saveActionReceipt, state, time.Now()); err != nil {
		detail := "操作已尝试但回执保存失败，需核对实际规则；临时策略有内核到期时间"
		if hasPermanentPortRestriction(before.PortRestrictions) || hasPermanentPortRestriction(next) {
			detail = "操作已尝试但回执保存失败，需核对实际规则；持久端口限制不会自动到期"
		}
		return entry, configOperation(detail, err, operationErr == nil)
	}
	if operationErr != nil {
		return entry, fmt.Errorf("端口处置失败：%w", operationErr)
	}
	return entry, nil
}

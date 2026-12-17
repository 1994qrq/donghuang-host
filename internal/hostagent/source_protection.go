package hostagent

import (
	"encoding/json"
	"net/netip"
	"sort"
	"strconv"
	"time"
)

// SourceProtection is a current control snapshot, separate from an alert's
// historical detection decision and from the operator's review of that alert.
type SourceProtection struct {
	Source        string              `json:"source"`
	State         string              `json:"state"` // clear, active, unknown
	Detail        string              `json:"detail"`
	CheckedAt     time.Time           `json:"checked_at"`
	Fingerprint   string              `json:"fingerprint"`
	Protected     bool                `json:"protected"`
	Rules         []SourceRestriction `json:"rules"`
	Effect        *BlockEffect        `json:"effect,omitempty"`
	Block         *ActionRequest      `json:"block,omitempty"`
	Release       *ActionRequest      `json:"release,omitempty"`
	MakePermanent *ActionRequest      `json:"make_permanent,omitempty"`
	Allowlist     *ActionRequest      `json:"allowlist,omitempty"`
	Settle        *ActionRequest      `json:"settle,omitempty"`
	CoveredCount  int                 `json:"covered_count"`
}
type SourceRestriction struct {
	ID        string         `json:"id"`
	Origin    string         `json:"origin"`
	Expires   time.Time      `json:"expires"`
	Permanent bool           `json:"permanent"`
	Receipt   *ActionReceipt `json:"receipt,omitempty"`
}

func sourceAction(kind string) bool {
	return kind == "block" || kind == "release" || kind == "allowlist"
}
func (a *Agent) latestSourceActionLocked(source string) *ActionReceipt {
	for i := len(a.state.Actions) - 1; i >= 0; i-- {
		e := a.state.Actions[i]
		if sourceAction(e.Kind) && canonicalIP(e.Source) == source && e.Status != "failed" {
			return &e
		}
	}
	return nil
}
func (a *Agent) manualReceiptCurrentLocked(e ActionReceipt, now time.Time) bool {
	until, present := a.state.ManualBlocks[e.Source]
	latest := a.latestSourceActionLocked(e.Source)
	return e.Kind == "block" && e.Status == "applied" && present && manualBlocked(a.state.ManualBlocks, e.Source, now) && until.Equal(e.Expires) && latest != nil && latest.ID == e.ID
}

// manualBlockReceiptLocked finds the receipt that accounts for a rule in the
// manual set, or nil when no record explains it. The set holds both what the
// owner placed and a timed ban the agent's authorised action placed — the
// latter because only this set can carry a rule across a restart — so the
// receipt's origin is the only honest way to say who decided it.
func (a *Agent) manualBlockReceiptLocked(source string, until time.Time) *ActionReceipt {
	latest := a.latestSourceActionLocked(source)
	if latest == nil || latest.Kind != "block" || latest.Status != "applied" || !latest.Expires.Equal(until) {
		return nil
	}
	return latest
}

// permanentBanOrderedByAutomationLocked reports whether the rule engine itself
// escalated this source to a permanent ban. That path writes no receipt — the
// decision is the alert — so the alert is the record. Absence of one is not
// evidence either way, and an unexplained rule stays the owner's.
func (a *Agent) permanentBanOrderedByAutomationLocked(source string) bool {
	for i := len(a.state.Alerts) - 1; i >= 0; i-- {
		alert := a.state.Alerts[i]
		if alert.Source == source && alert.PermanentBan && alert.Action == "blocked" {
			return true
		}
	}
	return false
}
func (a *Agent) sourceProtectionLocked(raw string, now time.Time) SourceProtection {
	p := SourceProtection{Source: canonicalIP(raw), State: "unknown", CheckedAt: now.UTC(), Rules: []SourceRestriction{}}
	ip, err := netip.ParseAddr(p.Source)
	if err != nil || ip.Zone() != "" {
		p.Detail = "来源地址无效，无法核验当前限制"
		return p
	}
	latest := a.latestSourceActionLocked(p.Source)
	if effect, counted := a.currentBlockEffectsLocked()[p.Source]; counted && !plainBlockSets.Load() {
		p.Effect = &effect
	}
	if until := a.state.Blocks[p.Source]; until.After(now) {
		p.Rules = append(p.Rules, SourceRestriction{ID: sensorID("automatic", p.Source, until.String()), Origin: "automatic", Expires: until})
	}
	if until, exists := a.state.ManualBlocks[p.Source]; exists && (until.IsZero() || until.After(now)) {
		rule := SourceRestriction{ID: sensorID("manual", p.Source, until.String()), Origin: "manual", Expires: until, Permanent: until.IsZero()}
		if latest != nil && a.manualReceiptCurrentLocked(*latest, now) {
			rule.Receipt = latest
			rule.ID = latest.ID
			// The set is the one that survives a restart, so a timed ban the
			// agent placed under its own authority is stored here too. Naming
			// it "manual" would tell the owner they decided something they did
			// not; the receipt carries who actually did.
			if latest.Origin == "autonomous" {
				rule.Origin = "autonomous"
			}
			if latest.Origin == "automatic" {
				rule.Origin = "automatic"
			}
		}
		p.Rules = append(p.Rules, rule)
	}
	p.Protected = a.config.Protected(ip)
	p.State, p.Detail = "clear", "当前没有生效的东皇钟来源限制；历史事件和其他防火墙规则另行核对。"
	if len(p.Rules) > 0 {
		p.State, p.Detail = "active", "当前来源限制已生效；封禁不代表关联漏洞已修复或主机已安全。"
	}
	if p.Protected {
		p.Detail = "该来源属于管理白名单或受保护范围。"
	}
	if a.status.Replay || !a.status.StorageOK || !a.config.NetworkMonitor || a.status.Network != "active" {
		p.State, p.Detail = "unknown", "当前防护状态未核验：执行器、网络监测或证据存储未就绪。保留的规则记录不能当作当前有效性的证明。"
	}
	if latest != nil && (latest.Status == "pending" || latest.Status == "uncertain") {
		p.State, p.Detail = "unknown", "该来源有执行结果尚未确认的处置，请先核对原回执和执行器状态。"
	}
	// Counters and wall-clock read times are deliberately excluded: traffic must
	// not invalidate an approval. Rule identity/expiry and executor state must.
	lastID, lastStatus := "", ""
	if latest != nil {
		lastID, lastStatus = latest.ID, latest.Status
	}
	b, _ := json.Marshal(struct {
		Rules              []SourceRestriction
		State              string
		Protected          bool
		LastID, LastStatus string
	}{p.Rules, p.State, p.Protected, lastID, lastStatus})
	p.Fingerprint = sensorID(string(b))
	if p.State == "unknown" {
		return p
	}
	request := func(kind string) *ActionRequest {
		return &ActionRequest{Kind: kind, Source: p.Source, SourceStateHash: p.Fingerprint, LinkRelated: true}
	}
	if !p.Protected {
		policy := a.config.Clone()
		policy.Mode = "enforce"
		if policy.Validate() == nil && len(permittedManualBlocks(a.config, a.state.ManualBlocks, now)) < 1024 {
			if p.State == "clear" {
				p.Block = request("block")
				p.Block.TTL = 600
			}
			permanent := false
			for _, rule := range p.Rules {
				permanent = permanent || rule.Permanent
			}
			if p.State == "active" && !permanent {
				p.MakePermanent = request("block")
				p.MakePermanent.Permanent = true
			}
		}
		if len(a.config.ManagementAllowlist) < 64 {
			p.Allowlist = request("allowlist")
		}
	}
	if p.State == "active" {
		p.Release = request("release")
		p.Release.Reason = "管理员确认解除当前显示的全部来源限制"
		// Pure manual recovery retains the original receipt binding as well.
		if len(p.Rules) == 1 && p.Rules[0].Receipt != nil {
			p.Release.RecoveryOf = p.Rules[0].Receipt.ID
		}
		if latest != nil && a.manualReceiptCurrentLocked(*latest, now) {
			r := ActionRequest{Kind: "resolve_covered", ExistingActionID: latest.ID, LinkRelated: true, SourceStateHash: p.Fingerprint, Reason: "确认当前防护覆盖的旧探测记录"}
			preview := a.previewCoveredLocked(r)
			if preview.Allowed {
				p.Settle = &r
				p.CoveredCount = len(preview.RelatedAlerts)
			}
		}
	}
	return p
}
func (a *Agent) currentSourceProtection(raw string) SourceProtection {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.sourceProtectionLocked(raw, time.Now())
}
func (a *Agent) protectedSourcesLocked(now time.Time) []string {
	sources := map[string]bool{}
	for s, t := range a.state.Blocks {
		if t.After(now) {
			sources[s] = true
		}
	}
	for s, t := range a.state.ManualBlocks {
		if t.IsZero() || t.After(now) {
			sources[s] = true
		}
	}
	seen := map[string]bool{}
	for i := len(a.state.Actions) - 1; i >= 0; i-- {
		e := a.state.Actions[i]
		source := canonicalIP(e.Source)
		if !sourceAction(e.Kind) || e.Status == "failed" || seen[source] || !validIP(source) {
			continue
		}
		seen[source] = true
		if e.Status == "pending" || e.Status == "uncertain" {
			sources[source] = true
		}
	}
	out := make([]string, 0, len(sources))
	for s := range sources {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}
func (a *Agent) sourceProtectionPage(page, limit int) map[string]any {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := time.Now()
	sources := a.protectedSourcesLocked(now)
	start, end := pageBounds(len(sources), page, limit)
	items := []SourceProtection{}
	for _, s := range sources[start:end] {
		items = append(items, a.sourceProtectionLocked(s, now))
	}
	health := "known"
	if a.status.Replay || !a.status.StorageOK || !a.config.NetworkMonitor || a.status.Network != "active" {
		health = "unknown"
	}
	return map[string]any{"items": items, "total": len(sources), "page": page, "limit": limit, "state": health}
}

type actionStateError struct{ Preview ActionPreview }

func (e *actionStateError) Error() string { return e.Preview.Reason }
func (a *Agent) sourceConflictLocked(r ActionRequest, reason string) error {
	p := a.previewActionLocked(r)
	p.Allowed = false
	p.Outcome = "changed"
	p.Reason = reason
	return &actionStateError{p}
}
func (a *Agent) sourcePreviewLocked(r ActionRequest, p *ActionPreview) {
	if !sourceAction(r.Kind) && r.SourceStateHash == "" {
		return
	}
	ip, err := netip.ParseAddr(p.Source)
	if err != nil || ip.Zone() != "" {
		return
	}
	state := a.sourceProtectionLocked(p.Source, time.Now())
	p.Protection = &state
	if state.State == "unknown" {
		p.Allowed = false
		p.Outcome = "unavailable"
		p.Reason = state.Detail
		return
	}
	if r.SourceStateHash != "" && r.SourceStateHash != state.Fingerprint {
		p.Allowed = false
		p.Outcome = "changed"
		p.Reason = "当前限制已变化，请查看最新状态后重新选择操作。"
		return
	}
	p.EvidenceHash = sensorID(p.EvidenceHash, state.Fingerprint)
	if p.Allowed && r.Kind == "block" && r.Permanent && len(state.Rules) > 0 {
		p.Warnings = append(p.Warnings, "将当前临时来源限制改为人工永久封禁；原自动到期时间不再适用，之后须手动解除。")
	}
	if p.Allowed && r.Kind == "release" {
		p.Scope = "解除当前显示的 " + strconv.Itoa(len(state.Rules)) + " 项东皇钟来源限制"
		p.Warnings = append(p.Warnings, "将解除上方列出的人工及自动来源限制；自动检测保持开启，后续新事件仍可能触发新的自动封禁。")
	}
}

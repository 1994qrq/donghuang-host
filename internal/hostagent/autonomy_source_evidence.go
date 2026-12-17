package hostagent

import (
	"errors"
	"slices"
	"time"
)

const autonomousSourceEvidenceAge = 5 * time.Minute

// These IDs are populated by native tools, never model-authored result text.
func sourceReadEventIDs(source string, checks []ChatCheck, now time.Time) []string {
	var ids []string
	for _, c := range checks {
		if c.Failed || c.Running || c.ObservedAt.IsZero() || c.ObservedAt.After(now) || now.Sub(c.ObservedAt) > 2*time.Minute || c.ExecutionFacts == nil {
			continue
		}
		if (c.Tool == "events" || c.Tool == "logins") && slices.Contains(c.ExecutionFacts.Sources, canonicalIP(source)) {
			ids = append(ids, c.ExecutionFacts.EventIDs...)
		}
	}
	slices.Sort(ids)
	return slices.Compact(ids)
}

// Caller holds a.mu. Re-resolve original IDs against native retained evidence;
// a recent read of old events cannot refresh the occurrence time of an attack.
func (a *Agent) freshSourceEvidenceLocked(source string, ids []string, now time.Time) ([]string, error) {
	source = canonicalIP(source)
	if source == "" || len(ids) == 0 {
		return nil, errors.New("缺少原始事件 ID，不能只凭工具读取时间自动封禁")
	}
	if a.state.Blocks[source].After(now) || manualBlocked(a.state.ManualBlocks, source, now) {
		return nil, errors.New("此来源已有生效限制，不重复提交或消耗执行额度")
	}
	after := now.Add(-autonomousSourceEvidenceAge)
	for _, receipt := range a.state.Actions {
		if canonicalIP(receipt.Source) != source || receipt.Kind != "block" || receipt.Status != "applied" {
			continue
		}
		if receipt.Time.After(after) {
			after = receipt.Time
		}
		if receipt.Expires.After(after) {
			after = receipt.Expires
		}
	}
	for _, alert := range a.state.Alerts {
		if canonicalIP(alert.Source) == source && alert.Action == "blocked" && alert.Expires.After(after) {
			after = alert.Expires
		}
	}
	wanted := make(map[string]bool, len(ids))
	for _, id := range ids {
		wanted[id] = true
	}
	corroborated := map[string]bool{}
	for _, alert := range a.state.Alerts {
		if (!attackShaped(alert.Kind) || alert.Kind == "web_recon" && !webReconBlockable(&alert)) || !alert.Time.After(after) || alert.Time.After(now) || (canonicalIP(alert.Source) != source && alert.Source != "multiple") {
			continue
		}
		for _, id := range alert.Evidence {
			if wanted[id] {
				corroborated[id] = true
			}
		}
	}
	var valid, failures []string
	for _, e := range a.state.Events {
		if e.Category == "untrusted_error_log" || e.Kind == "web_error_hint" || e.Sensor == "web_log" && e.HTTPStatus == 0 {
			continue
		}
		if !wanted[e.ID] || canonicalIP(e.Source) != source || !e.Time.After(after) || e.Time.After(now) || e.Category == "self_check" || e.Category == "maintenance" || e.Category == "assistant_check" {
			continue
		}
		if (e.Kind == "network_probe" || e.Kind == "ssh_failure") && corroborated[e.ID] {
			valid = append(valid, e.ID)
			continue
		}
		if e.Kind == "ssh_failure" && now.Sub(e.Time) <= time.Duration(a.config.WindowSeconds)*time.Second {
			failures = append(failures, e.ID)
			continue
		}
		if !attackShaped(e.Kind) || e.Kind == "web_recon" && !webReconBlockable(&Alert{Kind: e.Kind, Pattern: e.Pattern}) {
			continue
		}
		valid = append(valid, e.ID)
	}
	if len(failures) >= max(1, a.config.FailureThreshold) {
		valid = append(valid, failures...)
	}
	slices.Sort(valid)
	valid = slices.Compact(valid)
	if len(valid) == 0 {
		return nil, errors.New("没有最近5分钟且晚于上次限制期限的新增攻击证据；旧记录、响应长度变化和业务错误不授权自动续封")
	}
	return valid, nil
}

func (a *Agent) autonomySourceEvidence(source string, checks []ChatCheck, now time.Time) ([]string, error) {
	ids := sourceReadEventIDs(source, checks, now)
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.freshSourceEvidenceLocked(source, ids, now)
}

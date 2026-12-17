package hostagent

import (
	"net/netip"
	"sort"
	"time"
)

// Turning automatic blocking on is the one setting that can lock an owner out
// of their own server, so the console does not ask a newcomer to type CIDRs
// from memory. It shows where they have logged in from, offers those as the
// addresses never to block, and replays the retained record to show what
// would have been blocked.

// LoginRecord is the last successful SSH login seen from one address.
type LoginRecord struct {
	User string `json:"user,omitempty"`
	// First is when this address first logged in; absent on records made
	// before it was kept, which are old enough not to matter.
	First time.Time `json:"first,omitempty"`
	Last  time.Time `json:"last"`
	Count int       `json:"count"`
	// Method is how the latest login was authenticated, when known.
	Method string `json:"method,omitempty"`
}

const maxLoginRecords = 64

func cloneLogins(in map[string]LoginRecord) map[string]LoginRecord {
	out := make(map[string]LoginRecord, len(in))
	for source, record := range in {
		out[source] = record
	}
	return out
}

// recordLogin remembers a successful login beyond the life of its event, so
// the address is still known as a management source weeks later.
func recordLogin(s *SensorState, ev Event) {
	ip, err := netip.ParseAddr(ev.Source)
	if err != nil || ip.IsLoopback() || !ip.IsGlobalUnicast() {
		return
	}
	if s.Logins == nil {
		s.Logins = map[string]LoginRecord{}
	}
	record, known := s.Logins[ev.Source]
	if !known && len(s.Logins) >= maxLoginRecords {
		oldest := ""
		for source, r := range s.Logins {
			if oldest == "" || r.Last.Before(s.Logins[oldest].Last) {
				oldest = source
			}
		}
		delete(s.Logins, oldest)
	}
	if !known {
		record.First = ev.Time
	}
	record.Count++
	if ev.Time.After(record.Last) {
		record.Last, record.User, record.Method = ev.Time, ev.User, ev.Auth
	}
	s.Logins[ev.Source] = record
}

type loginSource struct {
	Source    string    `json:"source"`
	CIDR      string    `json:"cidr"`
	User      string    `json:"user,omitempty"`
	Last      time.Time `json:"last"`
	Count     int       `json:"count"`
	Protected bool      `json:"protected"`
}

type blockCandidate struct {
	Source string    `json:"source"`
	Kind   string    `json:"kind"`
	Label  string    `json:"label"`
	Count  int       `json:"count"`
	Last   time.Time `json:"last"`
	// Why this source would be left alone, when it would be.
	Spared string `json:"spared,omitempty"`
}

func singleAddress(ip netip.Addr) string {
	bits := 128
	if ip.Is4() {
		bits = 32
	}
	return netip.PrefixFrom(ip, bits).String()
}

// loginSourcesLocked merges the durable login record with logins still among
// the retained events (a host upgraded from an older release has only those).
func (a *Agent) loginSourcesLocked() []loginSource {
	merged := cloneLogins(a.state.Sensors.Logins)
	seen := map[string]int{}
	for _, e := range a.state.Events {
		if e.Kind != "ssh_success" && e.Kind != "audit_login_success" {
			continue
		}
		ip, err := netip.ParseAddr(e.Source)
		if err != nil || ip.IsLoopback() || !ip.IsGlobalUnicast() {
			continue
		}
		record := merged[e.Source]
		if e.Kind == "ssh_success" {
			seen[e.Source]++
		}
		if e.Time.After(record.Last) {
			record.Last = e.Time
			if e.User != "" {
				record.User = e.User
			}
		}
		merged[e.Source] = record
	}
	out := []loginSource{}
	for source, record := range merged {
		ip, err := netip.ParseAddr(source)
		if err != nil {
			continue
		}
		ip = ip.Unmap()
		out = append(out, loginSource{Source: ip.String(), CIDR: singleAddress(ip), User: record.User, Last: record.Last, Count: max(record.Count, seen[source]), Protected: a.config.Protected(ip)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Last.After(out[j].Last) })
	if len(out) > 8 {
		out = out[:8]
	}
	return out
}

// blockCandidatesLocked replays the retained alerts against the automatic
// blocking rules. allow is the allowlist the owner is about to save.
func (a *Agent) blockCandidatesLocked(allow []string, web bool) []blockCandidate {
	policy := a.config.Clone()
	policy.ManagementAllowlist = append(policy.ManagementAllowlist, allow...)
	byKey := map[string]*blockCandidate{}
	for _, alert := range a.state.Alerts {
		if alert.Kind != "ssh_bruteforce" && alert.Kind != "web_probe" && alert.Kind != "service_connect" && alert.Kind != "web_blind_probe" {
			continue
		}
		if alert.Kind == "service_connect" && alert.Severity != "high" {
			// The sustained level can be a program whose protocol has no login
			// at all; only the count no client reaches is offered for blocking.
			continue
		}
		ip, err := netip.ParseAddr(alert.Source)
		if err != nil {
			continue
		}
		count := max(1, alert.Count)
		if alert.Kind == "web_probe" && count < webProbeBlockThreshold {
			continue
		}
		key := alert.Kind + "|" + alert.Source
		c := byKey[key]
		if c == nil {
			c = &blockCandidate{Source: alert.Source, Kind: alert.Kind, Label: kindLabel(alert.Kind)}
			switch {
			case policy.Protected(ip):
				c.Spared = "在不封禁名单里"
			case alert.Kind == "web_probe" && !web:
				c.Spared = "没有开启网站攻击自动封禁"
			case alert.Kind == "web_probe" && privateSource(ip):
				c.Spared = "内网地址，可能是反向代理"
			}
			byKey[key] = c
		}
		c.Count += count
		if alert.Time.After(c.Last) {
			c.Last = alert.Time
		}
	}
	out := []blockCandidate{}
	for _, c := range byKey {
		out = append(out, *c)
	}
	sort.Slice(out, func(i, j int) bool {
		if (out[i].Spared == "") != (out[j].Spared == "") {
			return out[i].Spared == ""
		}
		return out[i].Last.After(out[j].Last)
	})
	if len(out) > 20 {
		out = out[:20]
	}
	return out
}

// protectionSummaryLocked is the part every page needs: is the host defending
// itself, and can the console show what the defence achieved.
func (a *Agent) protectionSummaryLocked(now time.Time) map[string]any {
	sources, proven, packets := a.blockTotalsLocked()
	return map[string]any{
		"automatic":       a.config.Mode == "enforce",
		"web":             a.config.Mode == "enforce" && a.config.AutoBlockWeb,
		"block_seconds":   a.config.BlockSeconds,
		"allowlist":       len(a.config.ManagementAllowlist),
		"counted":         !plainBlockSets.Load(),
		"blocked_sources": sources,
		"proven_sources":  proven,
		"dropped_packets": packets,
	}
}

func (a *Agent) protectionDetail(allow []string, web bool) map[string]any {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := time.Now().UTC()
	out := a.protectionSummaryLocked(now)
	out["revision"] = a.revision
	out["management_allowlist"] = append([]string{}, a.config.ManagementAllowlist...)
	out["login_sources"] = a.loginSourcesLocked()
	out["candidates"] = a.blockCandidatesLocked(allow, web)
	out["web_threshold"] = webProbeBlockThreshold
	out["ssh_threshold"] = a.config.FailureThreshold
	out["window_seconds"] = a.config.WindowSeconds
	problems := []string{}
	if a.status.Replay {
		problems = append(problems, "离线回放不能开启自动拦截")
	}
	if !a.config.NetworkMonitor {
		problems = append(problems, "网络监测已关闭，需要先在设置里打开")
	} else if a.status.Network != "active" && !a.status.Replay {
		problems = append(problems, "网络执行器当前不可用："+a.status.NetworkDetail)
	}
	if !a.status.StorageOK {
		problems = append(problems, "证据存储异常，暂停写操作")
	}
	out["problems"] = problems
	return out
}

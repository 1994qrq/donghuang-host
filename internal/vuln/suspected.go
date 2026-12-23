package vuln

import (
	"encoding/json"
	"regexp"
	"sort"
	"strings"

	"donghuang/internal/inventory"
)

// VersionFact is local, typed evidence. Never parse the human-readable Installed
// string to determine package identity, upstream version or running status.
type VersionFact struct {
	Package      string `json:"package"`
	Source       string `json:"source"`
	Version      string `json:"version"`
	Upstream     string `json:"upstream"`
	AssetID      string `json:"asset_id"`
	EvidenceID   string `json:"evidence_id"`
	Running      bool   `json:"running"`
	RuntimeStale bool   `json:"runtime_stale"`
	DistroStatus string `json:"distro_status,omitempty"`
	DistroFixed  string `json:"distro_fixed,omitempty"`
}

type UpstreamRange struct {
	Lower          string `json:"lower,omitempty"`
	Upper          string `json:"upper,omitempty"`
	LowerInclusive bool   `json:"lower_inclusive"`
	UpperInclusive bool   `json:"upper_inclusive"`
	URL            string `json:"url"`
	Quote          string `json:"quote"`
}

var upstreamRelease = regexp.MustCompile(`^[0-9]+(?:\.[0-9]+){1,3}(?:p[0-9]+)?$`)
var repackSuffix = regexp.MustCompile(`\+(?:dfsg|ds)[0-9.]*$`)

func upstreamVersion(version string) string {
	if !debVersion.MatchString(version) {
		return ""
	}
	_, upstream, _ := splitDeb(version)
	upstream = repackSuffix.ReplaceAllString(upstream, "")
	if !upstreamRelease.MatchString(upstream) {
		return ""
	}
	return upstream
}

func (r UpstreamRange) contains(version string) bool {
	if !upstreamRelease.MatchString(version) || (r.Lower == "" && r.Upper == "") {
		return false
	}
	if r.Lower != "" && !upstreamRelease.MatchString(r.Lower) || r.Upper != "" && !upstreamRelease.MatchString(r.Upper) {
		return false
	}
	if r.Lower != "" && r.Upper != "" && CompareDeb(r.Lower, r.Upper) > 0 {
		return false
	}
	if r.Lower != "" {
		c := CompareDeb(version, r.Lower)
		if c < 0 || c == 0 && !r.LowerInclusive {
			return false
		}
	}
	if r.Upper != "" {
		c := CompareDeb(version, r.Upper)
		if c > 0 || c == 0 && !r.UpperInclusive {
			return false
		}
	}
	return true
}

type nvdMatch struct {
	Criteria       string `json:"criteria"`
	Vulnerable     bool   `json:"vulnerable"`
	StartIncluding string `json:"versionStartIncluding"`
	StartExcluding string `json:"versionStartExcluding"`
	EndIncluding   string `json:"versionEndIncluding"`
	EndExcluding   string `json:"versionEndExcluding"`
	raw            string
}

func (m *nvdMatch) UnmarshalJSON(b []byte) error {
	type plain nvdMatch
	var v plain
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	*m = nvdMatch(v)
	m.raw = string(b) // Actual retrieved bytes, not model-generated evidence.
	return nil
}

// Only unconditional application OR branches are supported. AND/platform and
// negated branches remain unknown; a Windows-only issue is not a Linux match.
func nvdRanges(nodes []nvdNode, component, rawURL string, src Source) ([]UpstreamRange, []Reference) {
	ranges, refs := []UpstreamRange{}, []Reference{}
	for _, node := range nodes {
		if node.Negate || node.Operator != "" && node.Operator != "OR" {
			continue
		}
		for _, m := range node.Matches {
			if len(ranges) >= 32 || m.raw == "" || len(m.raw) > 4000 {
				continue
			}
			_, matches := nvdProductMatch([]nvdNode{{Matches: []nvdMatch{m}}}, component)
			if !matches {
				continue
			}
			parts := strings.Split(m.Criteria, ":")
			if len(parts) != 13 || parts[6] != "*" || parts[7] != "*" || parts[8] != "*" || parts[9] != "*" || parts[10] != "*" || parts[11] != "*" || parts[12] != "*" {
				continue
			}
			r := UpstreamRange{Lower: m.StartIncluding, Upper: m.EndIncluding, LowerInclusive: true, UpperInclusive: true, URL: rawURL, Quote: m.raw}
			if m.StartExcluding != "" {
				if r.Lower != "" {
					continue
				}
				r.Lower, r.LowerInclusive = m.StartExcluding, false
			}
			if m.EndExcluding != "" {
				if r.Upper != "" {
					continue
				}
				r.Upper, r.UpperInclusive = m.EndExcluding, false
			}
			if parts[5] != "*" {
				if r.Lower != "" || r.Upper != "" || !upstreamRelease.MatchString(parts[5]) {
					continue
				}
				r.Lower, r.Upper = parts[5], parts[5]
			}
			if r.Lower == "" && r.Upper == "" {
				continue
			}
			ranges = append(ranges, r)
			refs = append(refs, Reference{URL: rawURL, Title: "NVD 原始 CPE 版本条件", Retrieved: src.Retrieved, SHA256: src.SHA256, Excerpt: m.raw})
		}
		for _, children := range [][]nvdNode{node.Children, node.Nodes} {
			r, rr := nvdRanges(children, component, rawURL, src)
			ranges, refs = append(ranges, r...), append(refs, rr...)
		}
	}
	if len(ranges) > 32 {
		ranges, refs = ranges[:32], refs[:32]
	}
	return ranges, refs
}

// A deliberately narrow prose grammar handles PHP's pre-NVD window. Each
// entire sentence must identify PHP and use its official branch notation.
// Unrecognised, negated or conditional prose is never interpreted as a range.
var phpBranches = regexp.MustCompile(`(?i)^(?:In )?PHP versions? ((?:[0-9]+\.[0-9]+\.\* before [0-9]+\.[0-9]+\.[0-9]+)(?:(?:, | and |, and )[0-9]+\.[0-9]+\.\* before [0-9]+\.[0-9]+\.[0-9]+)*)[,.]`)
var phpBranch = regexp.MustCompile(`([0-9]+\.[0-9]+)\.\* before ([0-9]+\.[0-9]+\.[0-9]+)`)

func quotedRanges(a Advisory, quote string) []UpstreamRange {
	if a.Component != "php" {
		return nil
	}
	m := phpBranches.FindStringSubmatch(quote)
	if m == nil {
		return nil
	}
	for _, ref := range a.References {
		if ref.Retrieved.IsZero() || ref.SHA256 == "" || !strings.Contains(ref.Excerpt, quote) {
			continue
		}
		text := strings.ToLower(ref.Excerpt)
		if strings.Contains(text, "windows") || strings.Contains(text, "not affected") || strings.Contains(text, "not vulnerable") || strings.Contains(text, "unaffected") {
			continue
		}
		out := []UpstreamRange{}
		for _, b := range phpBranch.FindAllStringSubmatch(m[1], -1) {
			if !strings.HasPrefix(b[2], b[1]+".") {
				return nil
			}
			out = append(out, UpstreamRange{Lower: b[1] + ".0", Upper: b[2], LowerInclusive: true, URL: ref.URL, Quote: quote})
		}
		return out
	}
	return nil
}

func matchesAdvisory(f Finding, id string) bool {
	if f.Vulnerability == id {
		return true
	}
	for _, alias := range f.Aliases {
		if alias == id {
			return true
		}
	}
	return false
}

func attachDistro(a *Advisory, findings []Finding, ready bool, lines *DistroMatch) {
	a.DistroReady = ready
	if len(a.Versions) == 0 {
		for _, f := range findings {
			if f.Path == "osv" && f.Component == a.Component && f.Ecosystem == a.Ecosystem && matchesAdvisory(f, a.ID) && f.RuntimeStale {
				a.RuntimeStale = true
				if a.KnownStatus == "not_affected" {
					a.KnownStatus = "unknown"
				}
			}
		}
		return
	}
	a.KnownStatus = "unknown"
	allFixed, affected := ready, false
	// Recent advisories can share local version facts. Distro annotations are
	// specific to one advisory and must not overwrite another CVE's evidence.
	a.Versions = append([]VersionFact{}, a.Versions...)
	for i := range a.Versions {
		v := &a.Versions[i]
		v.DistroStatus, v.DistroFixed = "", ""
		for j := range findings {
			f := &findings[j]
			if !DistroPath(f.Path) || f.Ecosystem != a.Ecosystem || f.Component != v.Package || !matchesAdvisory(*f, a.ID) {
				continue
			}
			if f.Path == "alinux" && (f.Installed != v.Version || v.AssetID == "" || !containsString(f.AssetIDs, v.AssetID)) {
				continue
			}
			if v.DistroStatus == "" || statusRank(f.Status) > statusRank(v.DistroStatus) {
				v.DistroStatus, v.DistroFixed = f.Status, f.Fixed
				if f.ReasonCode == "distro_unimportant" {
					v.DistroStatus = distroUnimportant
				}
			}
		}
		if v.DistroStatus == "" {
			// A package line can include an older copy that still runs.
			if v.DistroStatus = lines.verdict(v.Source, v.Version, a.ID); v.DistroStatus == "not_affected" && v.RuntimeStale {
				v.DistroStatus = "unknown"
			}
		}
		allFixed = allFixed && v.DistroStatus == "not_affected"
		affected = affected || v.DistroStatus == "affected"
	}
	if ready && affected {
		a.KnownStatus = "affected"
	} else if allFixed {
		a.KnownStatus = "not_affected"
	}
}

// distroUnimportant is a VersionFact status: the distribution looked at this
// advisory and rates it as having no real security impact in its package.
const distroUnimportant = "unimportant"

func ratedUnimportant(a Advisory) bool {
	unimportant := false
	for _, v := range a.Versions {
		if v.DistroStatus != distroUnimportant && v.DistroStatus != "not_affected" {
			return false
		}
		unimportant = unimportant || v.DistroStatus == distroUnimportant
	}
	return unimportant
}

func assessAdvisory(a Advisory, extra []UpstreamRange) (string, string, string, []Condition) {
	conditions := []Condition{}
	if a.KnownStatus == "affected" || a.KnownStatus == "not_affected" {
		return a.KnownStatus, "distro_confirmed", "当前发行版或精确依赖匹配结果优先于上游范围和模型判断", conditions
	}
	if a.RuntimeStale {
		return "unknown", "runtime_stale", "依赖磁盘版本已更新，但进程仍可能加载旧代码；新公告沿用运行态核验结果", conditions
	}
	if len(a.Versions) == 0 {
		return "unknown", "version_missing", "缺少可确定比较的本机组件版本或公告版本范围", conditions
	}
	if !a.DistroReady {
		return "unknown", "feed_unavailable", "发行版情报不可用或已过期，不能把查询失败视为暂无修复记录", conditions
	}
	if ratedUnimportant(a) {
		return "unknown", "distro_unimportant", "发行版已将此项评定为没有实际安全影响；上游版本范围不覆盖这项评定", conditions
	}
	ranges := append(append([]UpstreamRange{}, a.Ranges...), extra...)
	for _, ref := range a.References {
		ranges = append(ranges, quotedRanges(a, ref.Excerpt)...)
	}
	stale, versionKnown := false, false
	for _, v := range a.Versions {
		stale = stale || v.RuntimeStale
		versionKnown = versionKnown || v.Upstream != ""
		if !v.Running || v.RuntimeStale || v.DistroStatus == "not_affected" || v.DistroFixed != "" {
			continue
		}
		for _, r := range ranges {
			verified := false
			for _, ref := range a.References {
				verified = verified || !ref.Retrieved.IsZero() && ref.SHA256 != "" && ref.URL == r.URL && r.Quote != "" && strings.Contains(ref.Excerpt, r.Quote)
			}
			if !verified || !r.contains(v.Upstream) {
				continue
			}
			conditions = append(conditions, Condition{Description: "运行组件 " + v.Package + " 的上游版本 " + v.Upstream + " 命中已检索公告范围", Status: "met", EvidenceIDs: []string{v.EvidenceID}})
			conditions = append(conditions, Condition{Description: "发行版可能已回补，需核对；运行配置与可利用性尚未确认", Status: "unknown", EvidenceIDs: []string{}})
			return "suspected", "upstream_match", "上游受影响版本范围命中本机运行组件，当前发行版情报暂无明确修复覆盖记录；发行版可能已回补，需核对", conditions
		}
	}
	if stale {
		return "unknown", "runtime_stale", "相关进程仍映射旧文件，磁盘版本不能证明运行版本；请重启后复扫", conditions
	}
	if !versionKnown {
		return "unknown", "version_missing", "本机版本包含不受支持的上游版本格式，需核对安装来源", conditions
	}
	return "unknown", "range_unverified", "暂无已验证且命中本机运行版本的上游范围；不能据此认定安全", conditions
}

func recentFinding(a Advisory) Finding {
	status, code, reason, conditions := assessAdvisory(a, nil)
	f := Finding{ID: identity("recent", a.ID, a.Component, a.Ecosystem), Vulnerability: a.ID, Aliases: []string{a.ID}, Component: a.Component, Ecosystem: a.Ecosystem, Installed: a.Installed, Status: status, Severity: a.Severity, Summary: clip(a.Summary, 2000), Reason: reason, ReasonCode: code, Path: "recent_ai", AssetIDs: a.AssetIDs, EvidenceIDs: a.EvidenceIDs, References: a.References, Conditions: conditions, KEV: a.KEV, Remediation: "核对发行版修复或回补公告；未修复前限制不必要的暴露并监控探测，变更后复扫"}
	f.RuntimeStale = a.RuntimeStale
	for _, v := range a.Versions {
		f.RuntimeStale = f.RuntimeStale || v.RuntimeStale
	}
	return f
}

func statusRank(status string) int {
	if rank, ok := map[string]int{"affected": 4, "suspected": 3, "unknown": 2, "not_affected": 1, "removed": 0}[status]; ok {
		return rank
	}
	return 2
}

func sortAdvisories(ads []Advisory, s inventory.Snapshot) {
	assets := map[string]inventory.Asset{}
	for _, a := range s.Assets {
		assets[a.ID] = a
	}
	for i := range ads {
		a := &ads[i]
		score := map[string]int{"critical": 40, "high": 30, "medium": 15}[a.Severity]
		if a.KEV {
			score += 50
		}
		if a.Component == "php" || a.Component == "ssh" || a.Component == "nginx" || a.Component == "apache" {
			score += 8
		}
		for _, id := range a.AssetIDs {
			if assets[id].BindScope == "all_interfaces" {
				score += 15
				break
			}
		}
		if f := recentFinding(*a); f.Status == "suspected" || f.Status == "affected" {
			score += 20
		} else if f.Status == "not_affected" {
			score = -1
		}
		a.QueueScore = score
	}
	sort.SliceStable(ads, func(i, j int) bool {
		if ads[i].QueueScore != ads[j].QueueScore {
			return ads[i].QueueScore > ads[j].QueueScore
		}
		return ads[i].ID > ads[j].ID
	})
}

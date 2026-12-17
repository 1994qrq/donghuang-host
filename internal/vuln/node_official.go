package vuln

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"donghuang/internal/inventory"
)

const nodeOfficialURL = "https://raw.githubusercontent.com/nodejs/security-wg/main/vuln/core/index.json"

type nodeOfficialRecord struct {
	CVEs         []string `json:"cve"`
	Vulnerable   string   `json:"vulnerable"`
	Patched      string   `json:"patched"`
	Environments []string `json:"affectedEnvironments"`
	Description  string   `json:"description"`
	Overview     string   `json:"overview"`
	Severity     string   `json:"severity"`
	Ref          string   `json:"ref"`
}

// Explicit patch matches are positive vendor statements. A version absent from
// both lists is not a clean result (unsupported/EOL branches may be unassessed).
func nodeOfficialDecision(row nodeOfficialRecord, version string) (status, reason, fixed string) {
	v, ok := parseNodeRelease(version)
	if !ok {
		return "unknown", "runtime_version_unverified", ""
	}
	vr, vok := parseNodeRanges(row.Vulnerable)
	pr, pok := parseNodeRanges(row.Patched)
	vm := vok && nodeRangeContains(vr, v)
	pm := pok && nodeRangeContains(pr, v)
	if pok {
		fixed = nodePatchTarget(pr, v)
	}
	if pm {
		return "not_affected", "official_patched", fixed
	}
	if vm && (strings.TrimSpace(row.Patched) == "" || pok) {
		return "suspected", "official_upstream_match", fixed
	}
	if vm && !pok {
		return "unknown", "patched_range_unparsed", fixed
	}
	if !vok {
		return "unknown", "vulnerable_range_unparsed", fixed
	}
	return "unknown", "branch_not_assessed", fixed
}

func (f *Fetcher) RuntimeNodeOfficial(ctx context.Context, s inventory.Snapshot, previous []Finding) ([]Finding, []Source, []Coverage) {
	groups, _ := upstreamRuntimeGroups(s, "nodejs")
	if len(groups) == 0 {
		return nil, nil, nil
	}
	findings, coverage := []Finding{}, []Coverage{}
	path, src, err := f.Get(ctx, "node:official-core", nodeOfficialURL, 2<<20, 6*time.Hour)
	rows := map[string]json.RawMessage{}
	if err == nil {
		data, e := os.ReadFile(path)
		if e == nil {
			rows, e = decodeNodeCatalog(data)
		}
		if e != nil {
			err = fmt.Errorf("invalid official Node catalog")
			f.invalidate(nodeOfficialURL)
			src.State, src.Detail = "error", "Node 官方目录结构无效或超过预算"
		}
	}
	failed := err != nil || src.State != "ready"
	parsed := map[string]nodeOfficialRecord{}
	parseFailures := 0
	schemaMissing := map[string]bool{}
	if !failed {
		for key, raw := range rows {
			var row nodeOfficialRecord
			if len(key) > 32 || len(raw) > 64<<10 || json.Unmarshal(raw, &row) != nil || len(row.CVEs) > 32 || len(row.Environments) > 32 {
				parseFailures++
				continue
			}
			if len(strings.Split(row.Vulnerable, "||")) > 32 || len(strings.Split(row.Patched, "||")) > 32 {
				failed = true
				src.State, src.Detail = "error", "Node 官方版本范围超过解析预算"
				f.invalidate(nodeOfficialURL)
				break
			}
			var fields map[string]json.RawMessage
			_ = json.Unmarshal(raw, &fields)
			_, hasPatch := fields["patched"]
			_, hasVulnerable := fields["vulnerable"]
			if !hasPatch || !hasVulnerable {
				schemaMissing[key] = true
				parseFailures++
			}
			ids := []string{}
			for _, id := range row.CVEs {
				if cvePattern.MatchString(id) {
					ids = appendUnique(ids, id)
				} else {
					parseFailures++
				}
			}
			row.CVEs = ids
			parsed[key] = row
		}
	}
	src.Records = len(rows)
	if failed {
		src.Records = 0
	}
	known := map[string]bool{}
	for _, p := range previous {
		if p.Component == "nodejs" && p.Path == "upstream_runtime" {
			known[p.Vulnerability] = true
		}
	}
	keys := []string{}
	for key := range parsed {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, g := range groups {
		unassessed := 0
		type aggregate struct {
			base                        Finding
			suspected, patched, unknown bool
			codes                       []string
		}
		merged := map[string]*aggregate{}
		if !failed {
			for _, key := range keys {
				row := parsed[key]
				status, code, fixed := nodeOfficialDecision(row, g.version)
				if schemaMissing[key] {
					status, code = "unknown", "official_schema_drift"
				}
				if code == "branch_not_assessed" {
					unassessed++
				}
				linux := s.ProcessSweep != nil && s.ProcessSweep.Clock.Verified
				env, explicitOther := false, len(row.Environments) > 0 && linux
				for _, x := range row.Environments {
					env = env || x == "all" || x == "linux" && linux
					explicitOther = explicitOther && (x == "win32" || x == "windows" || x == "darwin" || x == "macos")
				}
				if !env && code != "branch_not_assessed" {
					status, code = "unknown", "environment_unverified"
					if explicitOther {
						code = "environment_not_applicable"
					}
				}
				ids := append([]string{}, row.CVEs...)
				if len(ids) == 0 {
					ids = []string{"NODE-CORE-" + key}
				}
				for _, id := range ids {
					a := merged[id]
					if a == nil {
						a = &aggregate{base: Finding{Vulnerability: id, Component: "nodejs", Ecosystem: "upstream", Installed: g.version, Severity: "unknown", Path: "upstream_runtime", AssetIDs: g.assets, DirectAssetIDs: g.assets, EvidenceIDs: g.evidence, Conditions: []Condition{{Description: "官方版本范围不证明本机可利用性；本地补丁、配置及外部依赖需分别核验", Status: "unknown", EvidenceIDs: g.evidence}}, Remediation: "核对 Node 官方安全版本，在维护窗口备份后升级并重启全部旧实例，随后复扫"}}
						merged[id] = a
					}
					a.base.Aliases = appendUnique(a.base.Aliases, id)
					a.base.Aliases = appendUnique(a.base.Aliases, "NODE-CORE-"+key)
					a.base.References = append(a.base.References, Reference{URL: nodeOfficialURL, Title: "Node 官方受影响及修复范围", SHA256: src.SHA256, Retrieved: src.Retrieved, Excerpt: clip(string(rows[key]), 6000), RecordKey: "NODE-CORE-" + key})
					// Unrelated branches/platforms are neutral, not conflicts. The
					// complete source group is evaluated before history filters it.
					if code == "branch_not_assessed" || code == "environment_not_applicable" {
						continue
					}
					if a.base.Summary == "" || nodeSeverityRank(row.Severity) > nodeSeverityRank(a.base.Severity) {
						a.base.Summary = clip(row.Description, 2000)
					}
					if nodeSeverityRank(row.Severity) > nodeSeverityRank(a.base.Severity) {
						a.base.Severity = severity(row.Severity)
					}
					if fixed != "" && (a.base.Fixed == "" || CompareDeb(fixed, a.base.Fixed) > 0) {
						a.base.Fixed = fixed
					}
					a.suspected = a.suspected || status == "suspected"
					a.patched = a.patched || status == "not_affected"
					a.unknown = a.unknown || status == "unknown"
					if status == "unknown" {
						a.codes = appendUnique(a.codes, code)
					}
				}
			}
		}
		for id, a := range merged {
			base := a.base
			switch {
			case a.suspected && a.patched:
				base.Status, base.ReasonCode, base.Reason = "unknown", "advisory_conflict", "同一 Node 官方来源同时声明该版本受影响及已修复，保留风险等待复核"
				base.SourceConflictKind = "official_catalog"
			case a.suspected:
				base.Status, base.ReasonCode, base.Reason = "suspected", "official_upstream_match", "Node 官方受影响范围命中且未命中修复范围；本地补丁和触发条件仍需核验"
			case a.patched && !a.unknown && parseFailures == 0:
				base.Status, base.ReasonCode, base.Reason = "not_affected", "official_patched", "当前版本明确命中 Node 官方 patched 范围；仍须核对本安装的运行与重启证据"
			case a.patched && parseFailures > 0:
				base.Status, base.ReasonCode, base.Reason = "unknown", "official_source_partial", "官方目录存在无法解析的记录，本轮不据部分目录确认修复"
			case a.unknown:
				base.Status, base.ReasonCode, base.Reason = "unknown", "official_conditions_unverified", "官方记录仍有未核验条件："+strings.Join(a.codes, ",")
			default:
				base.Status, base.ReasonCode, base.Reason = "unknown", "branch_not_assessed", "此版本线或环境未获该目录的完整适用性判断，未据缺失记录确认安全"
			}
			if a.unknown {
				base.Conditions = append(base.Conditions, Condition{Description: "同一公告其他记录尚待核验：" + strings.Join(a.codes, ","), Status: "unknown", EvidenceIDs: g.evidence})
			}
			wasKnown := known[id]
			for _, old := range previous {
				if strings.HasPrefix(old.Vulnerability, "NODE-CORE-") && containsString(base.Aliases, old.Vulnerability) && nodeRecordContinuity(old, base.References) {
					wasKnown = true
				}
			}
			if !wasKnown && (base.Status == "not_affected" || !a.suspected && !a.patched && !a.unknown) {
				continue
			}
			findings = append(findings, bindRuntimeGroup(base, g, s)...)
		}
		state, detail := "checked", "已核对 Node 官方结构化范围；未列入版本线不构成安全证明"
		reasonCode := "official_ranges_read"
		if failed {
			state, detail = "unchecked", "Node 官方来源不可用，未将目录缺失视作无漏洞"
			reasonCode = "feed_unavailable"
		} else if parseFailures > 0 || unassessed > 0 {
			if parseFailures > 0 {
				state, reasonCode = "unchecked", "official_source_partial"
			} else {
				reasonCode = "checked_branch_gaps"
			}
			detail += fmt.Sprintf("；解析失败 %d 条；未声明此版本线 %d 条（不等同已修复）", parseFailures, unassessed)
		}
		coverage = append(coverage, Coverage{Kind: "runtime_official_query", Path: "upstream_runtime", Component: "nodejs", Version: g.version, RuntimeComponentIDs: g.components, TargetKeys: g.targets, EvidenceIDs: g.evidence, AssetIDs: g.assets, State: state, ReasonCode: reasonCode, Detail: detail, Records: src.Records, CollectedAt: s.CollectedAt})
	}
	sort.Slice(findings, func(i, j int) bool { return findings[i].ID < findings[j].ID })
	return findings, []Source{src}, coverage
}

func nodeSeverityRank(value string) int {
	return map[string]int{"critical": 4, "high": 3, "medium": 2, "low": 1}[severity(value)]
}

// A fresh affirmative statement from the product's own security team can stand
// on its own. Secondary-source unavailability is explicit; an actually observed
// contradictory range still blocks exclusion. We never call this cross-checked.
func markNodeCrossSourceEvidence(findings []Finding, coverage []Coverage, nvd []Finding) {
	for i := range findings {
		f := &findings[i]
		if f.Component != "nodejs" {
			continue
		}
		aligned := false
		for _, row := range nvd {
			aligned = aligned || row.ID == f.ID && row.Status == "suspected" && f.Status == "suspected"
		}
		if f.ReasonCode == "advisory_conflict" || f.SourceConflictKind != "" && !aligned {
			f.SourceVerification = "conflict"
			continue
		}
		if f.ReasonCode != "official_patched" && f.ReasonCode != "official_upstream_match" {
			continue
		}
		checked := false
		for _, c := range coverage {
			if completeRuntimeQuery(c) && c.Version == f.Installed && len(f.RuntimeComponentIDs) == 1 && containsString(c.RuntimeComponentIDs, f.RuntimeComponentIDs[0]) {
				checked = true
			}
		}
		comparable := false
		for _, row := range nvd {
			if row.ID == f.ID && (row.ReasonCode == "upstream_match" || row.ReasonCode == "upstream_excluded" || row.ReasonCode == "version_scope_excluded" || row.ReasonCode == "version_hit_condition_unverified") {
				comparable = true
			}
		}
		f.SourceVerification = "official_only"
		if checked && comparable {
			f.SourceVerification = "cross_checked"
		} else if checked {
			f.SourceVerification = "secondary_unmapped"
			f.Reason += "；本轮已查询 NVD，但本问题未映射或范围尚不可比较，版本判断依据为 Node 官方安全公告"
		} else {
			f.Reason += "；本轮 NVD 交叉核对未完成，版本判断依据为 Node 官方安全公告"
		}
	}
}

func mergeOfficialRuntimeFindings(nvd, official []Finding) []Finding {
	out := append([]Finding{}, nvd...)
	index := map[string]int{}
	for i, f := range out {
		index[f.ID] = i
	}
	for _, f := range official {
		at, exists := index[f.ID]
		if !exists {
			index[f.ID] = len(out)
			out = append(out, f)
			continue
		}
		before := out[at]
		f.References = append(append([]Reference{}, before.References...), f.References...)
		f.Conditions = append(append([]Condition{}, before.Conditions...), f.Conditions...)
		if nodeSeverityRank(before.Severity) > nodeSeverityRank(f.Severity) {
			f.Severity = before.Severity
		}
		if f.Status == "not_affected" && (before.NVDPositiveObserved || before.Status == "suspected" || before.ReasonCode == "version_hit_condition_unverified") {
			f.Status, f.ReasonCode, f.Reason = "unknown", "advisory_conflict", "官方修复范围与 NVD 受影响范围冲突，保留风险等待复核"
			f.SourceConflictKind = "cross_source"
		} else if f.Status == "unknown" && before.Status == "suspected" && f.ReasonCode != "advisory_conflict" {
			before.References = f.References
			before.Conditions = f.Conditions
			f = before
		} else if f.Status == "unknown" && before.Status == "not_affected" { /* unknown remains; NVD absence cannot certify vendor repair */
		}
		out[at] = f
	}
	for i := range out {
		if out[i].Component == "nodejs" && out[i].Status == "not_affected" && out[i].ReasonCode != "official_patched" {
			out[i].Status, out[i].ReasonCode, out[i].Reason = "unknown", "official_fix_unverified", "NVD 范围未命中不作为修复证明；尚无本轮 Node 官方明确修复范围佐证"
		}
	}
	return out
}

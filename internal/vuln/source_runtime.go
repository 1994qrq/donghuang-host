package vuln

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"

	"donghuang/internal/inventory"
)

// RuntimePHP uses product CPE queries without publication/modified dates and
// without requiring an exact version entry in the NVD CPE dictionary. Local
// version comparison is deterministic; model output cannot grant a status.
func (f *Fetcher) RuntimePHP(ctx context.Context, s inventory.Snapshot, previous ...[]Finding) ([]Finding, []Source, []Coverage) {
	return f.runtimeProduct(ctx, s, "php", previous...)
}

var runtimeProducts = map[string]string{"php": "php:php", "nodejs": "nodejs:node.js", "python": "python:python"}

func (f *Fetcher) RuntimeUpstreams(ctx context.Context, s inventory.Snapshot, previous ...[]Finding) ([]Finding, []Source, []Coverage) {
	findings, sources, coverage := []Finding{}, []Source{}, []Coverage{}
	for _, component := range []string{"php", "nodejs", "python"} {
		ff, ss, cc := f.runtimeProduct(ctx, s, component, previous...)
		if component == "nodejs" {
			known := append([]Finding{}, ff...)
			for _, batch := range previous {
				known = append(known, batch...)
			}
			of, os, oc := f.RuntimeNodeOfficial(ctx, s, known)
			nvdFindings := ff
			ff = mergeOfficialRuntimeFindings(ff, of)
			preserveNodeSourceConflicts(ff, nvdFindings, cc, previous...)
			markNodeCrossSourceEvidence(ff, cc, nvdFindings)
			ss = append(ss, os...)
			cc = append(cc, oc...)
		}
		findings = append(findings, ff...)
		sources = append(sources, ss...)
		coverage = append(coverage, cc...)
	}
	return findings, sources, coverage
}

func (f *Fetcher) runtimeProduct(ctx context.Context, s inventory.Snapshot, component string, previous ...[]Finding) ([]Finding, []Source, []Coverage) {
	findings, sources, coverage := []Finding{}, []Source{}, []Coverage{}
	priorCVEs := map[string]bool{}
	for _, batch := range previous {
		for _, old := range batch {
			if old.Path == "upstream_runtime" && old.Component == component {
				priorCVEs[old.Vulnerability] = true
			}
		}
	}
	groups, coverage := upstreamRuntimeGroups(s, component)
	if len(groups) == 0 {
		return findings, sources, coverage
	}
	// One product query serves all local PHP versions, rather than one expensive
	// request per worker, socket or installation. Hard page/byte budgets apply.
	complete, count, detail := false, 0, "NVD "+component+" 历史查询未完成"
	expectedTotal := -1
	for page := 0; page < 5; page++ {
		q := url.Values{"virtualMatchString": {"cpe:2.3:a:" + runtimeProducts[component] + ":*:*:*:*:*:*:*:*"}, "resultsPerPage": {"1000"}, "startIndex": {fmt.Sprint(page * 1000)}}
		raw := "https://services.nvd.nist.gov/rest/json/cves/2.0?" + q.Encode()
		path, src, err := f.Get(ctx, "nvd:runtime-"+component+"-history", raw, 32<<20, 6*time.Hour)
		var env nvdEnvelope
		if err == nil {
			b, readErr := os.ReadFile(path)
			if readErr != nil || json.Unmarshal(b, &env) != nil || env.Format != "NVD_CVE" || env.Start != page*1000 || env.Total < 0 || env.Start+len(env.Results) > env.Total || env.Results == nil || len(env.Results) > 1000 || len(env.Results) == 0 && env.Total > env.Start {
				f.invalidate(raw)
				src.State, src.Detail = "error", "NVD 历史分页或 JSON 无效"
				err = fmt.Errorf("invalid NVD page")
			}
		}
		src.Records = len(env.Results)
		if err == nil && expectedTotal >= 0 && env.Total != expectedTotal {
			f.invalidate(raw)
			for _, prior := range sources {
				f.invalidate(prior.URL)
			}
			src.State, src.Detail = "error", "NVD 跨页记录总数变化，需重新核对"
			err = fmt.Errorf("NVD total changed during pagination")
		}
		sources = append(sources, src)
		if err != nil || src.State != "ready" {
			detail = "NVD " + component + " 历史来源不可用或过期，未核对完成"
			break
		}
		count += len(env.Results)
		if expectedTotal < 0 {
			expectedTotal = env.Total
		}
		for _, item := range env.Results {
			c := item.CVE
			if !cvePattern.MatchString(c.ID) || c.Status == "Rejected" {
				continue
			}
			text, sev := "", "unknown"
			for _, d := range c.Descriptions {
				if d.Lang == "en" {
					text = d.Value
					break
				}
			}
			for _, k := range []string{"cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"} {
				if len(c.Metrics[k]) > 0 {
					sev = severity(c.Metrics[k][0].Data.Severity)
					break
				}
			}
			for _, g := range groups {
				fixed, published := "", []UpstreamRange{}
				unconditional, candidate, unsupported := false, false, false
				excluded := priorCVEs[c.ID] && len(c.Configurations) > 0
				versionExcluded := component == "nodejs" && priorCVEs[c.ID] && len(c.Configurations) > 0
				refs := []Reference{{URL: "https://nvd.nist.gov/vuln/detail/" + c.ID, Excerpt: clip(text, 6000), Retrieved: src.Retrieved, SHA256: src.SHA256, Published: c.Published, Updated: c.Updated}}
				for _, config := range c.Configurations {
					if versionExcluded {
						has, safe := nodeVersionScopeExcluded(config.Nodes, g.version)
						versionExcluded = !config.Negate && (config.Operator == "" || config.Operator == "OR" || config.Operator == "AND") && has && safe
					}
					seen, safe := runtimeExclusionNodes(config.Nodes, g.version, component)
					excluded = excluded && !config.Negate && (config.Operator == "" || config.Operator == "OR") && seen && safe
					hit, uncertain := runtimeCandidate(config.Nodes, g.version, component)
					candidate, unsupported = candidate || hit, unsupported || uncertain
					if !config.Negate && (config.Operator == "" || config.Operator == "OR") {
						ranges, rr := nvdRanges(config.Nodes, component, raw, src)
						published = append(published, ranges...)
						for _, rawRange := range ranges {
							r, valid := runtimeNVDRange(rawRange, component)
							if !valid {
								unsupported = true
								continue
							}
							if r.contains(g.version) {
								unconditional = true
								if r.Upper != "" && !r.UpperInclusive && releaseBranch(component, r.Upper) == releaseBranch(component, g.version) && (fixed == "" || CompareDeb(r.Upper, fixed) > 0) {
									fixed = r.Upper
								}
								refs = append(refs, rr...)
								break
							}
						}
					}
				}
				if unsupported {
					g.unscoped++
				}
				if !candidate {
					if versionExcluded && !excluded && !unsupported {
						refs = append(refs, nvdConfigurationReferences(c.Configurations, raw, src)...)
						findings = append(findings, bindRuntimeGroup(Finding{ID: identity("runtime-"+component, c.ID, g.version), Vulnerability: c.ID, Aliases: []string{c.ID}, Component: component, Ecosystem: "upstream", Installed: g.version, Status: "unknown", Severity: sev, Summary: clip(text, 2000), Reason: "当前版本已在 NVD 的非否定版本范围之外；仅用于复核来源冲突，修复结论仍须官方明确范围及本地证据", ReasonCode: "version_scope_excluded", Path: "upstream_runtime", AssetIDs: g.assets, DirectAssetIDs: g.assets, EvidenceIDs: g.evidence, References: refs}, g, s)...)
					}
					if excluded && !unsupported {
						rule, _ := json.Marshal(c.Configurations)
						refs = append(refs, Reference{URL: raw, SHA256: src.SHA256, Retrieved: src.Retrieved, Excerpt: clip(string(rule), 6000)})
						status, code, reason := "not_affected", "upstream_excluded", "本轮真实公告的全部无条件 PHP 版本范围均排除当前运行版本"
						stale := len(g.components) == 0 && (g.stale || g.oldMappings)
						if stale {
							status, code, reason = "unknown", "runtime_stale", "版本范围已排除磁盘版本，但旧文件映射或运行态尚未排除"
						}
						findings = append(findings, bindRuntimeGroup(Finding{ID: identity("runtime-"+component, c.ID, g.version), Vulnerability: c.ID, Aliases: []string{c.ID}, Component: component, Ecosystem: "upstream", Installed: g.version, Status: status, Severity: sev, Summary: clip(text, 2000), Reason: reason, ReasonCode: code, Path: "upstream_runtime", RuntimeStale: stale, AssetIDs: g.assets, DirectAssetIDs: g.assets, EvidenceIDs: g.evidence, References: refs, Conditions: []Condition{}}, g, s)...)
					}
					if unsupported {
						refs = append(refs, nvdConfigurationReferences(c.Configurations, raw, src)...)
						findings = append(findings, bindRuntimeGroup(Finding{ID: identity("runtime-"+component, c.ID, g.version), Vulnerability: c.ID, Aliases: []string{c.ID}, Component: component, Ecosystem: "upstream", Installed: g.version, Status: "unknown", Severity: sev, Summary: clip(text, 2000), Reason: "公告涉及本组件，但版本范围语法尚不能可靠解析；保留为待核验，未把范围错误当成未命中", ReasonCode: "range_unverified", Path: "upstream_runtime", AssetIDs: g.assets, EvidenceIDs: g.evidence, References: refs}, g, s)...)
					}
					continue
				}
				status, code, reason := "unknown", "configuration_unverified", "公告包含平台、扩展或配置条件，尚未确认本机满足；不能据此认定可利用或安全"
				if component == "nodejs" {
					code = "version_hit_condition_unverified"
					refs = append(refs, nvdConfigurationReferences(c.Configurations, raw, src)...)
				}
				if unconditional {
					status, code, reason = "suspected", "upstream_match", "运行 PHP 版本命中 NVD 上游范围；自编译组件可能带有本地补丁，配置及可利用性待核验"
					if fixed == "" {
						fixed = otherBranchFixes(published, component, g.version)
					}
				}
				if len(g.components) == 0 && g.stale && unconditional {
					status, code, reason = "unknown", "runtime_stale", "PHP 二进制版本命中公告候选，但进程仍映射已替换的动态库或运行态不完整；应安排重启后复扫，不能据磁盘升级认定已修复"
				}
				conditions := []Condition{{Description: "本地补丁、扩展及运行配置适用性尚待确认", Status: "unknown", EvidenceIDs: g.evidence}}
				if len(g.components) == 0 && g.oldMappings {
					conditions = append(conditions, Condition{Description: "进程仍映射已替换的动态库或映射采集不完整，应安排重启后复扫；此项与 PHP ELF 版本分别核验", Status: "unknown", EvidenceIDs: g.evidence})
				}
				findings = append(findings, bindRuntimeGroup(Finding{ID: identity("runtime-"+component, c.ID, g.version), Vulnerability: c.ID, Aliases: []string{c.ID}, Component: component, Ecosystem: "upstream", Installed: g.version, Fixed: fixed, Status: status, Severity: sev, Summary: clip(text, 2000), Reason: reason, ReasonCode: code, Path: "upstream_runtime", NVDPositiveObserved: component == "nodejs" && candidate, RuntimeStale: len(g.components) == 0 && g.stale && unconditional, AssetIDs: g.assets, DirectAssetIDs: g.assets, EvidenceIDs: g.evidence, References: refs, Conditions: conditions, Remediation: "核对 PHP 官方安全修复与本地补丁；更新到受支持的安全版本并安排重启。修复前限制 Web 暴露、监测探测，变更后复扫"}, g, s)...)
			}
		}
		if env.Start+len(env.Results) >= env.Total {
			complete = true
			break
		}
		if len(env.Results) != 1000 {
			detail = "NVD 返回不连续分页，历史核对不完整"
			break
		}
		select {
		case <-ctx.Done():
			detail = "NVD 历史查询被中断"
		case <-time.After(6 * time.Second):
		}
		if ctx.Err() != nil {
			break
		}
	}
	if !complete {
		for i := range findings {
			if findings[i].Status == "not_affected" {
				findings[i].Status, findings[i].ReasonCode, findings[i].Reason = "unknown", "feed_unavailable", "本轮上游查询未完整完成，不能确认修复"
			}
		}
	}
	for _, g := range groups {
		state := "unchecked"
		if complete {
			state, detail = "checked", "已完成 PHP CPE 全历史查询和确定性版本比对；零命中也不证明没有未知漏洞或条件漏洞"
		}
		groupDetail := detail
		if g.unscoped > 0 {
			groupDetail += fmt.Sprintf("；%d 条公告缺少可解析的明确版本范围，适用性未核对，相关记录保留为待核验", g.unscoped)
			if complete {
				state = "checked_with_gaps"
			}
		}
		if g.oldMappings {
			groupDetail += "；进程仍映射旧库或运行态不完整，应安排重启后复扫"
		}
		facts := map[string]string{}
		if complete {
			facts["query_complete"] = "true"
		}
		coverage = append(coverage, Coverage{Kind: "runtime_query", Path: "upstream_runtime", Component: component, Version: g.version, AssetIDs: g.assets, RuntimeComponentIDs: g.components, TargetKeys: g.targets, EvidenceIDs: g.evidence, CollectedAt: s.CollectedAt, State: state, Detail: groupDetail, Records: count, Facts: facts})
	}
	label := map[string]string{"php": "PHP", "python": "Python", "nodejs": "Node.js"}[component]
	for i := range findings {
		findings[i].Reason = strings.ReplaceAll(findings[i].Reason, "PHP", label)
		findings[i].Remediation = strings.ReplaceAll(findings[i].Remediation, "PHP", label)
		for j := range findings[i].Conditions {
			findings[i].Conditions[j].Description = strings.ReplaceAll(findings[i].Conditions[j].Description, "PHP", label)
		}
	}
	for i := range coverage {
		coverage[i].Detail = strings.ReplaceAll(coverage[i].Detail, "PHP", label)
	}
	return findings, sources, coverage
}

// Only simple, fully understood PHP-only OR ranges can prove exclusion. A
// negation, conditional product or unknown syntax cannot certify a repair.
func phpExclusionNodes(nodes []nvdNode, version string) (seen, safe bool) {
	return runtimeExclusionNodes(nodes, version, "php")
}

func runtimeExclusionNodes(nodes []nvdNode, version, component string) (seen, safe bool) {
	safe = true
	for _, node := range nodes {
		if node.Negate || node.Operator != "" && node.Operator != "OR" {
			return false, false
		}
		for _, match := range node.Matches {
			parts := strings.Split(match.Criteria, ":")
			if !match.Vulnerable || len(parts) != 13 || parts[2] != "a" || parts[3]+":"+parts[4] != runtimeProducts[component] {
				return false, false
			}
			ranges, _ := nvdRanges([]nvdNode{{Matches: []nvdMatch{match}}}, component, "", Source{})
			if len(ranges) == 0 {
				return false, false
			}
			seen = true
			for _, rawRange := range ranges {
				r, valid := runtimeNVDRange(rawRange, component)
				if !valid {
					return false, false
				}
				if r.contains(version) {
					safe = false
				}
			}
		}
		for _, children := range [][]nvdNode{node.Children, node.Nodes} {
			if len(children) == 0 {
				continue
			}
			childSeen, childSafe := runtimeExclusionNodes(children, version, component)
			seen = seen || childSeen
			safe = safe && childSeen && childSafe
		}
	}
	return
}

// Collect candidates through conditional/negated branches too, but do not turn
// those branches into a positive applicability verdict. Unknown CPE syntax and
// unconstrained versions are candidates requiring review, never a clean bill.
func phpCandidate(nodes []nvdNode, version string) (hit, unknown bool) {
	return runtimeCandidate(nodes, version, "php")
}

func runtimeCandidate(nodes []nvdNode, version, component string) (hit, unknown bool) {
	for _, n := range nodes {
		for _, m := range n.Matches {
			parts := strings.Split(m.Criteria, ":")
			if !m.Vulnerable || len(parts) < 5 || parts[2] != "a" || parts[3]+":"+parts[4] != runtimeProducts[component] {
				continue
			}
			copy := m
			if len(parts) == 13 {
				parts[6], parts[7], parts[8], parts[9], parts[10], parts[11], parts[12] = "*", "*", "*", "*", "*", "*", "*"
				copy.Criteria = strings.Join(parts, ":")
			}
			ranges, _ := nvdRanges([]nvdNode{{Matches: []nvdMatch{copy}}}, component, "", Source{})
			if len(ranges) == 0 {
				unknown = true
			}
			for _, rawRange := range ranges {
				r, valid := runtimeNVDRange(rawRange, component)
				if !valid {
					unknown = true
					if component == "nodejs" {
						hit = hit || nodePartialUpperDefiniteHit(rawRange, version)
					}
					continue
				}
				hit = hit || r.contains(version)
			}
		}
		h, u := runtimeCandidate(n.Children, version, component)
		hit, unknown = hit || h, unknown || u
		h, u = runtimeCandidate(n.Nodes, version, component)
		hit, unknown = hit || h, unknown || u
	}
	return
}

// Keep recent/pre-CPE discovery, but do not display the same runtime candidate
// twice or spend model quota repeating its already established version match.
func withoutRuntimeDuplicates(ads []Advisory, findings []Finding) []Advisory {
	out := []Advisory{}
	for _, ad := range ads {
		covered := map[string]bool{}
		if ad.Component == "php" && len(ad.Versions) == 0 {
			for _, f := range findings {
				if f.Vulnerability == ad.ID {
					for _, id := range f.AssetIDs {
						covered[id] = true
					}
				}
			}
		}
		all := len(ad.AssetIDs) > 0
		for _, id := range ad.AssetIDs {
			all = all && covered[id]
		}
		if !all {
			out = append(out, ad)
		}
	}
	return out
}

package vuln

import (
	"context"
	"encoding/json"
	"net/url"
	"sort"
	"strings"
	"time"

	"donghuang/internal/inventory"
	"donghuang/internal/workload"
)

type appSubject struct {
	dependency   inventory.AppDependency
	environments []inventory.AppEnvironment
}

func applicationSubjects(s inventory.Snapshot) []appSubject {
	byID := map[string]*appSubject{}
	for _, e := range s.AppEnvironments {
		for _, d := range e.Dependencies {
			if d.ID == "" || e.ID == "" {
				continue
			}
			sub := byID[d.ID]
			if sub == nil {
				sub = &appSubject{dependency: d}
				byID[d.ID] = sub
			} else if sub.dependency.Version != d.Version || sub.dependency.EvidenceID != d.EvidenceID {
				sub.dependency.State = "conflict"
			}
			sub.environments = append(sub.environments, e)
		}
	}
	keys := []string{}
	for k := range byID {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := []appSubject{}
	for _, k := range keys {
		out = append(out, *byID[k])
	}
	return out
}

func (sub appSubject) queryable() bool {
	d := sub.dependency
	_, ok := appVersionCompare(d.Ecosystem, d.Version, d.Version)
	return ok && d.State == "collected" && d.EvidenceID != "" && d.NormalizedName != "" && d.Origin != "distribution" && d.Origin != "distribution_candidate" && d.Origin != "non_index"
}

func (sub appSubject) finding(id string) Finding {
	d := sub.dependency
	f := Finding{ID: identity("osv-app-v1", id, d.ID), Vulnerability: id, Component: d.NormalizedName, Ecosystem: d.Ecosystem, Installed: d.Version, Path: "osv", SubjectKind: "application_installation", Status: "unknown", DiskAssessment: "unknown", RuntimeAssessment: "unverified", AppInstallationID: d.ID, AppInstallationPath: d.Path, AppOrigin: d.Origin, AppEnvironmentIDs: []string{}, EvidenceIDs: []string{d.EvidenceID}, AssetIDs: []string{}, DirectAssetIDs: []string{}, RuntimeTargetKeys: []string{d.ID}, Conditions: []Condition{{Description: "安装元数据不是包内容真实性或已加载代码证明；运行搜索路径另行核验", Status: "unknown", EvidenceIDs: []string{d.EvidenceID}}}, Remediation: "核对本安装位置的来源和修复版本；更新该环境并安排重启相关应用，保留运行与业务复测证据"}
	for _, e := range sub.environments {
		f.AppEnvironmentIDs = appendUnique(f.AppEnvironmentIDs, e.ID)
		f.EvidenceIDs = appendUnique(f.EvidenceIDs, e.EvidenceID)
	}
	return f
}

func appQueryKey(d inventory.AppDependency) string {
	return d.Ecosystem + "\x00" + d.NormalizedName + "\x00" + d.Version
}

// One remote query per version; conclusions, history and old-process obligations
// are split back to actual installation identities before any result is emitted.
func (f *Fetcher) OSVApplications(ctx context.Context, s inventory.Snapshot, previous []Finding) ([]Finding, []Source, []Coverage, int, []string) {
	if ctx.Err() != nil {
		return nil, nil, nil, 0, []string{"OSV应用复核已中断；未发布新的结论"}
	}
	subjects := applicationSubjects(s)
	findings, sources, coverage, warnings := []Finding{}, []Source{}, []Coverage{}, []string{}
	byQuery := map[string][]appSubject{}
	present := map[string]bool{}
	oldByInstall := map[string][]Finding{}
	oldLookup := map[string]map[string]Finding{}
	for _, old := range previous {
		if old.Path == "osv" && old.AppInstallationID != "" {
			oldByInstall[old.AppInstallationID] = append(oldByInstall[old.AppInstallationID], old)
			if oldLookup[old.AppInstallationID] == nil {
				oldLookup[old.AppInstallationID] = map[string]Finding{}
			}
			oldLookup[old.AppInstallationID][old.Vulnerability] = old
		}
	}
	for _, sub := range subjects {
		d := sub.dependency
		present[d.ID] = true
		if sub.queryable() {
			byQuery[appQueryKey(d)] = append(byQuery[appQueryKey(d)], sub)
			continue
		}
		detail := "安装元数据版本、身份或来源未核验，未执行公共包范围匹配"
		if d.Origin == "distribution" {
			detail = "发行版管理的依赖，不能套用公共索引版本忽略回补"
		}
		if d.Origin == "distribution_candidate" {
			detail = "安装位于发行版依赖目录，但包归属未核验；暂不以公共索引范围覆盖可能的发行版回补"
		}
		if d.Origin == "non_index" {
			detail = "本地、VCS或直接URL安装，不把同名公共包公告当作此安装的确定结论"
		}
		coverage = append(coverage, Coverage{Kind: "application_query", Path: "osv", ScopeKey: d.ID, Component: d.NormalizedName, Ecosystem: d.Ecosystem, Version: d.Version, State: "unchecked", Detail: detail, EvidenceIDs: []string{d.EvidenceID}, CollectedAt: s.CollectedAt})
		for _, old := range oldByInstall[d.ID] {
			old.Status, old.DiskAssessment, old.ReasonCode, old.Reason = "unknown", "unknown", "app_evidence_unverified", detail
			findings = append(findings, old)
		}
	}
	keys := []string{}
	for k := range byQuery {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	type detailResult struct {
		ad     osvRecord
		source Source
		valid  bool
	}
	details := map[string]detailResult{}
	freshDetails, historicalDetails := 0, 0
	getDetail := func(id string, fresh bool) detailResult {
		if d, ok := details[id]; ok {
			return d
		}
		if fresh && freshDetails >= 256 || !fresh && historicalDetails >= 256 {
			warnings = appendUnique(warnings, "公告详情达到本轮分配预算；为本轮命中和历史复核分别保留256项，未复核部分保持未知")
			return detailResult{source: Source{State: "partial", Detail: "OSV公告详情达到本类256项预算（本轮总预算512项）"}}
		}
		if fresh {
			freshDetails++
		} else {
			historicalDetails++
		}
		raw := "https://api.osv.dev/v1/vulns/" + url.PathEscape(id)
		file, source, err := f.Get(ctx, "osv-detail", raw, 2<<20, 6*time.Hour)
		d := detailResult{source: source}
		if err == nil && source.State == "ready" {
			b, e := workload.ReadFile(ctx, file, 2<<20)
			// The existing bounded catalog decoder also validates arbitrary JSON
			// object keys; reuse its duplicate/depth/token checks for OSV records.
			_, strictErr := decodeNodeCatalog(b)
			if e == nil && strictErr == nil && json.Unmarshal(b, &d.ad) == nil && d.ad.ID == id && len(d.ad.Affected) > 0 && len(d.ad.Affected) <= 256 {
				d.valid = true
			} else {
				d.source.State = "error"
				d.source.Detail = "OSV 公告结构未通过校验"
				f.invalidate(raw)
			}
		}
		details[id] = d
		sources = append(sources, d.source)
		return d
	}
	for start := 0; start < len(keys); start += 50 {
		if ctx.Err() != nil {
			return nil, sources, nil, len(subjects), []string{"OSV应用复核已中断；未发布新的结论"}
		}
		batch := keys[start:min(start+50, len(keys))]
		queries := make([]osvQuery, len(batch))
		ids := make([]map[string]bool, len(batch))
		finished := make([]bool, len(batch))
		for i, key := range batch {
			d := byQuery[key][0].dependency
			queries[i].Package.Name = d.NormalizedName
			queries[i].Package.Ecosystem = d.Ecosystem
			queries[i].Version = d.Version
			ids[i] = map[string]bool{}
		}
		complete := false
		invalidBatch := false
		var querySource Source
		for page := 0; page < 5; page++ {
			if ctx.Err() != nil {
				return nil, sources, nil, len(subjects), []string{"OSV应用复核已中断；未发布新的结论"}
			}
			var result struct {
				Results []osvResult `json:"results"`
			}
			source, err := f.PostJSON(ctx, "https://api.osv.dev/v1/querybatch", map[string]any{"queries": queries}, &result)
			querySource = source
			if err != nil || len(result.Results) != len(batch) || source.State != "ready" {
				source.State = "error"
				source.Detail = "OSV批量查询未完成或响应数量不符"
				sources = append(sources, source)
				break
			}
			sources = append(sources, source)
			complete = true
			for i, r := range result.Results {
				if finished[i] {
					continue
				}
				for _, v := range r.Vulns {
					if v.ID == "" || len(v.ID) > 120 || strings.ContainsAny(v.ID, "/\\\x00") || len(ids[i]) >= 512 {
						invalidBatch = true
						continue
					}
					ids[i][v.ID] = true
				}
				queries[i].PageToken = r.Next
				finished[i] = r.Next == ""
				complete = complete && finished[i]
			}
			if invalidBatch {
				complete = false
				break
			}
			if complete {
				break
			}
		}
		for i, key := range batch {
			for _, sub := range byQuery[key] {
				if ctx.Err() != nil {
					return nil, sources, nil, len(subjects), []string{"OSV应用复核已中断；未发布新的结论"}
				}
				d := sub.dependency
				c := Coverage{Kind: "application_query", Path: "osv", ScopeKey: d.ID, Component: d.NormalizedName, Ecosystem: d.Ecosystem, Version: d.Version, State: "unchecked", Detail: "OSV查询未完整完成，不据缺失结果确认修复", EvidenceIDs: []string{d.EvidenceID}, CollectedAt: s.CollectedAt, Records: len(ids[i])}
				if complete {
					c.State, c.Detail = "checked", "已查询此安装元数据版本；来源真实性和运行搜索路径独立显示"
					c.Facts = map[string]string{"query_complete": "true", "advisory_details": "checked"}
				}
				coverage = append(coverage, c)
				if !complete {
					for _, old := range oldByInstall[d.ID] {
						old.Status, old.DiskAssessment, old.ReasonCode, old.Reason = "unknown", "unknown", "feed_unavailable", c.Detail
						findings = append(findings, old)
					}
					continue
				}
				wanted := map[string]bool{}
				for id := range ids[i] {
					wanted[id] = true
				}
				for _, old := range oldByInstall[d.ID] {
					wanted[old.Vulnerability] = true
				}
				ordered := []string{}
				for id := range wanted {
					ordered = append(ordered, id)
				}
				sort.Slice(ordered, func(a, b int) bool {
					ah, bh := ids[i][ordered[a]], ids[i][ordered[b]]
					if ah != bh {
						return ah
					}
					return ordered[a] < ordered[b]
				})
				for _, id := range ordered {
					if ctx.Err() != nil {
						return nil, sources, nil, len(subjects), []string{"OSV应用复核已中断；未发布新的结论"}
					}
					if len(findings) >= 4096 {
						coverage[len(coverage)-1].State = "unchecked"
						coverage[len(coverage)-1].Detail = "本轮安装位置漏洞结果达到4096项预算，待后续扫描"
						coverage[len(coverage)-1].Facts["advisory_details"] = "partial"
						warnings = appendUnique(warnings, "安装位置漏洞结果达到单轮预算，未评估部分保持待核验")
						break
					}
					row := sub.finding(id)
					row.AppRootEnvironmentIDs = appRootLocations(sub, s)
					detail := getDetail(id, ids[i][id])
					if !detail.valid {
						coverage[len(coverage)-1].State = "checked_with_gaps"
						coverage[len(coverage)-1].Detail = "版本查询已完成，但部分命中或历史公告详情未能核验，适用性仍待确认"
						coverage[len(coverage)-1].Facts["advisory_details"] = "partial"
					}
					if old, ok := oldLookup[d.ID][id]; ok {
						row.Severity, row.Summary = old.Severity, old.Summary
						row.References = append([]Reference{}, old.References...)
					}
					row.ReasonCode, row.Reason = "app_advisory_unverified", "查询命中或历史问题尚缺完整公告范围证据"
					if detail.valid {
						ad := detail.ad
						row.Aliases, row.Severity, row.Summary = ad.Aliases, severity(ad.Database.Severity), clip(ad.Summary, 1000)
						assessment, fixes := osvAppStatus(ad, d.Ecosystem, d.NormalizedName, d.Version)
						// A query/detail contradiction is evidence of uncertain applicability.
						if ids[i][id] && assessment == "not_affected" {
							assessment = "unknown"
							row.ReasonCode = "app_source_conflict"
						}
						row.DiskAssessment = assessment
						row.Fixed = strings.Join(fixes, " / ")
						row.References = []Reference{{URL: detail.source.URL, SHA256: detail.source.SHA256, Retrieved: detail.source.Retrieved, Published: ad.Published, Updated: ad.Modified, Excerpt: clip(ad.Details, 4000)}}
						ranges, _ := json.Marshal(ad.Affected)
						row.References = append(row.References, Reference{URL: detail.source.URL, SHA256: detail.source.SHA256, Retrieved: detail.source.Retrieved, Title: "实际公告包标识及版本范围", Excerpt: clip(string(ranges), 6000)})
						if assessment == "affected" {
							row.Status, row.ReasonCode, row.Reason = "suspected", "app_metadata_match", "此安装元数据版本命中公共公告；包内容来源、加载状态和业务触发条件仍需核验"
							if d.Origin == "index_metadata" {
								row.Status = "affected"
								row.Reason = "索引安装元数据版本命中公告范围；内容真实性及业务触发条件仍需核验"
							}
						} else if assessment == "not_affected" {
							row.ReasonCode, row.Reason = "app_disk_excluded", "此安装元数据版本已在原公告明确范围之外；尚未证明所有运行搜索路径和已加载代码均已更新"
						}
					}
					row.RuntimeObservations = appRuntimeObservations(sub, s)
					for _, o := range row.RuntimeObservations {
						row.RuntimeProcesses = appendUnique(row.RuntimeProcesses, o.Process)
					}
					for _, e := range sub.environments {
						if e.PositionState != "complete" && row.DiskAssessment == "not_affected" {
							row.DiskAssessment = "unknown"
							row.ReasonCode, row.Reason = "app_collection_incomplete", "安装位置采集不完整，不能用部分元数据确认排除"
						}
					}
					row.References = append(row.References, Reference{URL: querySource.URL, SHA256: querySource.SHA256, Retrieved: querySource.Retrieved, Excerpt: "精确版本查询：" + d.Ecosystem + "/" + d.NormalizedName + "@" + d.Version})
					findings = append(findings, row)
				}
			}
		}
	}
	emitted := map[string]bool{}
	for _, row := range findings {
		emitted[row.ID] = true
	}
	for _, old := range previous {
		if old.Path != "osv" {
			continue
		}
		if old.AppInstallationID == "" {
			old.Status, old.ReasonCode, old.Reason = "unknown", "legacy_app_subject", "历史记录缺少独立安装位置身份；保留原风险待复核，不借用其他环境的升级结果"
			findings = append(findings, old)
		} else if !present[old.AppInstallationID] {
			old.Status, old.DiskAssessment, old.ReasonCode, old.Reason = "unknown", "unknown", "evidence_missing", "本轮未采集到原安装位置，缺失不能证明修复"
			old.AppLocationCandidates = appLocationCandidates(old, subjects, s)
			if len(old.AppLocationCandidates) > 0 {
				old.ReasonCode, old.Reason = "app_location_changed", "原位置本轮未见，同一已采集根环境发现同名包的新位置候选；需核对位置变更，不据此认定原风险已修复"
			}
			findings = append(findings, old)
		} else if !emitted[old.ID] {
			old.Status, old.DiskAssessment, old.ReasonCode, old.Reason = "unknown", "unknown", "app_budget_unassessed", "本轮安装位置复核未完成或达到预算，保留原问题等待后续核对"
			findings = append(findings, old)
		}
	}
	if s.AppCollection == nil || s.AppCollection.State != "complete" {
		warnings = append(warnings, "应用环境仅覆盖已观测进程路径且存在采集缺口；没有结果不等于没有漏洞")
	}
	return findings, sources, coverage, len(subjects), warnings
}

func appRuntimeObservations(sub appSubject, s inventory.Snapshot) []RuntimeObservation {
	out := []RuntimeObservation{}
	for _, e := range sub.environments {
		for _, p := range e.StaleProcesses {
			out = appendRuntimeObservation(out, RuntimeObservation{Process: p.ProcessKey, LivenessKey: p.LivenessKey, BootID: p.BootID, Version: sub.dependency.Version, TargetKey: sub.dependency.ID, Method: "environment_deleted_mapping"})
		}
		for _, a := range e.Associations {
			if a.Kind == "discovery_only" || a.ProcessKey == "" {
				continue
			}
			out = appendRuntimeObservation(out, RuntimeObservation{Process: a.ProcessKey, LivenessKey: a.LivenessKey, BootID: a.BootID, Version: sub.dependency.Version, TargetKey: sub.dependency.ID, Method: "candidate_environment_metadata"})
		}
	}
	return out
}

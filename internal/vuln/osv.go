package vuln

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"

	"donghuang/internal/inventory"
	"donghuang/internal/workload"
)

type osvQuery struct {
	Package struct {
		Name      string `json:"name"`
		Ecosystem string `json:"ecosystem"`
	} `json:"package"`
	Version   string `json:"version"`
	PageToken string `json:"page_token,omitempty"`
}
type osvResult struct {
	Vulns []struct {
		ID       string `json:"id"`
		Modified string `json:"modified"`
	} `json:"vulns"`
	Next string `json:"next_page_token"`
}
type osvRecord struct {
	ID        string   `json:"id"`
	Summary   string   `json:"summary"`
	Details   string   `json:"details"`
	Aliases   []string `json:"aliases"`
	Published string   `json:"published"`
	Modified  string   `json:"modified"`
	Withdrawn string   `json:"withdrawn"`
	Database  struct {
		Severity string `json:"severity"`
	} `json:"database_specific"`
	Affected []struct {
		Package struct {
			Name      string `json:"name"`
			Ecosystem string `json:"ecosystem"`
		} `json:"package"`
		Ranges   []osvRange `json:"ranges"`
		Versions []string   `json:"versions"`
	} `json:"affected"`
}
type osvRange struct {
	Type   string     `json:"type"`
	Events []osvEvent `json:"events"`
}
type dependencyGroup struct {
	Dependency inventory.Dependency
	Assets     []string
	Evidence   []string
}

func exactDependencies(s inventory.Snapshot) ([]dependencyGroup, int) {
	m := map[string]*dependencyGroup{}
	declared := map[string]bool{}
	for _, a := range s.Assets {
		for _, d := range a.Dependencies {
			if d.VersionKind != "installed" {
				declared[d.Ecosystem+"/"+d.Name] = true
				continue
			}
			key := d.Ecosystem + "/" + d.Name + "/" + d.Version
			g := m[key]
			if g == nil {
				g = &dependencyGroup{Dependency: d, Assets: []string{}, Evidence: []string{}}
				m[key] = g
			}
			g.Assets = appendUnique(g.Assets, a.ID)
			g.Evidence = appendUnique(g.Evidence, d.Evidence)
		}
	}
	keys := []string{}
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := []dependencyGroup{}
	for _, k := range keys {
		g := *m[k]
		g.Assets = g.Assets[:len(g.Assets):len(g.Assets)]
		g.Evidence = g.Evidence[:len(g.Evidence):len(g.Evidence)]
		out = append(out, g)
	}
	return out, len(declared)
}
func appendUnique(a []string, s string) []string {
	for _, x := range a {
		if x == s {
			return a
		}
	}
	return append(a, s)
}
func (f *Fetcher) OSV(ctx context.Context, s inventory.Snapshot, previous []Finding) ([]Finding, []Source, int, []string) {
	if s.AppCollection != nil {
		findings, sources, _, count, warnings := f.OSVApplications(ctx, s, previous)
		return findings, sources, count, warnings
	}
	legacy, unresolved := []Finding{}, []Finding{}
	for _, old := range previous {
		if old.AppInstallationID != "" {
			old.Status, old.DiskAssessment, old.ReasonCode, old.Reason = "unknown", "unknown", "evidence_missing", "本轮缺少应用环境采集回执；不使用旧资产依赖匹配替代独立安装的判断"
			unresolved = append(unresolved, old)
		} else {
			legacy = append(legacy, old)
		}
	}
	findings, sources, count, warnings := f.osvLegacy(ctx, s, legacy)
	return append(findings, unresolved...), sources, count, warnings
}

func (f *Fetcher) osvLegacy(ctx context.Context, s inventory.Snapshot, previous []Finding) ([]Finding, []Source, int, []string) {
	if ctx.Err() != nil {
		return nil, nil, 0, []string{"OSV复核已中断"}
	}
	groups, declared := exactDependencies(s)
	findings := []Finding{}
	sources := []Source{}
	warnings := []string{}
	if declared > 0 {
		warnings = append(warnings, fmt.Sprintf("%d 项依赖只有声明版本，未将其当成实际安装版本", declared))
	}
	for start := 0; start < len(groups); start += 50 {
		if ctx.Err() != nil {
			return nil, sources, len(groups), []string{"OSV复核已中断"}
		}
		end := min(start+50, len(groups))
		batch := groups[start:end]
		queries := make([]osvQuery, len(batch))
		for i, g := range batch {
			queries[i].Package.Name = g.Dependency.Name
			queries[i].Package.Ecosystem = g.Dependency.Ecosystem
			queries[i].Version = g.Dependency.Version
		}
		ids := make([]map[string]bool, len(batch))
		for i := range ids {
			ids[i] = map[string]bool{}
		}
		complete := false
		var querySource Source
		for page := 0; page < 5; page++ {
			if ctx.Err() != nil {
				return nil, sources, len(groups), []string{"OSV复核已中断"}
			}
			var result struct {
				Results []osvResult `json:"results"`
			}
			src, e := f.PostJSON(ctx, "https://api.osv.dev/v1/querybatch", map[string]any{"queries": queries}, &result)
			querySource = src
			if e != nil || len(result.Results) != len(batch) {
				src.State = "error"
				src.Detail = "OSV 批量查询失败或条目数量不符"
				sources = append(sources, src)
				break
			}
			next := false
			for i, r := range result.Results {
				for _, v := range r.Vulns {
					if v.ID != "" && len(v.ID) <= 120 {
						ids[i][v.ID] = true
					}
				}
				queries[i].PageToken = r.Next
				next = next || r.Next != ""
			}
			complete = !next
			if complete {
				break
			}
			if page == 4 {
				src.State = "partial"
				src.Detail = "OSV 分页达到单轮预算，未完成条目不做修复判定"
				sources = append(sources, src)
			}
		}
		if !complete {
			if ctx.Err() != nil {
				return nil, sources, len(groups), []string{"OSV复核已中断"}
			}
			warnings = append(warnings, "部分依赖 OSV 查询未完成；保留旧发现为待核验")
			for _, old := range previous {
				if old.Path == "osv" {
					for _, g := range batch {
						if old.Component == g.Dependency.Name && old.Ecosystem == g.Dependency.Ecosystem {
							old.Status = "unknown"
							old.Reason = "本轮 OSV 查询不完整，不能确认已修复"
							findings = append(findings, old)
							break
						}
					}
				}
			}
			continue
		}
		sources = append(sources, querySource)
		for i, g := range batch {
			if ctx.Err() != nil {
				return nil, sources, len(groups), []string{"OSV复核已中断"}
			}
			for id := range ids[i] {
				if ctx.Err() != nil {
					return nil, sources, len(groups), []string{"OSV复核已中断"}
				}
				raw := "https://api.osv.dev/v1/vulns/" + url.PathEscape(id)
				path, src, e := f.Get(ctx, "osv-detail", raw, 2<<20, 6*time.Hour)
				if e != nil {
					sources = append(sources, src)
					warnings = append(warnings, "OSV 公告详情获取失败："+id)
					findings = append(findings, missingOSV(id, g, querySource, "精确版本查询命中，但公告详情暂不可用"))
					continue
				}
				b, e := workload.ReadFile(ctx, path, 2<<20)
				var ad osvRecord
				if e != nil || json.Unmarshal(b, &ad) != nil || ad.ID != id {
					f.invalidate(raw)
					findings = append(findings, missingOSV(id, g, querySource, "精确版本查询命中，但公告详情未通过结构校验"))
					src.State = "error"
					src.Detail = "OSV 详情格式无效"
					sources = append(sources, src)
					continue
				}
				sources = append(sources, src)
				valid := false
				fixed := []string{}
				for _, a := range ad.Affected {
					if a.Package.Name == g.Dependency.Name && a.Package.Ecosystem == g.Dependency.Ecosystem {
						valid = true
						for _, r := range a.Ranges {
							if g.Dependency.Ecosystem == "npm" && r.Type == "SEMVER" {
								for _, fix := range relevantFixes(g.Dependency.Version, r) {
									fixed = appendUnique(fixed, fix)
								}
								continue
							}
							for _, v := range r.Events {
								if v.Fixed != "" {
									fixed = appendUnique(fixed, v.Fixed)
								}
							}
						}
					}
				}
				if !valid || ad.Withdrawn != "" {
					warnings = append(warnings, "OSV 已撤回或包标识不一致："+id)
					findings = append(findings, missingOSV(id, g, querySource, "查询结果与公告包标识或撤回状态不一致，等待复核"))
					continue
				}
				v := Finding{ID: identity(id, g.Dependency.Name, g.Dependency.Ecosystem), Vulnerability: id, Aliases: ad.Aliases, Component: g.Dependency.Name, Ecosystem: g.Dependency.Ecosystem, Installed: g.Dependency.Version, Fixed: strings.Join(fixed, " / "), Status: "affected", Severity: severity(ad.Database.Severity), Summary: clip(ad.Summary, 1000), Reason: "OSV 按实际安装的精确版本返回受影响；业务触发条件仍需核对", Path: "osv", AssetIDs: g.Assets, EvidenceIDs: g.Evidence, Conditions: []Condition{}, References: []Reference{{URL: raw, Published: ad.Published, Updated: ad.Modified, Retrieved: src.Retrieved, SHA256: src.SHA256, Excerpt: clip(ad.Details, 6000)}}, Remediation: "按公告选择当前发布分支的修复版本，更新锁文件与实际安装目录，重启应用后复扫"}
				if src.State != "ready" {
					v.Status = "unknown"
					v.Reason = "OSV 详情已过期，等待更新核验"
				}
				v.RuntimeProcesses = processIdentities(s, g.Assets)
				findings = append(findings, v)
			}
			for _, old := range previous {
				if old.Path == "osv" && old.Component == g.Dependency.Name && old.Ecosystem == g.Dependency.Ecosystem && !ids[i][old.Vulnerability] {
					changed := old.Installed != g.Dependency.Version
					old.Installed = g.Dependency.Version
					old.Status = "not_affected"
					old.Reason = "本轮 OSV 完整精确版本查询不再返回该漏洞"
					live := processIdentities(s, g.Assets)
					stillRunning := false
					priorProcesses := old.RuntimeProcesses
					if len(old.PendingRuntimeProcesses) > 0 {
						priorProcesses = nil
						for _, observation := range old.PendingRuntimeProcesses {
							priorProcesses = appendUnique(priorProcesses, observation.Process)
						}
					}
					for _, pid := range priorProcesses {
						for _, current := range live {
							stillRunning = stillRunning || pid == current
						}
					}
					if (changed || old.RuntimeStale) && stillRunning {
						old.Status = "unknown"
						old.RuntimeStale = true
						old.Reason = "磁盘依赖版本已修复，但升级前的应用进程仍在运行；重启应用后复扫"
					} else if s.Status == "partial" || s.Status == "error" {
						old.Status = "unknown"
						old.Reason = "本轮进程采集不完整，尚不能确认所有旧运行实例均已替换"
					} else {
						old.RuntimeStale = false
						old.RuntimeProcesses = live
					}
					old.AssetIDs = g.Assets
					old.EvidenceIDs = g.Evidence
					old.References = append(append([]Reference{}, old.References[:min(len(old.References), 1)]...), Reference{URL: querySource.URL, Retrieved: querySource.Retrieved, SHA256: querySource.SHA256, Excerpt: "精确版本查询：" + g.Dependency.Ecosystem + "/" + g.Dependency.Name + "@" + g.Dependency.Version + "；该漏洞未出现在完整结果中"})
					findings = append(findings, old)
				}
			}
		}
	}
	present := map[string]bool{}
	for _, g := range groups {
		present[g.Dependency.Ecosystem+"/"+g.Dependency.Name] = true
	}
	for _, old := range previous {
		if old.Path == "osv" && !present[old.Ecosystem+"/"+old.Component] {
			old.Status = "unknown"
			old.Reason = "本轮未能读取该依赖的实际安装元数据；缺失证据不能作为修复证明"
			for _, p := range processIdentities(s, old.AssetIDs) {
				for _, prior := range old.RuntimeProcesses {
					old.RuntimeStale = old.RuntimeStale || p == prior
				}
			}
			findings = append(findings, old)
		}
	}
	return findings, sources, len(groups), warnings
}

func missingOSV(id string, g dependencyGroup, src Source, reason string) Finding {
	g.Assets = g.Assets[:len(g.Assets):len(g.Assets)]
	g.Evidence = g.Evidence[:len(g.Evidence):len(g.Evidence)]
	return Finding{ID: identity(id, g.Dependency.Name, g.Dependency.Ecosystem), Vulnerability: id, Aliases: []string{id}, Component: g.Dependency.Name, Ecosystem: g.Dependency.Ecosystem, Installed: g.Dependency.Version, Status: "unknown", Severity: "unknown", Summary: "OSV 精确安装版本查询返回相关公告", Reason: reason, Path: "osv", AssetIDs: g.Assets, EvidenceIDs: g.Evidence, Conditions: []Condition{}, References: []Reference{{URL: src.URL, Retrieved: src.Retrieved, SHA256: src.SHA256, Excerpt: "查询返回公告 " + id + "；" + g.Dependency.Ecosystem + "/" + g.Dependency.Name + "@" + g.Dependency.Version}}, Remediation: "待公告详情恢复后重新扫描，期间核对包供应商的安全说明"}
}

func processIdentities(s inventory.Snapshot, assets []string) []string {
	out := []string{}
	wanted := map[string]bool{}
	for _, a := range assets {
		wanted[a] = true
	}
	for _, a := range s.Assets {
		if wanted[a.ID] {
			for _, p := range a.Processes {
				out = appendUnique(out, identity(fmt.Sprint(p.PID), p.StartTicks, strings.TrimSuffix(p.Executable, " (deleted)")))
			}
		}
	}
	return out
}

func validateOSVRecord(b []byte) error {
	var r osvRecord
	if json.Unmarshal(b, &r) != nil || r.ID == "" || len(r.Affected) == 0 {
		return errors.New("invalid OSV record")
	}
	return nil
}

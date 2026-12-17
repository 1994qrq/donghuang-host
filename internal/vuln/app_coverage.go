package vuln

import (
	"encoding/json"
	"strings"

	"donghuang/internal/inventory"
)

func findApplicationSubject(s inventory.Snapshot, id string) (appSubject, bool) {
	sub := appSubject{}
	for _, e := range s.AppEnvironments {
		for _, d := range e.Dependencies {
			if d.ID == id {
				if sub.dependency.ID != "" && (sub.dependency.Version != d.Version || sub.dependency.EvidenceID != d.EvidenceID) {
					return appSubject{}, false
				}
				sub.dependency = d
				sub.environments = append(sub.environments, e)
			}
		}
	}
	return sub, sub.dependency.ID != ""
}

func applicationCoverage(s inventory.Snapshot, f *Finding, sources map[string]bool) Coverage {
	c := Coverage{Kind: "application_assessment", ScopeKey: f.AppInstallationID, Path: "osv", Component: f.Component, Ecosystem: f.Ecosystem, Version: f.Installed, CollectedAt: s.CollectedAt, State: "unchecked", Records: 1, EvidenceIDs: append([]string{}, f.EvidenceIDs...), TargetKeys: []string{f.AppInstallationID}}
	sub, found := findApplicationSubject(s, f.AppInstallationID)
	gaps := []string{}
	if !found || s.AppCollection == nil || sub.dependency.Version != f.Installed || sub.dependency.State != "collected" || !containsString(f.EvidenceIDs, sub.dependency.EvidenceID) {
		gaps = append(gaps, "本轮安装位置证据不完整或与结论不一致")
		c.ReasonCode = "installation_unverified"
		f.DiskAssessment = "unknown"
	} else {
		f.RuntimeObservations = appRuntimeObservations(sub, s)
		for _, e := range sub.environments {
			if e.DeletedMappingObserved {
				f.RuntimeAssessment = "stale"
				f.RuntimeStale = true
				gaps = appendUnique(gaps, "仍观测到已删除的扩展模块映射")
			}
			if e.PositionState != "complete" {
				gaps = appendUnique(gaps, "安装目录采集存在缺口")
			}
			if e.SearchPathState != "complete" {
				gaps = appendUnique(gaps, "运行搜索路径未完整核验")
			}
			if containsString(e.SearchPathGaps, "association_count_budget") {
				gaps = appendUnique(gaps, "运行关联达到保留上限；该安装的进程候选尚未完整保留")
				f.Conditions = append(f.Conditions, Condition{Description: "运行关联保留达到预算，不以现有进程清单证明全部旧代码退出", Status: "unknown", EvidenceIDs: []string{e.EvidenceID}})
			}
			for _, a := range e.Associations {
				if a.Kind != "discovery_only" && a.RuntimeState == "stale" {
					f.RuntimeAssessment = "stale"
					f.RuntimeStale = true
				}
			}
		}
	}
	if len(f.PendingRuntimeProcesses) > 0 {
		f.RuntimeAssessment = "stale"
		f.RuntimeStale = true
		gaps = appendUnique(gaps, "旧关联实例尚未排除")
	}
	if !inventory.CollectionComplete(s, "processes", "app_environments") {
		gaps = appendUnique(gaps, "本轮进程或环境发现覆盖存在缺口")
	}
	for _, ref := range f.References {
		if sources[ref.SHA256] && !ref.Retrieved.IsZero() {
			c.SourceHashes = appendUnique(c.SourceHashes, ref.SHA256)
		}
	}
	if len(c.SourceHashes) == 0 {
		gaps = appendUnique(gaps, "本轮没有可用公告回执")
		f.DiskAssessment = "unknown"
	}
	if len(gaps) == 0 {
		c.State, c.Detail = "checked", "安装位置与运行覆盖已核对"
	} else {
		c.Detail = strings.Join(gaps, "；")
		if c.ReasonCode == "" {
			switch {
			case len(c.SourceHashes) == 0:
				c.ReasonCode = "source_unverified"
			case f.RuntimeStale || len(f.PendingRuntimeProcesses) > 0:
				c.ReasonCode = "runtime_unverified"
			default:
				c.ReasonCode = "application_assessment"
			}
		}
	}
	// No candidate association or metadata-only exclusion may turn into an
	// application repair certificate. Runtime proof must be explicit.
	if f.Status == "not_affected" && (c.State != "checked" || f.RuntimeAssessment != "verified") {
		f.Status, f.ReasonCode, f.Reason = "unknown", "app_runtime_unverified", "安装元数据范围已核对，运行代码和搜索路径仍需独立复测"
	}
	c.Facts = map[string]string{"disk_assessment": f.DiskAssessment, "runtime_assessment": f.RuntimeAssessment, "origin": f.AppOrigin}
	b, _ := json.Marshal(c)
	c.ID = identity("app-coverage-v1", string(b))
	return c
}

package hostagent

import (
	"donghuang/internal/inventory"
	"donghuang/internal/vuln"
	"net/http"
	"sort"
	"strings"
	"time"
)

type runtimeVersionItem struct {
	Version string `json:"version"`
	State   string `json:"state"`
	Kind    string `json:"kind"`
}

type runtimeInventoryItem struct {
	ID            string               `json:"id"`
	Component     string               `json:"component"`
	Executable    string               `json:"executable"`
	State         string               `json:"state"`
	ScopeClass    string               `json:"scope_class"`
	Ownership     string               `json:"ownership"`
	Versions      []runtimeVersionItem `json:"versions"`
	InstanceCount int                  `json:"instance_count"`
	AssetCount    int                  `json:"asset_count"`
	ListenerState string               `json:"listener_state"`
	Gaps          []string             `json:"gaps"`
	QueryState    string               `json:"query_state"`
	QueryDetail   string               `json:"query_detail"`
	KnownRisks    int                  `json:"known_risks"`
}

type runtimeLinkedAsset struct {
	ID        string `json:"id"`
	Protocol  string `json:"protocol"`
	Address   string `json:"address"`
	Port      uint16 `json:"port"`
	BindScope string `json:"bind_scope"`
}

type runtimeFindingItem struct {
	ID            string `json:"id"`
	Vulnerability string `json:"vulnerability"`
	Installed     string `json:"installed_version"`
	Status        string `json:"status"`
	Severity      string `json:"severity"`
	Reason        string `json:"reason"`
}

func runtimeRiskCounts(scan vuln.Snapshot) map[string]int {
	seen := map[string]map[string]bool{}
	for i := range scan.Findings {
		f := &scan.Findings[i]
		if len(f.RuntimeComponentIDs) == 0 || !vuln.NeedsAction(*f) {
			continue
		}
		for _, id := range f.RuntimeComponentIDs {
			if seen[id] == nil {
				seen[id] = map[string]bool{}
			}
			seen[id][f.Vulnerability] = true
		}
	}
	counts := map[string]int{}
	for id, values := range seen {
		counts[id] = len(values)
	}
	return counts
}

func runtimeQueryState(component inventory.RuntimeComponent, scan vuln.Snapshot) (string, string) {
	if component.Ownership == "package" {
		if component.OwnershipGap != "" || len(component.Gaps) > 0 {
			return "unchecked", "包数据库仅登记路径；当前运行内容、来源或运行状态尚未完整核验，请查看具体缺口"
		}
		return "distribution", "此运行文件属于系统包，使用发行版回补判断，不重复套用上游版本范围"
	}
	state, detail := "not_scanned", "尚未按此运行组件核对漏洞；没有结果不表示没有风险"
	current, complete := false, true
	branchGaps := false
	details := []string{}
	for _, c := range scan.Coverage {
		if !stringIn(c.RuntimeComponentIDs, component.ID) || c.ID != "" {
			continue
		}
		if (c.Kind == "runtime_query" || c.Kind == "runtime_official_query") && stringIn(c.EvidenceIDs, component.EvidenceID) {
			current = true
			complete = complete && (c.State == "checked" || c.State == "checked_with_gaps" && c.Facts["query_complete"] == "true")
			branchGaps = branchGaps || c.ReasonCode == "checked_branch_gaps" || c.State == "checked_with_gaps"
			if len(details) < 6 && !stringIn(details, c.Detail) {
				details = append(details, c.Detail)
			}
			continue
		}
		if c.Kind == "runtime_component" {
			state, detail = "unchecked", c.Detail
		} else {
			state, detail = "stale", "运行证据已改变，等待使用当前版本和实例重新核对"
		}
	}
	if current {
		state = "checked"
		if !complete {
			state = "unchecked"
		} else if branchGaps {
			state = "checked_with_gaps"
		}
		return state, strings.Join(details, "；")
	}
	return state, detail
}

func runtimeItem(component inventory.RuntimeComponent, scan vuln.Snapshot, risks int) runtimeInventoryItem {
	item := runtimeInventoryItem{ID: component.ID, Component: component.Component, Executable: component.Executable, State: component.State, ScopeClass: component.ScopeClass, Ownership: component.Ownership, Versions: []runtimeVersionItem{}, InstanceCount: component.InstanceCount, AssetCount: len(component.AssetIDs), ListenerState: component.ListenerState, Gaps: append([]string{}, component.Gaps...), KnownRisks: risks}
	seen := map[string]bool{}
	if component.Ownership == "package" {
		for _, p := range component.Packages {
			key := p.Name + "/" + p.Version
			if !seen[key] {
				item.Versions = append(item.Versions, runtimeVersionItem{Version: p.Name + " " + p.Version, State: "package", Kind: "distribution"})
				seen[key] = true
			}
		}
	} else {
		for _, b := range component.Builds {
			key := b.Version + "/" + b.VersionState
			if b.Version != "" && !seen[key] {
				item.Versions = append(item.Versions, runtimeVersionItem{Version: b.Version, State: b.VersionState, Kind: "upstream_local"})
				seen[key] = true
			}
		}
	}
	item.QueryState, item.QueryDetail = runtimeQueryState(component, scan)
	return item
}

func (a *Agent) listRuntimes(r *http.Request) (map[string]any, error) {
	page, limit, err := pagination(r)
	if err != nil {
		return nil, err
	}
	if err := a.mu.LockContext(r.Context(), time.Second); err != nil {
		return nil, err
	}
	s, scan, state, detail := a.inventory, a.vulnState, a.inventoryState, a.inventoryDetail
	a.mu.Unlock()
	items := []runtimeInventoryItem{}
	counts := map[string]int{"components": len(s.RuntimeComponents), "without_listeners": 0, "listener_unknown": 0, "needs_review": 0}
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	risks := runtimeRiskCounts(scan)
	for _, component := range s.RuntimeComponents {
		counts["ownership_"+component.Ownership]++
		if component.ListenerState != "complete" {
			counts["listener_unknown"]++
		} else if len(component.AssetIDs) == 0 {
			counts["without_listeners"]++
		}
		if component.State != "consistent" && component.State != "package_managed" {
			counts["needs_review"]++
		}
		if ownership := r.URL.Query().Get("ownership"); ownership != "" && ownership != component.Ownership {
			continue
		}
		if filter := r.URL.Query().Get("state"); filter != "" && filter != component.State {
			continue
		}
		item := runtimeItem(component, scan, risks[component.ID])
		search := strings.ToLower(component.Component + " " + component.Executable + " " + component.Ownership)
		for _, version := range item.Versions {
			search += " " + strings.ToLower(version.Version)
		}
		if q != "" && !strings.Contains(search, q) {
			continue
		}
		items = append(items, item)
	}
	sort.Slice(items, func(i, j int) bool {
		a, b := items[i], items[j]
		if a.KnownRisks != b.KnownRisks {
			return a.KnownRisks > b.KnownRisks
		}
		if a.Executable != b.Executable {
			return a.Executable < b.Executable
		}
		return a.ID < b.ID
	})
	start, end := pageBounds(len(items), page, limit)
	return map[string]any{"items": items[start:end], "total": len(items), "page": page, "limit": limit, "counts": counts, "state": state, "detail": detail, "collected_at": s.CollectedAt, "collection_status": s.CollectionStatus, "process_sweep": s.ProcessSweep, "runtime_collection": s.RuntimeCollection, "warnings": s.Warnings, "scan_state": scan.State, "scan_detail": scan.Detail, "scan_completed_at": scan.Completed}, nil
}

func (a *Agent) runtimeDetail(id string) (map[string]any, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, component := range a.inventory.RuntimeComponents {
		if component.ID != id {
			continue
		}
		assets := []runtimeLinkedAsset{}
		for _, asset := range a.inventory.Assets {
			if stringIn(component.AssetIDs, asset.ID) {
				assets = append(assets, runtimeLinkedAsset{asset.ID, asset.Protocol, asset.Address, asset.Port, asset.BindScope})
			}
		}
		findings := []runtimeFindingItem{}
		total := 0
		for i := range a.vulnState.Findings {
			f := &a.vulnState.Findings[i]
			if !stringIn(f.RuntimeComponentIDs, id) {
				continue
			}
			total++
			if len(findings) < 100 {
				findings = append(findings, runtimeFindingItem{f.ID, f.Vulnerability, f.Installed, f.Status, f.Severity, f.Reason})
			}
		}
		query, queryDetail := runtimeQueryState(component, a.vulnState)
		return map[string]any{"component": component, "assets": assets, "findings": findings, "findings_total": total, "findings_limit": 100, "collected_at": a.inventory.CollectedAt, "state": a.inventoryState, "query_state": query, "query_detail": queryDetail, "scan_state": a.vulnState.State, "scan_completed_at": a.vulnState.Completed, "direct_actions": []string{}}, true
	}
	return nil, false
}

type runtimeEvidenceLink struct {
	Component        inventory.RuntimeComponent `json:"component"`
	Historical       bool                       `json:"historical"`
	CurrentAvailable bool                       `json:"current_available"`
}

func (a *Agent) runtimeEvidenceForFindingLocked(f vuln.Finding) ([]runtimeEvidenceLink, int) {
	current := map[string]string{}
	for _, component := range a.inventory.RuntimeComponents {
		current[component.ID] = component.EvidenceID
	}
	links := []runtimeEvidenceLink{}
	seen := map[string]bool{}
	for _, id := range f.EvidenceIDs {
		component, ok := a.vulnState.RuntimeEvidence[id]
		if !ok || seen[id] || !stringIn(f.RuntimeComponentIDs, component.ID) {
			continue
		}
		seen[id] = true
		links = append(links, runtimeEvidenceLink{Component: component, Historical: current[component.ID] != id, CurrentAvailable: current[component.ID] != ""})
	}
	sort.Slice(links, func(i, j int) bool {
		a, b := links[i], links[j]
		if a.Historical != b.Historical {
			return !a.Historical
		}
		if a.Component.Executable != b.Component.Executable {
			return a.Component.Executable < b.Component.Executable
		}
		return a.Component.EvidenceID < b.Component.EvidenceID
	})
	total := len(links)
	if total > 32 {
		links = links[:32]
	}
	return links, total
}

package hostagent

import (
	"donghuang/internal/inventory"
	"donghuang/internal/vuln"
	"net/http"
	"sort"
	"strings"
	"time"
)

type appEnvironmentItem struct {
	ID              string   `json:"id"`
	Path            string   `json:"path"`
	Ecosystem       string   `json:"ecosystem"`
	ScopeKind       string   `json:"scope_kind"`
	PositionState   string   `json:"position_state"`
	SearchPathState string   `json:"search_path_state"`
	Dependencies    int      `json:"dependencies"`
	Processes       int      `json:"processes"`
	CandidateAssets int      `json:"candidate_assets"`
	KnownRisks      int      `json:"known_risks"`
	PendingWork     int      `json:"pending_work"`
	ParentIDs       []string `json:"parent_ids,omitempty"`
	Queried         int      `json:"queried"`
	DetailsPending  int      `json:"details_pending"`
	QueryState      string   `json:"query_state"`
	Gaps            []string `json:"gaps"`
}

func applicationItem(e inventory.AppEnvironment, scan vuln.Snapshot) appEnvironmentItem {
	row := appEnvironmentItem{ID: e.ID, ParentIDs: e.ParentIDs, Path: e.Path, Ecosystem: e.Ecosystem, ScopeKind: e.ScopeKind, PositionState: e.PositionState, SearchPathState: e.SearchPathState, Dependencies: len(e.Dependencies), Gaps: e.Gaps, QueryState: "not_scanned"}
	processes, assets, risks, queries := map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, a := range e.Associations {
		if a.Kind == "discovery_only" {
			continue
		}
		processes[a.ProcessKey] = true
		for _, id := range a.AssetIDs {
			assets[id] = true
		}
	}
	for _, f := range scan.Findings {
		if stringIn(f.AppEnvironmentIDs, e.ID) && vuln.NeedsAction(f) {
			risks[f.ID] = true
		}
	}
	current := false
	for _, c := range scan.Coverage {
		if c.Kind != "application_query" {
			continue
		}
		for _, d := range e.Dependencies {
			if c.ScopeKey == d.ID && stringIn(c.EvidenceIDs, d.EvidenceID) {
				current = true
				if c.State == "checked" || c.Facts["query_complete"] == "true" {
					queries[d.ID] = true
				}
				if c.Facts["advisory_details"] == "partial" {
					row.DetailsPending++
				}
			}
		}
	}
	row.Processes, row.CandidateAssets, row.KnownRisks, row.Queried = len(processes), len(assets), len(risks), len(queries)
	if current {
		row.QueryState = "partial"
		if len(queries) == len(e.Dependencies) && e.PositionState == "complete" && row.DetailsPending == 0 {
			row.QueryState = "checked"
		}
	}
	return row
}

func (a *Agent) listAppEnvironments(r *http.Request) (map[string]any, error) {
	page, limit, err := pagination(r)
	if err != nil {
		return nil, err
	}
	if err = a.mu.LockContext(r.Context(), time.Second); err != nil {
		return nil, err
	}
	s, scan, state, detail := a.inventory, a.vulnState, a.inventoryState, a.inventoryDetail
	pending := a.appPendingWorkLocked()
	a.mu.Unlock()
	rows := []appEnvironmentItem{}
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	eco := r.URL.Query().Get("ecosystem")
	for _, e := range s.AppEnvironments {
		if eco != "" && eco != e.Ecosystem {
			continue
		}
		var search strings.Builder
		search.WriteString(e.Path + " " + e.Ecosystem)
		for _, d := range e.Dependencies {
			search.WriteString(" " + d.Name + " " + d.Version)
		}
		if q != "" && !strings.Contains(strings.ToLower(search.String()), q) {
			continue
		}
		row := applicationItem(e, scan)
		row.PendingWork = pending[e.ID]
		rows = append(rows, row)
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].KnownRisks != rows[j].KnownRisks {
			return rows[i].KnownRisks > rows[j].KnownRisks
		}
		return rows[i].Path < rows[j].Path
	})
	start, end := pageBounds(len(rows), page, limit)
	return map[string]any{"items": rows[start:end], "total": len(rows), "page": page, "limit": limit, "state": state, "detail": detail, "collected_at": s.CollectedAt, "collection": s.AppCollection, "scan_completed_at": scan.Completed}, nil
}

func (a *Agent) appEnvironmentDetail(r *http.Request, id string) (map[string]any, bool, error) {
	page, limit, err := pagination(r)
	if err != nil {
		return nil, false, err
	}
	if err = a.mu.LockContext(r.Context(), time.Second); err != nil {
		return nil, false, err
	}
	s, scan := a.inventory, a.vulnState
	pending := a.appPendingWorkLocked()
	a.mu.Unlock()
	for _, e := range s.AppEnvironments {
		if e.ID == id {
			start, end := pageBounds(len(e.Dependencies), page, limit)
			deps := e.Dependencies[start:end]
			count := len(e.Dependencies)
			e.Dependencies = nil
			findings := []vuln.Finding{}
			total := 0
			for _, f := range scan.Findings {
				if stringIn(f.AppEnvironmentIDs, id) {
					total++
					if len(findings) < 100 {
						findings = append(findings, f)
					}
				}
			}
			related := []map[string]string{}
			for _, other := range s.AppEnvironments {
				kind := ""
				if stringIn(e.ParentIDs, other.ID) {
					kind = "parent"
				}
				if stringIn(other.ParentIDs, e.ID) {
					kind = "child"
				}
				if kind != "" {
					related = append(related, map[string]string{"id": other.ID, "path": other.Path, "kind": kind})
				}
			}
			return map[string]any{"environment": e, "related_environments": related, "pending_work": pending[e.ID], "items": deps, "total": count, "page": page, "limit": limit, "findings": findings, "findings_total": total, "findings_limit": 100, "direct_actions": []string{}, "collected_at": s.CollectedAt, "scan_completed_at": scan.Completed}, true, nil
		}
	}
	return nil, false, nil
}

// Keep work-list decisions separate from immutable scanner facts and risk counts.
// Caller holds a.mu; the returned map is owned by the request.
func (a *Agent) appPendingWorkLocked() map[string]int {
	out := map[string]int{}
	index := a.workReviewIndexLocked()
	for _, f := range a.vulnState.Findings {
		if a.vulnerabilityWorkStateLocked(f, index) == "pending" {
			for _, id := range f.AppEnvironmentIDs {
				out[id]++
			}
		}
	}
	return out
}

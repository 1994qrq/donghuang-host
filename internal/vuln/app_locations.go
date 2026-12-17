package vuln

import (
	"sort"

	"donghuang/internal/inventory"
)

// A location candidate is a navigation hint, never a replacement/removal proof.
type AppLocationCandidate struct {
	InstallationID string   `json:"installation_id"`
	EnvironmentIDs []string `json:"environment_ids"`
	Path           string   `json:"path"`
	Version        string   `json:"version"`
}

func appRootLocations(sub appSubject, s inventory.Snapshot) []string {
	byID := map[string]inventory.AppEnvironment{}
	for _, e := range s.AppEnvironments {
		byID[e.ID] = e
	}
	roots, seen := []string{}, map[string]bool{}
	var visit func(string)
	visit = func(id string) {
		if seen[id] {
			return
		}
		seen[id] = true
		e, ok := byID[id]
		if !ok {
			return
		}
		if len(e.ParentIDs) == 0 {
			roots = append(roots, id)
			return
		}
		for _, parent := range e.ParentIDs {
			visit(parent)
		}
	}
	for _, e := range sub.environments {
		visit(e.ID)
	}
	sort.Strings(roots)
	return roots
}

func appLocationCandidates(old Finding, subjects []appSubject, s inventory.Snapshot) []AppLocationCandidate {
	complete := map[string]bool{}
	for _, e := range s.AppEnvironments {
		if e.PositionState == "complete" {
			complete[e.ID] = true
		}
	}
	out := []AppLocationCandidate{}
	for _, sub := range subjects {
		d := sub.dependency
		if d.ID == old.AppInstallationID || d.Ecosystem != old.Ecosystem || d.NormalizedName != old.Component || d.State != "collected" {
			continue
		}
		common := false
		for _, root := range appRootLocations(sub, s) {
			if complete[root] && containsString(old.AppRootEnvironmentIDs, root) {
				common = true
			}
		}
		if !common {
			continue
		}
		ids := []string{}
		for _, e := range sub.environments {
			ids = appendUnique(ids, e.ID)
		}
		out = append(out, AppLocationCandidate{d.ID, ids, d.Path, d.Version})
		if len(out) >= 16 {
			break
		}
	}
	return out
}

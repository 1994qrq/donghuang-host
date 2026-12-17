package inventory

import (
	"encoding/json"
	"sort"
)

type DependencySet struct {
	ID           string       `json:"id"`
	ScopeID      string       `json:"scope_id"`
	Dependencies []Dependency `json:"dependencies"`
}

func dependencySetID(scope, cwd string, deps []Dependency) string {
	sort.Slice(deps, func(i, j int) bool {
		a, b := deps[i], deps[j]
		if a.Ecosystem != b.Ecosystem {
			return a.Ecosystem < b.Ecosystem
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		if a.Version != b.Version {
			return a.Version < b.Version
		}
		return a.Evidence < b.Evidence
	})
	b, _ := json.Marshal(deps)
	return digest("dependency-set-v1", scope, cwd, string(b))
}

func ProcessDependencies(s Snapshot, p Process) ([]Dependency, bool) {
	if p.DependencyState != "complete" || p.DependencySetID == "" || p.ExecutionScope == nil || p.ExecutionScope.Kind == "unknown" {
		return nil, false
	}
	for _, set := range s.DependencySets {
		if set.ID == p.DependencySetID && set.ScopeID == p.ExecutionScope.ID {
			return set.Dependencies, true
		}
	}
	return nil, false
}

func mergeDependencies(a, b []Dependency) []Dependency {
	seen := map[Dependency]bool{}
	for _, dep := range a {
		seen[dep] = true
	}
	for _, dep := range b {
		if !seen[dep] {
			a = append(a, dep)
			seen[dep] = true
		}
	}
	return a
}

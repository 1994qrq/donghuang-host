package vuln

import (
	"context"
	"sort"
	"time"

	"donghuang/internal/inventory"
)

// GroupInventory is the complete inventory input consumed by the static
// grouping algorithm. Collection clocks and model profiles are deliberately
// absent: runtime proof freshness is applied by FinalizeGroupCore instead.
// Slice order and nil/empty distinctions are part of the exact cache contract.
type GroupInventory struct {
	Packages []inventory.Package
	Assets   []GroupAsset
}

type GroupAsset struct {
	ID, Protocol, BindScope string
	Packages                []inventory.Package
	RuntimePackages         []inventory.Package
	Dependencies            []inventory.Dependency
}

func GroupInventoryInput(s inventory.Snapshot) GroupInventory {
	out := GroupInventory{Packages: s.Packages}
	if s.Assets != nil {
		out.Assets = make([]GroupAsset, len(s.Assets))
	}
	for i, a := range s.Assets {
		out.Assets[i] = GroupAsset{a.ID, a.Protocol, a.BindScope, a.Packages, a.RuntimePackages, a.Dependencies}
	}
	return out
}

type GroupRuntimeComponent struct {
	ID, Component, Ownership, SubjectKey, EvidenceID, State, Executable string
	Persistent                                                          bool
}

type GroupRuntimeInput struct {
	CollectedAt    time.Time
	RuntimeHostKey string
	Components     []GroupRuntimeComponent
	Coverage       []Coverage
}

func RuntimeGroupInput(s inventory.Snapshot, proofs []Coverage) GroupRuntimeInput {
	out := GroupRuntimeInput{CollectedAt: s.CollectedAt, RuntimeHostKey: s.RuntimeHostKey, Coverage: proofs}
	if s.RuntimeComponents != nil {
		out.Components = make([]GroupRuntimeComponent, len(s.RuntimeComponents))
	}
	for i, c := range s.RuntimeComponents {
		out.Components[i] = GroupRuntimeComponent{c.ID, c.Component, c.Ownership, c.SubjectKey, c.EvidenceID, c.State, c.Executable, c.Persistent}
	}
	return out
}

type groupMemberRef struct {
	index  int
	source string
	assets []string
}

type groupCoreEntry struct {
	finding Finding
	// Only runtime entries retain their small member set. No complete raw
	// Findings backing array is retained by the presentation core.
	members []Finding
	refs    []groupMemberRef
}

// FindingCore is immutable after BuildGroupCore. Callers must preserve the
// immutable ownership of its inputs; construction never modifies those inputs.
type FindingCore struct {
	entries []groupCoreEntry
	assets  map[string]GroupAsset
	byID    map[string]int
}

// FindingView overlays only runtime-dependent groups and an ordering index.
// A new collection clock does not copy every large Finding or rebuild its core.
type FindingView struct {
	core      *FindingCore
	overrides map[int]Finding
	order     []int
}

func (v *FindingView) Len() int {
	if v == nil {
		return 0
	}
	return len(v.order)
}

func (v *FindingView) entry(index int) Finding {
	if f, ok := v.overrides[index]; ok {
		return f
	}
	return v.core.entries[index].finding
}

func (v *FindingView) At(index int) Finding { return v.entry(v.order[index]) }

func (v *FindingView) ByID(id string) (Finding, bool) {
	if v == nil || v.core == nil {
		return Finding{}, false
	}
	index, ok := v.core.byID[id]
	if !ok {
		return Finding{}, false
	}
	return v.entry(index), true
}

func (v *FindingView) Each(yield func(int, Finding) bool) {
	for i := 0; i < v.Len(); i++ {
		if !yield(i, v.At(i)) {
			return
		}
	}
}

// Materialize is reserved for compatibility exports and differential tests.
// Host readers use At/ByID/Each so a page does not copy the complete result.
func (v *FindingView) Materialize() []Finding {
	out := make([]Finding, v.Len())
	for i := range out {
		out[i] = v.At(i)
	}
	return out
}

type runtimeDisplayInput struct {
	snapshot inventory.Snapshot
	proofs   map[string]Coverage
}

func prepareRuntimeDisplay(input GroupRuntimeInput) runtimeDisplayInput {
	snapshot := inventory.Snapshot{CollectedAt: input.CollectedAt, RuntimeHostKey: input.RuntimeHostKey}
	for _, c := range input.Components {
		snapshot.RuntimeComponents = append(snapshot.RuntimeComponents, inventory.RuntimeComponent{ID: c.ID, Component: c.Component, Ownership: c.Ownership, SubjectKey: c.SubjectKey, EvidenceID: c.EvidenceID, State: c.State, Executable: c.Executable, Persistent: c.Persistent})
	}
	proofs := map[string]Coverage{}
	for _, proof := range input.Coverage {
		if proof.Path == "upstream_runtime" && proof.ID != "" {
			proofs[proof.ID] = proof
		}
	}
	return runtimeDisplayInput{snapshot, proofs}
}

func finalizeRuntimeEntry(entry groupCoreEntry, assets map[string]GroupAsset, input runtimeDisplayInput) Finding {
	f := entry.finding
	// finishDisplayGroup sorts Packages. Copy to preserve the template.
	if f.Packages != nil {
		packages := make([]PackageAssessment, len(f.Packages))
		copy(packages, f.Packages)
		f.Packages = packages
	}
	completeRuntimeDisplayGroup(&f, entry.members, input.snapshot, input.proofs)
	finishDisplayGroup(&f, entry.members, entry.refs, assets)
	runtimeAdvice(&f, entry.members, input.snapshot.RuntimeComponents)
	return f
}

func FinalizeGroupCore(ctx context.Context, core *FindingCore, input GroupRuntimeInput) (*FindingView, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	view := &FindingView{core: core, overrides: map[int]Finding{}, order: make([]int, len(core.entries))}
	runtime := prepareRuntimeDisplay(input)
	for i, entry := range core.entries {
		if i%64 == 0 && ctx.Err() != nil {
			return nil, ctx.Err()
		}
		view.order[i] = i
		if entry.finding.Path != "upstream_runtime" {
			continue
		}
		view.overrides[i] = finalizeRuntimeEntry(entry, core.assets, runtime)
	}
	sort.Slice(view.order, func(i, j int) bool {
		a, b := view.entry(view.order[i]), view.entry(view.order[j])
		if a.Priority != b.Priority {
			return a.Priority > b.Priority
		}
		if a.Vulnerability != b.Vulnerability {
			return a.Vulnerability > b.Vulnerability
		}
		return a.ID < b.ID
	})
	return view, ctx.Err()
}

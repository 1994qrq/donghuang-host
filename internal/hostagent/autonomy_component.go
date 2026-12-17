package hostagent

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	packagerules "donghuang/deploy/linux"
	"donghuang/internal/inventory"
	"donghuang/internal/vuln"
)

// The complete finding set stays in the vulnerability store. Only the bounded
// sample crosses the model boundary. Neither a sample nor a package version
// check proves the remaining findings in the component have been resolved.
type componentScope struct {
	Kernel     *componentKernel `json:"kernel_inventory,omitempty"`
	Total      int              `json:"total"`
	Selected   int              `json:"selected"`
	SourceGaps int              `json:"source_gaps,omitempty"`
	Packages   []string         `json:"packages,omitempty"`
}

type componentKernel struct {
	Running      string `json:"running_release,omitempty"`
	Default      string `json:"default_release,omitempty"`
	State        string `json:"state"`
	DefaultState string `json:"default_state"`
	Livepatch    string `json:"livepatch,omitempty"`
}

func vulnerabilityFamily(id string) string {
	if !strings.HasPrefix(id, "vulnerability:") {
		return ""
	}
	pos := strings.LastIndexByte(id, ':')
	if pos <= len("vulnerability:") {
		return ""
	}
	if _, err := strconv.Atoi(id[pos+1:]); err != nil && id[pos+1:] != "component" {
		return ""
	}
	return id[:pos]
}

func componentID(f *vuln.Finding) string {
	name := f.SourcePackage
	if name == "" {
		name = f.Component
	}
	if name == "" {
		name = f.ID
	}
	// Two installations of an application can be maintained independently.
	if f.AppInstallationID != "" || (f.SourcePackage == "" && f.Ecosystem != "") {
		name += ":" + autonomyDigest([]string{f.Ecosystem, f.AppInstallationID})[:16]
	}
	return "vulnerability:" + name + ":component"
}

func sortedFacts(in []string) []string {
	out := slices.Clone(in)
	slices.Sort(out)
	if len(out) == 0 {
		return nil
	}
	return slices.Compact(out)
}

func componentRisk(f *vuln.Finding) int {
	rank := taskPriority(f.Severity) * 100
	if f.KEV {
		rank += 20000
	}
	if f.Status == "affected" {
		rank += 40
	} else if f.Status == "suspected" {
		rank += 20
	}
	if len(f.DirectAssetIDs) > 0 {
		rank += 10
	}
	if f.Fixed != "" && packagerules.NameIssue(f.Component) == "" {
		rank += 5
	}
	return rank
}

// Caller holds a.mu. Sort indexes, not full findings (which can carry large
// runtime histories). The digest covers every eligible row, including rows
// outside the sample, but excludes observation timestamps and scan ordering.
func (a *Agent) componentTasksLocked(now time.Time, candidates map[string]autonomyTask, assetRefs map[string]ChatRef) {
	findings := a.vulnState.Findings
	aliases := componentInstallationAliases(a.inventory)
	groups := make(map[string][]int)
	for i := range findings {
		f := &findings[i]
		if f.Status == "affected" || f.Status == "suspected" || f.Status == "unknown" && (f.Severity == "high" || f.Severity == "critical") {
			id := aliasedComponentID(f, aliases)
			groups[id] = append(groups[id], i)
		}
	}
	installed := map[string][]string{}
	kernelPkgs := map[string]bool{}
	for _, p := range a.inventory.Packages {
		installed[p.Name] = append(installed[p.Name], p.Version+"/"+p.Architecture)
		if inventory.KernelPackage(p) {
			kernelPkgs[p.Name] = true
		}
	}
	for name, values := range installed {
		installed[name] = sortedFacts(values)
	}
	bindings := map[string]string{}
	for _, asset := range a.inventory.Assets {
		bindings[asset.ID] = asset.BindScope
	}
	for id, indices := range groups {
		// Prefer the host record when two independently discovered views prove
		// identical installed metadata. Retain differing risk/exposure evidence.
		sort.Slice(indices, func(i, j int) bool {
			l, r := &findings[indices[i]], &findings[indices[j]]
			lc, rc := l.AppInstallationID == aliases[l.AppInstallationID], r.AppInstallationID == aliases[r.AppInstallationID]
			if lc != rc {
				return lc
			}
			return l.ID < r.ID
		})
		seen := map[string]bool{}
		unique := make([]int, 0, len(indices))
		for _, i := range indices {
			f := &findings[i]
			facts := componentFindingFacts(f, bindings, installed)
			if canonical := aliases[f.AppInstallationID]; canonical != "" {
				facts[0] = canonical
			}
			key := autonomyDigest(facts)
			if !seen[key] {
				unique = append(unique, i)
				seen[key] = true
			}
		}
		indices = unique
		sort.Slice(indices, func(i, j int) bool { return findings[indices[i]].ID < findings[indices[j]].ID })
		scope := &componentScope{Total: len(indices)}
		h := sha256.New()
		e := json.NewEncoder(h)
		priority := 0
		unavailable := 0
		for _, i := range indices {
			f := &findings[i]
			if k := a.inventory.Kernel; scope.Kernel == nil && k != nil && kernelPkgs[f.Component] {
				scope.Kernel = &componentKernel{k.Release, k.DefaultRelease, k.State, k.DefaultState, k.Livepatch}
			}
			priority = max(priority, taskPriority(f.Severity))
			if f.KEV {
				priority = 100
			}
			if f.ReasonCode == "feed_unavailable" {
				scope.SourceGaps++
			}
			if componentEvidenceUnavailable(f) {
				unavailable++
			}
			_ = e.Encode(componentFindingFacts(f, bindings, installed))
		}
		_ = e.Encode(scope.Kernel)
		sort.SliceStable(indices, func(i, j int) bool {
			return componentRisk(&findings[indices[i]]) > componentRisk(&findings[indices[j]])
		})
		selected := make([]int, 0, 8)
		used := map[int]bool{}
		names := map[string]bool{}
		for _, i := range indices {
			f := &findings[i]
			if !names[f.Component] {
				selected = append(selected, i)
				used[i] = true
				names[f.Component] = true
				if len(selected) == 8 {
					break
				}
			}
		}
		for _, i := range indices {
			if len(selected) == 8 {
				break
			}
			if !used[i] {
				selected = append(selected, i)
			}
		}
		first := &findings[indices[0]]
		label := first.SourcePackage
		if label == "" {
			label = first.Component
		}
		scope.Selected = len(selected)
		t := autonomyTask{ID: id, Kind: "vulnerability", Label: clipRunes(label+" 的漏洞与修复条件", 180), State: "queued", Priority: priority, FirstSeen: now, LastSeen: now, Fingerprint: hex.EncodeToString(h.Sum(nil)), Component: scope, Detail: "相同组件只发起一次调查；未选入的漏洞保留在漏洞页"}
		t.WaitingEvidence = unavailable == len(indices)
		var assets []string
		for _, i := range selected {
			f := &findings[i]
			t.Refs = append(t.Refs, taskRef("vulnerability", f.ID, f.Vulnerability+" "+f.Component))
			assets = append(assets, componentAssets(f)...)
			if f.Component != "" && (len(installed[f.Component]) > 0 || f.Ecosystem == "ubuntu" || f.Ecosystem == "debian" || f.Ecosystem == "alinux") && !slices.Contains(scope.Packages, f.Component) {
				scope.Packages = append(scope.Packages, f.Component)
			}
		}
		for _, k := range sortedFacts(assets) {
			if ref, ok := assetRefs[k]; ok && len(t.Refs) < maxChatRefs {
				t.Refs = append(t.Refs, ref)
			}
		}
		candidates[id] = t
	}
}

func componentAssets(f *vuln.Finding) []string {
	if len(f.DirectAssetIDs) == 0 && len(f.IndirectAssetIDs) == 0 {
		return f.AssetIDs
	}
	return f.DirectAssetIDs
}

func eligibleAutonomyTask(t autonomyTask, now time.Time) bool {
	if t.WaitingEvidence || t.HistoryPending {
		return false
	}
	if t.Source != "" && (t.SourceBlockedPermanent || t.SourceBlockedUntil.After(now)) {
		return false
	}
	if t.State == "investigating" || t.State == "absent" || t.Absent {
		return false
	}
	if t.Source != "" && (t.EvidenceTime.IsZero() || t.EvidenceTime.After(now) || now.Sub(t.EvidenceTime) > autonomousSourceEvidenceAge) {
		return false
	}
	if investigationNeedsChangedEvidence(t) && t.State != "queued" && !t.RetryPending {
		return false
	}
	if inventoryInvestigation(t) && t.State != "queued" && !t.RetryPending {
		if t.LastChecked.IsZero() || now.Before(t.LastChecked.Add(inventoryInvestigationInterval)) || t.Retries >= 2 {
			return false
		}
	}
	return !now.Before(t.NextDue)
}

func setComponentRetry(t *autonomyTask, technical bool, now time.Time, interval int) {
	t.NextDue = time.Time{}
	t.RetryPending = false
	if technical && t.Retries < 2 {
		t.Retries++
		t.RetryPending = true
		t.NextDue = now.Add(time.Duration(max(interval, 300)*(1<<(t.Retries-1))) * time.Second)
	}
}

// A known fix and one unambiguous installed package justify asking for a
// concrete plan, not assuming that the configured repository offers an upgrade.
func (a *Agent) componentPlanOpportunity(x *autonomyCase, checks []ChatCheck, now time.Time) string {
	if x.Component == nil {
		return ""
	}
	checked := map[string]string{}
	for _, c := range checks {
		if c.Tool == "package" && !c.Failed && !c.Running && c.ExecutionFacts != nil && len(c.ExecutionFacts.Packages) == 1 && !c.ObservedAt.Before(x.Created) && !c.ObservedAt.After(now) && now.Sub(c.ObservedAt) <= 2*time.Minute {
			p := c.ExecutionFacts.Packages[0]
			checked[p.Name] = p.InstalledVersion
		}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, r := range x.Refs {
		if r.Kind != "vulnerability" {
			continue
		}
		for _, f := range a.vulnState.Findings {
			if f.ID == r.ID && f.Status == "affected" && f.Fixed != "" && f.Installed != "" && checked[f.Component] == f.Installed && !f.RuntimeStale && !f.NeedsRevalidation && f.ReasonCode != "feed_unavailable" && packagerules.NameIssue(f.Component) == "" {
				return f.Component
			}
		}
	}
	return ""
}

package vuln

import (
	"encoding/json"
	"regexp"
	"sort"
	"strings"
	"time"

	"donghuang/internal/inventory"
)

// An installed distribution carries tens of thousands of advisories its
// packages already answer. Kept as findings they exceed every budget and bury
// the few that need work, so each source package keeps one line instead: what
// was checked, why it is settled, and every advisory number it covers.
const (
	SettledFixed       = "fixed"       // the installed version contains the fix, or was never affected
	SettledUnimportant = "unimportant" // the distribution rates it as no real security impact
	SettledHeaders     = "headers"     // kernel headers only; no kernel code runs from this package

	RuntimeVerified   = "verified"   // no process on the host maps an older copy
	RuntimeUnverified = "unverified" // the process survey could not prove that
	RuntimeStale      = "stale"      // a process still maps an older copy

	settledPackagesBytes = 512 << 10
	settledPackageNames  = 24
	// A repaired finding stays visible this long before joining the package line.
	settledHistory = 30 * 24 * time.Hour
)

type SettledPackage struct {
	Source           string   `json:"source"`
	Version          string   `json:"version"`
	Kind             string   `json:"kind"`
	Packages         []string `json:"packages"`
	PackageCount     int      `json:"package_count"`
	Records          int      `json:"records"`
	Advisories       int      `json:"advisories"`
	Runtime          string   `json:"runtime"`
	OriginUnverified bool     `json:"origin_unverified,omitempty"`
	IDs              string   `json:"ids,omitempty"`
	IDsOmitted       bool     `json:"ids_omitted,omitempty"`
}

type SettledPackages struct {
	Path         string           `json:"path"`
	CheckedAt    time.Time        `json:"checked_at"`
	SourceSHA256 string           `json:"source_sha256,omitempty"`
	Retained     bool             `json:"retained,omitempty"` // the feed failed; this is the previous result
	Items        []SettledPackage `json:"items"`
}

type SettledSummary struct {
	Packages   int       `json:"packages"`
	Advisories int       `json:"advisories"`
	Fixed      int       `json:"fixed"`
	Minor      int       `json:"minor"`
	Headers    int       `json:"headers"`
	Stale      int       `json:"stale"`
	Unverified int       `json:"unverified"`
	Origin     int       `json:"origin_unverified"`
	CheckedAt  time.Time `json:"checked_at"`
	Retained   bool      `json:"retained,omitempty"`
}

func (s *SettledPackages) Summary() *SettledSummary {
	if s == nil || len(s.Items) == 0 {
		return nil
	}
	out := &SettledSummary{CheckedAt: s.CheckedAt, Retained: s.Retained}
	for _, item := range s.Items {
		out.Advisories += item.Advisories
		switch item.Kind {
		case SettledUnimportant:
			out.Minor += item.Advisories
			continue
		case SettledHeaders:
			out.Headers += item.Advisories
			continue
		}
		out.Packages += item.PackageCount
		out.Fixed += item.Advisories
		switch {
		case item.Runtime == RuntimeStale:
			out.Stale += item.PackageCount
		case item.OriginUnverified:
			out.Origin += item.PackageCount
		case item.Runtime != RuntimeVerified:
			out.Unverified += item.PackageCount
		}
	}
	return out
}

// Find returns the package lines covering one advisory number. complete is
// false when a list was dropped to stay in budget, so absence proves nothing.
func (s *SettledPackages) Find(id string) (items []SettledPackage, complete bool) {
	complete = true
	if s == nil {
		return nil, true
	}
	id = strings.ToUpper(strings.TrimSpace(id))
	for _, item := range s.Items {
		if item.IDsOmitted {
			complete = false
			continue
		}
		if id != "" && listsAdvisory(item.IDs, id) {
			item.IDs = ""
			items = append(items, item)
		}
	}
	return items, complete
}

var advisoryNumber = regexp.MustCompile(`^(CVE-[0-9]{4}-[0-9]{4,}|TEMP-[0-9]+-[0-9A-F]+)$`)

// Search answers a console query: a full advisory number, or part of a package
// name. complete is false when a shortened list could hide a match.
func (s *SettledPackages) Search(query string) (items []SettledPackage, complete bool) {
	items = []SettledPackage{}
	if s == nil {
		return items, true
	}
	if id := strings.ToUpper(strings.TrimSpace(query)); advisoryNumber.MatchString(id) {
		found, complete := s.Find(id)
		return append(items, found...), complete
	}
	query, complete = strings.ToLower(strings.TrimSpace(query)), true
	for _, item := range s.Items {
		matched := strings.Contains(strings.ToLower(item.Source), query)
		for _, name := range item.Packages {
			matched = matched || strings.Contains(strings.ToLower(name), query)
		}
		if !matched {
			complete = complete && len(item.Packages) == item.PackageCount
			continue
		}
		item.IDs = ""
		items = append(items, item)
	}
	return items, complete
}

var cveNumber = regexp.MustCompile(`^CVE-([0-9]{4})-([0-9]{4,})$`)

// packAdvisories writes "2024:1086,3094;2025:22;TEMP-0000000-1A2B3C". Thirty
// thousand full CVE numbers would otherwise be the largest part of the record.
func packAdvisories(ids []string) string {
	years, other := map[string][]string{}, []string{}
	for _, id := range ids {
		if m := cveNumber.FindStringSubmatch(id); m != nil {
			years[m[1]] = append(years[m[1]], m[2])
		} else {
			other = append(other, strings.NewReplacer(";", "_", ":", "_").Replace(id))
		}
	}
	parts := []string{}
	for year, numbers := range years {
		sort.Strings(numbers)
		parts = append(parts, year+":"+strings.Join(numbers, ","))
	}
	sort.Strings(parts)
	sort.Strings(other)
	return strings.Join(append(parts, other...), ";")
}

func listsAdvisory(packed, id string) bool {
	m := cveNumber.FindStringSubmatch(id)
	for _, part := range strings.Split(packed, ";") {
		year, numbers, grouped := strings.Cut(part, ":")
		if !grouped {
			if m == nil && strings.EqualFold(part, id) {
				return true
			}
			continue
		}
		if m != nil && year == m[1] && strings.Contains(","+numbers+",", ","+m[2]+",") {
			return true
		}
	}
	return false
}

// DistroMatch is one pass over a distribution feed: findings that need their
// own record, and the rest collected per package.
type DistroMatch struct {
	Findings []Finding
	Records  int // every advisory and package pair compared, in either form

	path      string
	source    Source
	inventory inventory.Snapshot
	links     *packageLinks
	before    map[string]*Finding
	settled   map[string]bool // earlier finding IDs now covered by a package line
	packages  map[string]*settledEntry
	now       time.Time
}

type settledEntry struct {
	item     SettledPackage
	packages map[string]inventory.Package
	ids      map[string]struct{}
}

func newDistroMatch(path string, src Source, s inventory.Snapshot, previous []Finding) *DistroMatch {
	m := &DistroMatch{Findings: []Finding{}, path: path, source: src, inventory: s, links: linkPackages(s, path), before: map[string]*Finding{}, settled: map[string]bool{}, packages: map[string]*settledEntry{}, now: time.Now().UTC()}
	for i := range previous {
		if previous[i].Path == path {
			m.before[previous[i].ID] = &previous[i]
		}
	}
	return m
}

// settle records a verdict on the package line, or reports false when it needs
// a finding: a service uses the package, or it closes an earlier open problem.
func (m *DistroMatch) settle(p inventory.Package, id, kind string) bool {
	if m.links.linked(p) {
		return false
	}
	key := identity(id, p.Name, p.Architecture, m.path)
	if before := m.before[key]; before != nil {
		if keepsFinding(before, kind, m.now) {
			return false
		}
		m.settled[key] = true
	}
	source, version := SourcePackage(p.Name, p.Version, p.Source)
	line := kind + "\x00" + source + "\x00" + version
	entry := m.packages[line]
	if entry == nil {
		entry = &settledEntry{item: SettledPackage{Kind: kind, Source: source, Version: version}, packages: map[string]inventory.Package{}, ids: map[string]struct{}{}}
		m.packages[line] = entry
	}
	entry.item.Records++
	entry.packages[p.Name+"\x00"+p.Architecture] = p
	entry.ids[id] = struct{}{}
	return true
}

func keepsFinding(f *Finding, kind string, now time.Time) bool {
	if f.RuntimeStale || len(f.PendingRuntimeProcesses) > 0 || f.Status != "not_affected" && (len(f.AssetIDs) > 0 || len(f.RuntimeTargetKeys) > 0) {
		return true
	}
	if kind != SettledFixed {
		return false
	}
	if f.ReasonCode == "fixed_on_disk" {
		repaired := f.LastConfirmedAt
		if repaired.IsZero() {
			repaired = f.FirstSeen
		}
		return now.Sub(repaired) < settledHistory
	}
	return historicalRisk(*f) || f.ReasonCode == "distro_pending" || f.ReasonCode == "distro_unfixed"
}

// settleFindings moves verdicts reached after matching, such as Canonical's
// per-CVE status, onto the package lines by the same rule.
func (m *DistroMatch) settleFindings(findings []Finding) []Finding {
	installed := map[string]inventory.Package{}
	for _, p := range m.inventory.Packages {
		installed[p.Name+"\x00"+p.Version+"\x00"+p.Architecture] = p
	}
	kept := findings[:0]
	for _, f := range findings {
		if f.Path == m.path && f.Status == "not_affected" {
			if p, ok := installed[f.Component+"\x00"+f.Installed+"\x00"+f.Architecture]; ok && m.settle(p, f.Vulnerability, SettledFixed) {
				continue
			}
		}
		kept = append(kept, f)
	}
	clear(findings[len(kept):])
	return kept
}

// unsettled drops earlier findings the package lines now cover; otherwise they
// would come back as problems whose evidence went missing.
func (m *DistroMatch) unsettled(previous []Finding) []Finding {
	if len(m.settled) == 0 {
		return previous
	}
	kept := make([]Finding, 0, len(previous)-min(len(previous), len(m.settled)))
	for _, f := range previous {
		if f.Path != m.path || !m.settled[f.ID] {
			kept = append(kept, f)
		}
	}
	return kept
}

func (m *DistroMatch) Settled() *SettledPackages {
	out := &SettledPackages{Path: m.path, CheckedAt: m.now, SourceSHA256: m.source.SHA256, Items: []SettledPackage{}}
	stale := map[string]bool{}
	for _, use := range m.inventory.RuntimeUses {
		if use.State == "stale" {
			stale[use.Package+"\x00"+use.Architecture] = true
		}
	}
	unattested := unattestedRuntimePackages(m.inventory)
	for _, entry := range m.packages {
		item := entry.item
		item.Runtime = RuntimeVerified
		architectures := map[string]int{}
		for _, p := range entry.packages {
			architectures[p.Name]++
		}
		for key, p := range entry.packages {
			name := p.Name
			if architectures[p.Name] > 1 {
				name += ":" + p.Architecture
			}
			item.Packages = append(item.Packages, name)
			item.OriginUnverified = item.OriginUnverified || originUnverified(m.path, p.Name, item.Source, unattested)
			if stale[key] {
				item.Runtime = RuntimeStale
			} else if item.Runtime == RuntimeVerified && !inventory.PackageRuntimeComplete(m.inventory, p.Name, p.Architecture) {
				item.Runtime = RuntimeUnverified
			}
		}
		sort.Strings(item.Packages)
		item.PackageCount = len(item.Packages)
		item.Packages = item.Packages[:min(len(item.Packages), settledPackageNames)]
		ids := make([]string, 0, len(entry.ids))
		for id := range entry.ids {
			ids = append(ids, id)
		}
		item.Advisories, item.IDs = len(ids), packAdvisories(ids)
		out.Items = append(out.Items, item)
	}
	sort.Slice(out.Items, func(i, j int) bool {
		a, b := out.Items[i], out.Items[j]
		if a.Source != b.Source {
			return a.Source < b.Source
		}
		if a.Version != b.Version {
			return a.Version < b.Version
		}
		return a.Kind < b.Kind
	})
	out.fit(settledPackagesBytes)
	return out
}

// fit drops the longest number lists first and keeps their counts. The record
// must never be the reason a scan result is refused.
func (s *SettledPackages) fit(limit int) {
	data, _ := json.Marshal(s)
	size := len(data)
	if size <= limit {
		return
	}
	order := make([]int, len(s.Items))
	for i := range order {
		order[i] = i
	}
	sort.SliceStable(order, func(i, j int) bool { return len(s.Items[order[i]].IDs) > len(s.Items[order[j]].IDs) })
	for _, i := range order {
		if size <= limit {
			return
		}
		size -= len(s.Items[i].IDs)
		s.Items[i].IDs, s.Items[i].IDsOmitted = "", true
	}
	for i := range s.Items {
		if size <= limit {
			return
		}
		for len(s.Items[i].Packages) > 1 {
			last := len(s.Items[i].Packages) - 1
			size -= len(s.Items[i].Packages[last]) + 3
			s.Items[i].Packages = s.Items[i].Packages[:last]
		}
	}
}

// retainSettled keeps the last result when this round's feed failed. The
// processes seen then say nothing about the ones running now.
func retainSettled(previous *SettledPackages) *SettledPackages {
	if previous == nil {
		return nil
	}
	kept := *previous
	kept.Retained = true
	kept.Items = append([]SettledPackage{}, previous.Items...)
	for i := range kept.Items {
		if kept.Items[i].Runtime == RuntimeVerified {
			kept.Items[i].Runtime = RuntimeUnverified
		}
	}
	return &kept
}

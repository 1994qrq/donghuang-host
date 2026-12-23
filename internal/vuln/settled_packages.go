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
	settledRestartNames  = 8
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
	StalePackages    int      `json:"stale_packages,omitempty"` // of these, how many a process still runs an older copy of
	Restart          []string `json:"restart,omitempty"`        // units or programs still running an older copy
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
	Restart    []string  `json:"restart,omitempty"` // what still runs those stale copies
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
			out.Stale += max(1, item.StalePackages)
			for _, name := range item.Restart {
				if len(out.Restart) < settledRestartNames {
					out.Restart = appendUnique(out.Restart, name)
				}
			}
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

var advisoryNumber = regexp.MustCompile(`^(CVE-[0-9]{4}-[0-9]{4,}|TEMP-[0-9]+-[0-9A-F]+|ALINUX[0-9]+-[A-Z]+-[0-9]{4}:[0-9]+)$`)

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
			other = append(other, strings.ReplaceAll(id, ";", "_"))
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
		if m == nil {
			// A vendor's own number can contain the colon that groups a year.
			if strings.EqualFold(part, id) {
				return true
			}
			continue
		}
		year, numbers, _ := strings.Cut(part, ":")
		if year == m[1] && strings.Contains(","+numbers+",", ","+m[2]+",") {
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
	suspected map[string]bool // advisories a notice raised before the distribution answered
	packages  map[string]*settledEntry
	now       time.Time
}

type settledEntry struct {
	item     SettledPackage
	packages map[string]inventory.Package
	ids      map[string]struct{}
}

func newDistroMatch(path string, src Source, s inventory.Snapshot, previous []Finding) *DistroMatch {
	m := &DistroMatch{Findings: []Finding{}, path: path, source: src, inventory: s, links: linkPackages(s, path), before: map[string]*Finding{}, settled: map[string]bool{}, suspected: map[string]bool{}, packages: map[string]*settledEntry{}, now: time.Now().UTC()}
	for i := range previous {
		if f := &previous[i]; f.Path == "recent_ai" && keepsFinding(f, SettledFixed, m.now) {
			m.suspected[f.Vulnerability] = true
		}
		if previous[i].Path == path {
			m.before[previous[i].ID] = &previous[i]
		}
	}
	return m
}

// settle records a verdict on the package line, or reports false when it needs
// a finding because it closes an earlier open problem. A service using the
// package changes nothing: the line says whether an older copy still runs.
func (m *DistroMatch) settle(p inventory.Package, id, kind string) bool {
	if kind == SettledFixed && m.suspected[id] {
		return false
	}
	if m.path == "alinux" && awaitsBoot(p, m.inventory.Kernel) {
		return false
	}
	key := packageFindingID(p, id, m.path)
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

// settleFinding does the same for a verdict already reached. Both runtime codes
// are only ever reached from an installed fix.
func (m *DistroMatch) settleFinding(p inventory.Package, f *Finding) bool {
	if m == nil || f.Path != m.path || f.Status != "not_affected" && (f.Status != "unknown" || f.ReasonCode != "runtime_stale" && f.ReasonCode != "runtime_unverified") {
		return false
	}
	return m.settle(p, f.Vulnerability, SettledFixed)
}

// awaitsBoot reports a kernel build that is installed but not shown to be the
// one running. The survey of processes cannot see that: the host keeps running
// the other build until it restarts.
func awaitsBoot(p inventory.Package, k *inventory.Kernel) bool {
	if !bootKernelComponent(p.Name) && p.Source != "kernel-rt" {
		return false
	}
	return k == nil || k.State != "verified" || k.Package == nil || k.Package.Version != p.Version || k.Package.Architecture != p.Architecture
}

// keepsFinding holds an open problem as a finding until its repair is proven,
// and the proven repair for a while after that.
func keepsFinding(f *Finding, kind string, now time.Time) bool {
	switch {
	case kind != SettledFixed:
		return false
	case len(f.PendingRuntimeProcesses) > 0:
		return true
	case !f.RepairedAt.IsZero():
		return now.Sub(f.RepairedAt) < settledHistory
	}
	return openProblem(f)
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
		if p, ok := installed[f.Component+"\x00"+f.Installed+"\x00"+f.Architecture]; ok && m.settleFinding(p, &f) {
			continue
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

// verdict is what the package lines say about one advisory.
func (m *DistroMatch) verdict(source, version, id string) string {
	if m == nil {
		return ""
	}
	for _, kind := range []string{SettledFixed, SettledUnimportant} {
		entry := m.packages[kind+"\x00"+source+"\x00"+version]
		if entry == nil {
			continue
		}
		if _, listed := entry.ids[id]; listed {
			if kind == SettledFixed {
				return "not_affected"
			}
			return distroUnimportant
		}
	}
	return ""
}

// answers reports that the package lines settle a notice for every service it
// was raised for. A service without a package version is never answered.
func (m *DistroMatch) answers(id string, assets []string, facts []VersionFact) bool {
	answered := map[string]bool{}
	for _, v := range facts {
		if m.verdict(v.Source, v.Version, id) == "" {
			return false
		}
		answered[v.AssetID] = true
	}
	for _, asset := range assets {
		if !answered[asset] {
			return false
		}
	}
	return len(facts) > 0
}

// unanswered drops new notices the package lines already settle, so they
// neither become records nor spend the model budget.
func (m *DistroMatch) unanswered(ads []Advisory) []Advisory {
	if m == nil {
		return ads
	}
	kept := make([]Advisory, 0, len(ads))
	for _, ad := range ads {
		if !m.answers(ad.ID, ad.AssetIDs, ad.Versions) {
			kept = append(kept, ad)
		}
	}
	return kept
}

// settleNotices does the same for records of earlier notices, unless one was
// an open problem whose repair still has to be shown.
func (m *DistroMatch) settleNotices(findings []Finding) []Finding {
	components := map[string]recentComponent{}
	for _, c := range recentComponents(m.inventory) {
		components[c.Name] = c
	}
	kept := make([]Finding, 0, len(findings))
	for _, f := range findings {
		c, known := components[f.Component]
		if f.Path == "recent_ai" && known && f.Ecosystem == c.Ecosystem && !m.suspected[f.Vulnerability] && m.answers(f.Vulnerability, c.Assets, c.Facts) {
			continue
		}
		kept = append(kept, f)
	}
	return kept
}

func (m *DistroMatch) Settled() *SettledPackages {
	out := &SettledPackages{Path: m.path, CheckedAt: m.now, SourceSHA256: m.source.SHA256, Items: []SettledPackage{}}
	unattested := unattestedRuntimePackages(m.inventory)
	for _, entry := range m.packages {
		item := entry.item
		item.Runtime = RuntimeVerified
		architectures := map[string]int{}
		for _, p := range entry.packages {
			architectures[p.Name]++
		}
		for _, p := range entry.packages {
			name := p.Name
			if architectures[p.Name] > 1 {
				name += ":" + p.Architecture
			}
			item.Packages = append(item.Packages, name)
			item.OriginUnverified = item.OriginUnverified || originUnverified(m.path, p.Name, item.Source, unattested)
			if m.links.staleness.Package(p.Name, p.Architecture) {
				item.Runtime = RuntimeStale
				item.StalePackages++
				for _, name := range m.links.staleness.Users(p.Name, p.Architecture) {
					item.Restart = appendUnique(item.Restart, name)
				}
			} else if item.Runtime == RuntimeVerified && !inventory.PackageRuntimeComplete(m.inventory, p.Name, p.Architecture) {
				item.Runtime = RuntimeUnverified
			}
		}
		sort.Strings(item.Packages)
		item.PackageCount = len(item.Packages)
		item.Packages = item.Packages[:min(len(item.Packages), settledPackageNames)]
		sort.Strings(item.Restart)
		item.Restart = item.Restart[:min(len(item.Restart), settledRestartNames)]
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
		kept.Items[i].Restart = nil
	}
	return &kept
}

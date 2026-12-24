package vuln

import (
	"cmp"
	"slices"
	"strings"
)

// Kinds of software an owner updates in one step.
const (
	SoftwareEnvironment = "environment" // the dependencies of one application
	SoftwareRuntime     = "runtime"     // a PHP, Python or Node.js of its own build
	SoftwarePackage     = "package"     // a package of the distribution
)

const (
	softwarePathLimit     = 3
	softwareVersionLimit  = 4
	softwarePackagesLimit = 60
)

// SoftwareWork is everything one update settles. A single outdated library can
// carry ninety vulnerabilities, and ninety rows hide that the work is one step.
type SoftwareWork struct {
	Key         string         `json:"key"`
	Kind        string         `json:"kind"`
	Name        string         `json:"name"`
	Ecosystem   string         `json:"ecosystem"`
	Versions    []string       `json:"versions"`
	Paths       []string       `json:"paths"`
	PathTotal   int            `json:"path_total"`
	Findings    int            `json:"findings"`
	Work        map[string]int `json:"work"`
	Severity    string         `json:"severity"`
	KEV         int            `json:"kev"`
	Priority    int            `json:"priority"`
	Target      string         `json:"target_version,omitempty"`
	Covers      int            `json:"target_covers"`
	NextAction  string         `json:"next_action"`
	Command     string         `json:"command,omitempty"`
	Packages    []SoftwareItem `json:"packages"`
	PackagesAll int            `json:"package_total"`
}

// SoftwareItem is one package inside an application's environment.
type SoftwareItem struct {
	Name      string `json:"name"`
	Installed string `json:"installed_version"`
	Target    string `json:"target_version,omitempty"`
	Covers    int    `json:"target_covers"`
	Findings  int    `json:"findings"`
	Severity  string `json:"severity"`
	KEV       int    `json:"kev"`
	priority  int
}

type softwareSubject struct{ key, kind, name, version, path string }

// softwareSubjects says what has to be updated to settle a record. A runtime
// record may cover several installed versions, and each is updated by itself.
func softwareSubjects(f *Finding) []softwareSubject {
	if f.AppInstallationPath != "" {
		root, _, _ := strings.Cut(f.AppInstallationPath, "/node_modules")
		return []softwareSubject{{identity("software", SoftwareEnvironment, f.Ecosystem, root), SoftwareEnvironment, f.Ecosystem, f.Installed, root}}
	}
	if f.Path == "upstream_runtime" {
		out := []softwareSubject{}
		for _, version := range openVersions(f) {
			out = append(out, softwareSubject{identity("software", SoftwareRuntime, f.Component, version), SoftwareRuntime, f.Component, version, ""})
		}
		return out
	}
	return []softwareSubject{{identity("software", SoftwarePackage, f.Ecosystem, f.Component), SoftwarePackage, f.Component, f.Installed, ""}}
}

// openVersions leaves out the installed versions that already have the fix: a
// repaired PHP 8.2 has no part in what an unrepaired 8.1 still needs.
func openVersions(f *Finding) []string {
	all := strings.Split(f.Installed, " / ")
	open := slices.DeleteFunc(slices.Clone(all), func(version string) bool {
		known := false
		for _, m := range f.RuntimeMembers {
			if m.Version == version && m.Status != "not_affected" {
				return false
			}
			known = known || m.Version == version
		}
		return known
	})
	if len(open) == 0 {
		return all
	}
	return open
}

// SoftwareKeys names the software a record belongs to.
func SoftwareKeys(f Finding) []string {
	out := []string{}
	for _, subject := range softwareSubjects(&f) {
		out = append(out, subject.key)
	}
	return out
}

func compareVersions(path, ecosystem, a, b string) (int, bool) {
	switch {
	case ecosystem == "PyPI" || ecosystem == "npm":
		return appVersionCompare(ecosystem, a, b)
	case path == "alinux" || path == "alinux_kernel" || ecosystem == "alinux":
		n, err := CompareRPM(a, b)
		return n, err == nil
	}
	return CompareDeb(a, b), true
}

// neededFix picks the release that settles one record: the lowest one above the
// installed version for a library, whose fixes are alternatives, and the highest
// one for a package of the distribution, whose parts are upgraded together.
func neededFix(f *Finding, installed string) string {
	best := ""
	for _, fix := range strings.Split(f.Fixed, " / ") {
		if fix == "" {
			continue
		}
		if n, ok := compareVersions(f.Path, f.Ecosystem, fix, installed); f.AppInstallationPath != "" && (!ok || n <= 0) {
			continue
		}
		n, ok := compareVersions(f.Path, f.Ecosystem, fix, best)
		if best == "" || ok && (n < 0) == (f.AppInstallationPath != "") && n != 0 {
			best = fix
		}
	}
	return best
}

// softwareTarget collects the release that settles most records of one version.
type softwareTarget struct {
	version string
	covers  int
	// For a branch without fixes: the fixed release of every other branch, kept
	// only while every record so far names a fix in that branch.
	branches map[string]string
	moves    int
}

func (t *softwareTarget) add(f *Finding, installed string) {
	if f.Path == "upstream_runtime" {
		t.runtime(f, installed)
		return
	}
	fix := neededFix(f, installed)
	if fix == "" {
		return
	}
	t.raise(f, fix)
}

func (t *softwareTarget) raise(f *Finding, fix string) {
	t.covers++
	if n, ok := compareVersions(f.Path, f.Ecosystem, fix, t.version); t.version == "" || ok && n > 0 {
		t.version = fix
	}
}

func (t *softwareTarget) runtime(f *Finding, installed string) {
	own, others := "", map[string]string{}
	for _, fix := range strings.Split(f.Fixed, " / ") {
		switch branch := releaseBranch(f.Component, fix); {
		case fix == "":
		case CompareDeb(fix, installed) <= 0: // nobody updates to an older version
		case branch != releaseBranch(f.Component, installed):
			others[branch] = fix
		default:
			own = fix
		}
	}
	if own != "" {
		t.raise(f, own)
		return
	}
	if len(others) == 0 {
		return
	}
	t.moves++
	if t.moves == 1 {
		t.branches = others
		return
	}
	for branch, fix := range t.branches {
		if others[branch] == "" {
			delete(t.branches, branch)
		} else if CompareDeb(others[branch], fix) > 0 {
			t.branches[branch] = others[branch]
		}
	}
}

// result prefers leaving the branch: once one record has no fix in it, no
// release of that branch settles the software.
func (t *softwareTarget) result() (string, int) {
	if t.moves == 0 {
		return t.version, t.covers
	}
	fixes := []string{}
	for _, fix := range t.branches {
		fixes = append(fixes, fix)
	}
	if len(fixes) == 0 {
		return "", 0
	}
	slices.SortFunc(fixes, CompareDeb)
	return strings.Join(fixes, " / "), t.moves
}

type softwareBuild struct {
	work     SoftwareWork
	target   softwareTarget
	paths    map[string]bool
	packages map[string]*SoftwareItem
	targets  map[string]*softwareTarget
}

// GroupSoftware turns the selected records into one entry per piece of software.
// Records arrive in work order, so the first one of an entry is its most urgent
// and speaks for it. pathOf names where a runtime component is installed.
func GroupSoftware(each func(func(int, Finding) bool), selected func(Finding) bool, pathOf map[string]string) []SoftwareWork {
	builds, order := map[string]*softwareBuild{}, []string{}
	for _, f := range each {
		if !selected(f) {
			continue
		}
		for _, subject := range softwareSubjects(&f) {
			b := builds[subject.key]
			if b == nil {
				b = &softwareBuild{work: SoftwareWork{Key: subject.key, Kind: subject.kind, Name: subject.name, Ecosystem: f.Ecosystem, Versions: []string{}, Paths: []string{}, Work: map[string]int{}, Severity: f.Severity, NextAction: f.NextAction, Packages: []SoftwareItem{}}, paths: map[string]bool{}, packages: map[string]*SoftwareItem{}, targets: map[string]*softwareTarget{}}
				builds[subject.key] = b
				order = append(order, subject.key)
			}
			b.add(&f, subject, pathOf)
		}
	}
	out := make([]SoftwareWork, 0, len(order))
	for _, key := range order {
		out = append(out, builds[key].finish())
	}
	slices.SortStableFunc(out, func(a, b SoftwareWork) int {
		return cmp.Or(cmp.Compare(b.Priority, a.Priority), cmp.Compare(b.Findings, a.Findings), cmp.Compare(a.Name, b.Name), cmp.Compare(a.Key, b.Key))
	})
	return out
}

func (b *softwareBuild) add(f *Finding, subject softwareSubject, pathOf map[string]string) {
	w := &b.work
	w.Findings++
	w.Work[workClass(f)]++
	w.Priority = max(w.Priority, f.Priority)
	if nodeSeverityRank(f.Severity) > nodeSeverityRank(w.Severity) {
		w.Severity = f.Severity
	}
	if f.KEV {
		w.KEV++
	}
	w.Command = joinCommand(w.Command, f.Command)
	if subject.path != "" {
		b.paths[subject.path] = true
	}
	for _, id := range subject.components(f) {
		if path := pathOf[id]; path != "" {
			b.paths[path] = true
		}
	}
	if subject.kind != SoftwareEnvironment {
		for _, version := range strings.Split(subject.version, " / ") {
			if version != "" && len(w.Versions) < softwareVersionLimit {
				w.Versions = appendUnique(w.Versions, version)
			}
		}
		b.target.add(f, subject.version)
		return
	}
	key := f.Component + "@" + f.Installed
	item, target := b.packages[key], b.targets[key]
	if item == nil {
		item, target = &SoftwareItem{Name: f.Component, Installed: f.Installed, Severity: f.Severity}, &softwareTarget{}
		b.packages[key], b.targets[key] = item, target
	}
	item.Findings++
	item.priority = max(item.priority, f.Priority)
	if nodeSeverityRank(f.Severity) > nodeSeverityRank(item.Severity) {
		item.Severity = f.Severity
	}
	if f.KEV {
		item.KEV++
	}
	target.add(f, f.Installed)
}

// joinCommand merges upgrade commands of one package. They differ only in the
// binary packages they name, and in whether the architecture stands behind it.
func joinCommand(have, next string) string {
	if have == "" || next == "" {
		return have + next
	}
	command, packages := splitCommand(have)
	_, more := splitCommand(next)
	for _, name := range more {
		packages = appendUnique(packages, name)
	}
	packages = slices.DeleteFunc(slices.Clone(packages), func(word string) bool {
		for _, arch := range []string{".x86_64", ".aarch64", ".noarch"} {
			if name, ok := strings.CutSuffix(word, arch); ok {
				return slices.Contains(packages, name)
			}
		}
		return false
	})
	return strings.Join(append(command, packages...), " ")
}

// splitCommand separates the package names, which follow the last option. The
// words before them may repeat: apt-get is called twice.
func splitCommand(command string) (before, packages []string) {
	words := strings.Fields(command)
	for i, word := range words {
		if strings.HasPrefix(word, "-") {
			before = words[:i+1]
		}
	}
	return slices.Clip(before), words[len(before):]
}

// components are the runtime components that run this version.
func (s softwareSubject) components(f *Finding) []string {
	if s.kind != SoftwareRuntime {
		return nil
	}
	out := []string{}
	for _, m := range f.RuntimeMembers {
		if m.Version == s.version {
			out = append(out, m.ComponentIDs...)
		}
	}
	if len(out) == 0 && s.version == f.Installed {
		return f.RuntimeComponentIDs
	}
	return out
}

func (b *softwareBuild) finish() SoftwareWork {
	w := b.work
	for path := range b.paths {
		w.Paths = append(w.Paths, path)
	}
	slices.Sort(w.Paths)
	w.PathTotal = len(w.Paths)
	w.Paths = w.Paths[:min(len(w.Paths), softwarePathLimit)]
	w.Target, w.Covers = b.target.result()
	items := make([]*SoftwareItem, 0, len(b.packages))
	for key, item := range b.packages {
		item.Target, item.Covers = b.targets[key].result()
		w.Covers += item.Covers
		items = append(items, item)
	}
	slices.SortFunc(items, func(a, b *SoftwareItem) int {
		return cmp.Or(cmp.Compare(b.priority, a.priority), cmp.Compare(b.Findings, a.Findings), cmp.Compare(a.Name, b.Name), cmp.Compare(a.Installed, b.Installed))
	})
	w.PackagesAll = len(items)
	for _, item := range items[:min(len(items), softwarePackagesLimit)] {
		w.Packages = append(w.Packages, *item)
	}
	return w
}

package inventory

import (
	"cmp"
	"strings"
)

// PackageStaleness says which installed packages some process still runs an
// older copy of. A service that keeps one replaced library open says nothing
// about the other packages it uses, as long as the owner of every replaced file
// is known.
type PackageStaleness struct {
	packages map[string]bool
	owned    map[string]bool // seen running a replaced file with a known owner
	unowned  map[string]bool // seen running one without
	capped   bool            // a list of owned processes was shortened
	unknown  bool            // a list of unowned processes was shortened
	users    map[string][]string
}

func NewPackageStaleness(s Snapshot) *PackageStaleness {
	out := &PackageStaleness{packages: map[string]bool{}, owned: map[string]bool{}, unowned: map[string]bool{}, users: map[string][]string{}}
	for _, use := range s.RuntimeUses {
		seen := out.owned
		switch use.State {
		case "stale":
			out.packages[use.Package+"\x00"+use.Architecture] = true
			out.capped = out.capped || use.ProcessCount > len(use.Processes)
			for _, name := range use.Users {
				if key := use.Package + "\x00" + use.Architecture; !contains(out.users[key], name) {
					out.users[key] = append(out.users[key], name)
				}
			}
		case "unattributed_stale":
			seen = out.unowned
			out.unknown = out.unknown || use.ProcessCount > len(use.Processes)
		default:
			continue
		}
		for _, process := range use.Processes {
			seen[process] = true
		}
	}
	return out
}

// processUser names what an owner restarts to replace the process.
func processUser(p Process) string {
	if name := cmp.Or(p.Unit, p.service); name != "" {
		return name
	}
	executable := strings.TrimSuffix(p.Executable, " (deleted)")
	return executable[strings.LastIndex(executable, "/")+1:]
}

// Package reports that a process on this host still maps a replaced file of
// the package.
func (s *PackageStaleness) Package(name, architecture string) bool {
	return s.packages[name+"\x00"+architecture]
}

// Users names the services or programs behind those processes.
func (s *PackageStaleness) Users(name, architecture string) []string {
	return s.users[name+"\x00"+architecture]
}

// Unowned reports a process with a replaced file nobody can name the package
// of. Every package it uses then counts as possibly outdated.
func (s *PackageStaleness) Unowned(p Process) bool {
	if p.RuntimeState != "stale" {
		return false
	}
	key := RuntimeProcessKey(p)
	// The survey lists every replaced file it cannot name the owner of, so a
	// process missing from both lists is accounted for only when the list of
	// owned ones was cut short.
	return s.unknown || s.unowned[key] || !s.owned[key] && (!s.capped || p.ExecutionScope == nil)
}

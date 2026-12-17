package inventory

import (
	"encoding/json"
	"fmt"
	"os"
	"path"
	"regexp"
	"sort"
	"strings"
)

type appBinding struct{ id, kind, mappingPath, mappingIdentity string }

var appPythonMinor = regexp.MustCompile(`(?:^|[/])python(3\.[0-9]+)(?:$|[^0-9])`)
var appPythonVersion = regexp.MustCompile(`^(3\.[0-9]+)(?:\.[0-9]+)?$`)
var appPythonSitePrefix = regexp.MustCompile(`^(.*)/(?:lib|lib64)/python3(?:\.[0-9]+)?/(?:site|dist)-packages$`)

func pythonSitePrefix(dir string) string {
	if m := appPythonSitePrefix.FindStringSubmatch(dir); m != nil {
		if m[1] == "" {
			return "/"
		}
		return m[1]
	}
	return ""
}

func (c *appCollector) discover(pd *processDirectory, p Process, argv []string, candidates []runtimeCandidate) ([]appBinding, bool) {
	bindings := []appBinding{}
	kind := runtimeLanguage(p.Executable)
	for _, m := range p.mappings {
		if kind == "" {
			kind = runtimeCoreLanguage(m.Path)
		}
	}
	unresolved := kind != ""
	if p.ExecutionScope == nil || p.ExecutionScope.Kind == "unknown" {
		if kind != "" {
			c.gaps = appendAppGap(c.gaps, "interpreter_scope_unverified")
		}
		return bindings, unresolved
	}
	fs, err := pd.filesystem()
	if err != nil {
		c.gaps = appendAppGap(c.gaps, "process_root_unreadable")
		return bindings, unresolved
	}
	defer fs.Close()
	associate := func(e *AppEnvironment, level string) {
		if e == nil {
			return
		}
		for _, b := range bindings {
			if b.id == e.ID && b.kind == level {
				return
			}
		}
		bindings = append(bindings, appBinding{id: e.ID, kind: level})
	}
	for _, m := range p.mappings {
		for _, marker := range []string{"/site-packages/", "/dist-packages/", "/node_modules/"} {
			if index := strings.LastIndex(m.Path, marker); index >= 0 {
				dir := m.Path[:index+len(marker)-1]
				eco, prefix := "PyPI", pythonSitePrefix(dir)
				if marker == "/node_modules/" {
					eco = "npm"
					prefix = m.Path[:strings.Index(m.Path, marker)]
				}
				c.collect(fs, *p.ExecutionScope, eco, dir, prefix)
			}
		}
	}
	nodeChain := func(start, level string) {
		for depth := 0; depth < 12; depth++ {
			associate(c.collect(fs, *p.ExecutionScope, "npm", path.Join(start, "node_modules"), start), level)
			for _, unsupported := range []string{".pnp.cjs", ".pnp.js"} {
				if _, e := fs.Stat(strings.TrimPrefix(path.Join(start, unsupported), "/")); e == nil {
					c.gaps = appendAppGap(c.gaps, "yarn_pnp_not_supported")
				}
			}
			if start == "/" {
				break
			}
			if depth == 11 {
				c.gaps = appendAppGap(c.gaps, "ancestor_search_budget")
			}
			start = path.Dir(start)
		}
	}
	// cwd must be the very same directory visible through the process root.
	cwd := p.WorkingDirectory
	if rel, e := appRelative(cwd); e == nil {
		actual, ae := pd.statMagic("cwd")
		disk, de := fs.Stat(rel)
		if ae == nil && de == nil && os.SameFile(actual, disk) {
			level := "discovery_only"
			if kind == "nodejs" {
				level = "cwd_candidate"
			}
			nodeChain(cwd, level)
			// Nearby virtual environments are independent discovery, never sys.prefix.
			for _, name := range []string{".venv", "venv"} {
				c.discoverPythonPrefix(fs, *p.ExecutionScope, path.Join(cwd, name), "", func(e *AppEnvironment) { associate(e, "discovery_only") })
			}
			if _, err := fs.Stat(strings.TrimPrefix(path.Join(cwd, "pyvenv.cfg"), "/")); err == nil {
				c.discoverPythonPrefix(fs, *p.ExecutionScope, cwd, "", func(e *AppEnvironment) { associate(e, "discovery_only") })
			}
		} else {
			c.gaps = appendAppGap(c.gaps, "cwd_identity_unverified")
		}
	}
	if kind == "nodejs" && len(argv) > 1 && !strings.HasPrefix(argv[1], "-") {
		entry := argv[1]
		if !strings.HasPrefix(entry, "/") {
			c.gaps = appendAppGap(c.gaps, "launch_path_relative")
		}
		if strings.HasPrefix(entry, "/") && (strings.HasSuffix(entry, ".js") || strings.HasSuffix(entry, ".mjs") || strings.HasSuffix(entry, ".cjs")) {
			if real, err := resolveAppPath(fs, path.Clean(entry)); err == nil {
				nodeChain(path.Dir(real), "launch_path_candidate")
			}
		}
	}
	if kind == "python" {
		minor := ""
		for _, candidate := range candidates {
			if candidate.component == "python" {
				if m := appPythonVersion.FindStringSubmatch(candidate.build.Version); m != nil {
					minor = m[1]
				}
			}
		}
		if minor == "" {
			if m := appPythonMinor.FindStringSubmatch(strings.TrimSuffix(p.Executable, " (deleted)")); m != nil {
				minor = m[1]
			}
		}
		prefix := path.Dir(path.Dir(strings.TrimSuffix(p.Executable, " (deleted)")))
		c.discoverPythonPrefix(fs, *p.ExecutionScope, prefix, minor, func(e *AppEnvironment) { associate(e, "base_prefix_candidate") })
		// Kernel exe resolves symlink venvs; only a verified invocation path can
		// discover their different prefix. This is still not proof of sys.path.
		if len(argv) > 0 && strings.Contains(argv[0], "/") {
			invocation := argv[0]
			if !strings.HasPrefix(invocation, "/") {
				c.gaps = appendAppGap(c.gaps, "launch_path_relative")
				return bindings, unresolved
			}
			if _, err := appRelative(invocation); err == nil {
				actual, ae := pd.statMagic("exe")
				if ae == nil && appInvocationMatches(fs, invocation, actual) {
					launchPrefix := path.Dir(path.Dir(invocation))
					if canonical, err := resolveAppPath(fs, launchPrefix); err == nil {
						launchPrefix = canonical
					}
					c.discoverPythonPrefix(fs, *p.ExecutionScope, launchPrefix, minor, func(e *AppEnvironment) {
						level := "launch_path_candidate"
						if e != nil && e.Prefix != launchPrefix {
							level = "base_prefix_candidate"
						}
						associate(e, level)
					})
				} else {
					c.gaps = appendAppGap(c.gaps, "launch_path_unverified")
				}
			}
		}
	}
	// We deliberately have no complete sys.path proof: environ and runtime hooks
	// are not read/executed. Do not certify all old interpreters from candidates.
	return bindings, unresolved
}

func appInvocationMatches(root *os.Root, invocation string, actual os.FileInfo) bool {
	if actual == nil {
		return false
	}
	canonical, err := resolveAppPath(root, invocation)
	if err != nil {
		return false
	}
	rel, err := appRelative(canonical)
	if err != nil {
		return false
	}
	invoked, err := root.Stat(rel)
	return err == nil && os.SameFile(actual, invoked)
}

func (c *appCollector) mappingBindings(root *os.Root, p Process) []appBinding {
	out := []appBinding{}
	if p.ExecutionScope == nil {
		return out
	}
	seen := map[string]bool{}
	for _, m := range p.mappings {
		var e *AppEnvironment
		for _, candidate := range c.environments {
			if candidate.ScopeID == p.ExecutionScope.ID && strings.HasPrefix(m.Path, candidate.Path+"/") && (e == nil || len(candidate.Path) > len(e.Path)) {
				e = candidate
			}
		}
		if e == nil {
			if m.Deleted && (strings.Contains(m.Path, "/site-packages/") || strings.Contains(m.Path, "/dist-packages/") || strings.Contains(m.Path, "/node_modules/")) {
				c.gaps = appendAppGap(c.gaps, "deleted_mapping_unattributed")
			}
			continue
		}
		kind := "maps_loaded"
		if m.Deleted {
			kind = "maps_loaded_deleted"
			e.SearchPathGaps = appendAppGap(e.SearchPathGaps, "deleted_extension_mapping")
		} else {
			info, err := root.Stat(strings.TrimPrefix(m.Path, "/"))
			if err != nil || !matchesMapping(info, m.Major, m.Minor, m.Inode) {
				e.SearchPathGaps = appendAppGap(e.SearchPathGaps, "mapping_identity_mismatch")
				continue
			}
		}
		identity := fmt.Sprintf("%d:%d:%d", m.Major, m.Minor, m.Inode)
		key := e.ID + kind + m.Path + identity
		if !seen[key] {
			out = append(out, appBinding{id: e.ID, kind: kind, mappingPath: m.Path, mappingIdentity: identity})
			seen[key] = true
		}
	}
	return out
}

func (c *appCollector) discoverPythonPrefix(root *os.Root, scope ExecutionScope, prefix, minor string, add func(*AppEnvironment)) {
	canonical, resolveErr := resolveAppPath(root, prefix)
	if resolveErr != nil {
		if !os.IsNotExist(resolveErr) {
			c.gaps = appendAppGap(c.gaps, "python_prefix_unreadable")
		}
		return
	}
	prefix = canonical
	key := scope.ID + "\x00" + prefix + "\x00" + minor
	if ids, known := c.prefixes[key]; known {
		for _, id := range ids {
			add(c.environments[id])
		}
		return
	}
	if len(c.prefixes) >= 8192 {
		c.gaps = appendAppGap(c.gaps, "environment_discovery_budget")
		return
	}
	c.prefixes[key] = nil
	ids := []string{}
	originalAdd := add
	add = func(e *AppEnvironment) {
		if e != nil && !contains(ids, e.ID) {
			ids = append(ids, e.ID)
		}
		originalAdd(e)
	}
	defer func() { c.prefixes[key] = ids }()
	rel, err := appRelative(prefix)
	if err != nil {
		return
	}
	if info, e := root.Stat(rel); e != nil || !info.IsDir() {
		return
	}
	cfg, err := c.read(root, path.Join(prefix, "pyvenv.cfg"), 16<<10)
	baseHome, includeSystem := "", false
	if err == nil {
		for _, line := range strings.Split(string(cfg), "\n") {
			key, value, ok := strings.Cut(line, "=")
			key, value = strings.TrimSpace(key), strings.TrimSpace(value)
			if ok && key == "home" {
				baseHome = value
				continue
			}
			if ok && key == "include-system-site-packages" {
				includeSystem = strings.EqualFold(value, "true")
				continue
			}
			if !ok || key != "version" && key != "version_info" {
				continue
			}
			if key == "version_info" {
				pieces := strings.Split(value, ".")
				if len(pieces) >= 3 {
					value = strings.Join(pieces[:3], ".")
				}
			}
			m := appPythonVersion.FindStringSubmatch(strings.TrimSpace(value))
			if m == nil || minor != "" && minor != m[1] {
				c.gaps = appendAppGap(c.gaps, "venv_version_conflict")
				return
			}
			minor = m[1]
		}
	} else if !os.IsNotExist(err) {
		c.gaps = appendAppGap(c.gaps, "venv_configuration_unreadable")
		return
	}
	if minor == "" {
		found := map[string]bool{}
		for _, lib := range []string{"lib", "lib64"} {
			entries, cut, e := c.list(root, path.Join(prefix, lib), 128)
			if e != nil && !os.IsNotExist(e) || cut {
				c.gaps = appendAppGap(c.gaps, "python_minor_discovery_partial")
			}
			for _, entry := range entries {
				if entry.IsDir() {
					if m := appPythonMinor.FindStringSubmatch(entry.Name()); m != nil {
						found[m[1]] = true
					}
				}
			}
		}
		if len(found) != 1 {
			c.gaps = appendAppGap(c.gaps, "python_minor_unknown")
			return
		}
		for value := range found {
			minor = value
		}
	}
	for _, lib := range []string{"lib", "lib64"} {
		for _, site := range []string{"site-packages", "dist-packages"} {
			add(c.collect(root, scope, "PyPI", path.Join(prefix, lib, "python"+minor, site), prefix))
		}
	}
	if prefix == "/usr" {
		add(c.collect(root, scope, "PyPI", "/usr/lib/python3/dist-packages", prefix))
		for _, lib := range []string{"lib", "lib64"} {
			for _, site := range []string{"site-packages", "dist-packages"} {
				add(c.collect(root, scope, "PyPI", path.Join("/usr/local", lib, "python"+minor, site), "/usr/local"))
			}
		}
	}
	if includeSystem && strings.HasPrefix(baseHome, "/") && path.Clean(baseHome) == baseHome {
		basePrefix := path.Dir(baseHome)
		if basePrefix != prefix && strings.HasSuffix(baseHome, "/bin") {
			c.discoverPythonPrefix(root, scope, basePrefix, minor, add)
		} else {
			c.gaps = appendAppGap(c.gaps, "system_site_prefix_unverified")
		}
	}
}

func (c *appCollector) accept(p Process, bindings []appBinding, unresolved bool, bootID string) {
	key := RuntimeProcessKey(p)
	if unresolved && !contains(c.unresolved, key) {
		if len(c.unresolved) < 8192 {
			c.unresolved = append(c.unresolved, key)
		} else {
			c.gaps = appendAppGap(c.gaps, "unresolved_interpreter_count_budget")
		}
	}
	for _, binding := range bindings {
		e := c.environments[binding.id]
		if e == nil {
			continue
		}
		association := AppAssociation{ProcessKey: key, LivenessKey: RuntimeLivenessKey(p, bootID), BootID: bootID, PID: p.PID, Kind: binding.kind, RuntimeState: "unverified", EvidenceID: digest("app-association-v1", key, e.ID, binding.kind, e.EvidenceID)}
		association.MappingPath, association.MappingIdentity = binding.mappingPath, binding.mappingIdentity
		if binding.kind == "maps_loaded_deleted" {
			e.DeletedMappingObserved = true
			if !contains(e.StaleProcessKeys, key) {
				if len(e.StaleProcessKeys) < 256 {
					e.StaleProcessKeys = append(e.StaleProcessKeys, key)
					e.StaleProcesses = append(e.StaleProcesses, AppStaleProcess{key, association.LivenessKey, bootID, p.PID})
				} else {
					e.SearchPathGaps = appendAppGap(e.SearchPathGaps, "stale_process_count_budget")
				}
			}
		}
		duplicate := false
		for i := range e.Associations {
			previous := &e.Associations[i]
			if previous.ProcessKey == association.ProcessKey && previous.Kind == association.Kind && previous.MappingPath == association.MappingPath && previous.MappingIdentity == association.MappingIdentity {
				duplicate = true
				break
			}
			if binding.mappingPath != "" && previous.ProcessKey == key && previous.Kind == binding.kind {
				previous.MappingCount++
				previous.MappingDigest = digest(previous.MappingDigest, binding.mappingPath, binding.mappingIdentity)
				if len(previous.MappingSamples) < 8 {
					previous.MappingSamples = append(previous.MappingSamples, AppMappingSample{binding.mappingPath, binding.mappingIdentity})
				}
				previous.EvidenceID = digest(previous.EvidenceID, binding.mappingPath, binding.mappingIdentity)
				duplicate = true
				break
			}
		}
		if duplicate {
			continue
		}
		if binding.mappingPath != "" {
			association.MappingCount = 1
			association.MappingDigest = digest(binding.mappingPath, binding.mappingIdentity)
			association.MappingSamples = []AppMappingSample{{binding.mappingPath, binding.mappingIdentity}}
			association.EvidenceID = digest(association.EvidenceID, binding.mappingPath, binding.mappingIdentity)
		}
		if binding.kind == "discovery_only" {
			association.RuntimeState = "not_asserted"
			e.DiscoveryCount++
			count := 0
			for _, a := range e.Associations {
				if a.Kind == "discovery_only" {
					count++
				}
			}
			if count >= 8 {
				continue
			}
		}
		if binding.kind == "maps_loaded" {
			association.RuntimeState = "observed"
		}
		if binding.kind == "maps_loaded_deleted" {
			association.RuntimeState = "stale"
		}
		count := 0
		for _, a := range e.Associations {
			if a.Kind != "discovery_only" {
				count++
			}
		}
		if count < 256 || binding.kind == "discovery_only" {
			e.Associations = append(e.Associations, association)
		} else {
			e.SearchPathGaps = appendAppGap(e.SearchPathGaps, "association_count_budget")
			if binding.mappingPath != "" {
				for i, a := range e.Associations {
					if a.Kind != "discovery_only" && a.MappingPath == "" {
						e.Associations[i] = association
						break
					}
				}
			}
		}
	}
}

func (c *appCollector) snapshot(assets []Asset) ([]AppEnvironment, AppCollection) {
	for pass := 0; pass < len(c.environments); pass++ {
		changed := false
		for _, e := range c.environments {
			if e.PositionState != "complete" {
				for _, id := range e.ParentIDs {
					if parent := c.environments[id]; parent != nil && parent.PositionState == "complete" {
						appReadGap(parent, "nested_location_not_collected")
						changed = true
					}
				}
			}
		}
		if !changed {
			break
		}
	}
	receipt := AppCollection{Version: 1, Scope: "observed_process_paths_only", State: "complete", Environments: len(c.environments), Dependencies: c.dependencies, BytesRead: 64<<20 - c.remaining, UnresolvedProcesses: c.unresolved, Gaps: c.gaps}
	if len(c.gaps) > 0 {
		receipt.State = "partial"
	}
	byProcess := map[string][]string{}
	for _, a := range assets {
		for _, p := range a.Processes {
			key := RuntimeProcessKey(p)
			byProcess[key] = append(byProcess[key], a.ID)
		}
	}
	result := []AppEnvironment{}
	for _, e := range c.environments {
		data, _ := json.Marshal(struct {
			State        string
			Gaps         []string
			Dependencies []AppDependency
		}{e.PositionState, e.Gaps, e.Dependencies})
		e.EvidenceID = digest("app-environment-evidence-v1", e.ID, e.DirectoryIdentity, string(data))
		for i := range e.Associations {
			a := &e.Associations[i]
			mapping, _ := json.Marshal(struct {
				Count   int
				Samples []AppMappingSample
				Digest  string
			}{a.MappingCount, a.MappingSamples, a.MappingDigest})
			a.EvidenceID = digest("app-association-v1", a.ProcessKey, e.ID, a.Kind, e.EvidenceID, a.MappingPath, a.MappingIdentity, string(mapping))
			if e.Associations[i].Kind != "discovery_only" {
				e.Associations[i].AssetIDs = byProcess[e.Associations[i].ProcessKey]
			}
		}
		sort.Slice(e.Associations, func(i, j int) bool {
			a, b := e.Associations[i], e.Associations[j]
			return a.ProcessKey+a.Kind+a.MappingPath < b.ProcessKey+b.Kind+b.MappingPath
		})
		if e.PositionState != "complete" {
			receipt.State = "partial"
		}
		result = append(result, *e)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].ID < result[j].ID })
	return result, receipt
}

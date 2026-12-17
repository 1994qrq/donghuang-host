package inventory

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"os"
	"path"
	"sort"
	"strings"
	"time"

	"donghuang/internal/workload"
)

const appEnvironmentLimit = 128
const appDependencyLimit = 4096

type appCollector struct {
	deferred          bool
	queue             []appScanRequest
	roots             map[string]*os.Root
	ctx               context.Context
	hostKey           string
	environments      map[string]*AppEnvironment
	lookups           map[string]string
	prefixes          map[string][]string
	activeEnvironment string
	allowances        map[string]int64
	remaining         int64
	directoryEntries  int
	dependencies      int
	gaps              []string
	unresolved        []string
}

type appScanRequest struct {
	root        *os.Root
	environment *AppEnvironment
	before      os.FileInfo
}

func newAppCollector(ctx context.Context, hostKey string) *appCollector {
	return &appCollector{ctx: ctx, hostKey: hostKey, environments: map[string]*AppEnvironment{}, lookups: map[string]string{}, prefixes: map[string][]string{}, allowances: map[string]int64{}, remaining: 64 << 20, directoryEntries: 32768}
}

func appendAppGap(values []string, value string) []string {
	if !contains(values, value) && len(values) < 64 {
		return append(values, value)
	}
	return values
}

func appRelative(p string) (string, error) {
	if !strings.HasPrefix(p, "/") || len(p) > 2048 || strings.ContainsAny(p, "\x00\\") || path.Clean(p) != p {
		return "", errors.New("invalid application path")
	}
	if p == "/" {
		return ".", nil
	}
	return strings.TrimPrefix(p, "/"), nil
}

// Resolve Linux symlinks inside the observed process root. Absolute targets
// remain inside that root; no host-global EvalSymlinks or shell is used.
func resolveAppPath(root *os.Root, p string) (string, error) {
	if _, err := appRelative(p); err != nil {
		return "", err
	}
	parts := strings.Split(strings.TrimPrefix(p, "/"), "/")
	resolved := []string{}
	links := 0
	for len(parts) > 0 {
		next := parts[0]
		parts = parts[1:]
		if next == "" || next == "." {
			continue
		}
		if next == ".." {
			if len(resolved) == 0 {
				return "", errors.New("symlink escapes process root")
			}
			resolved = resolved[:len(resolved)-1]
			continue
		}
		rel := strings.Join(append(append([]string{}, resolved...), next), "/")
		info, err := root.Lstat(rel)
		if err != nil {
			return "", err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			links++
			if links > 32 {
				return "", errors.New("application symlink limit")
			}
			target, err := root.Readlink(rel)
			if err != nil {
				return "", err
			}
			if strings.ContainsAny(target, "\x00\\") {
				return "", errors.New("invalid symlink target")
			}
			if strings.HasPrefix(target, "/") {
				resolved = nil
			}
			parts = append(strings.Split(target, "/"), parts...)
			continue
		}
		resolved = append(resolved, next)
	}
	return "/" + strings.Join(resolved, "/"), nil
}

func (c *appCollector) read(root *os.Root, file string, max int64) ([]byte, error) {
	if err := workload.Checkpoint(c.ctx, "采集独立应用环境元数据"); err != nil {
		return nil, err
	}
	if c.remaining <= 0 {
		c.gaps = appendAppGap(c.gaps, "metadata_byte_budget")
		return nil, errors.New("application metadata byte budget")
	}
	if c.activeEnvironment != "" && c.allowances[c.activeEnvironment] <= 0 {
		c.gaps = appendAppGap(c.gaps, "metadata_byte_budget")
		return nil, errors.New("environment metadata byte budget")
	}
	rel, err := appRelative(file)
	if err != nil {
		return nil, err
	}
	before, err := root.Stat(rel)
	if err != nil {
		return nil, err
	}
	limit := min(max, c.remaining)
	if c.activeEnvironment != "" {
		limit = min(limit, c.allowances[c.activeEnvironment])
	}
	b, err := read(root, rel, limit)
	used := int64(len(b))
	if err != nil {
		if limit < max {
			c.gaps = appendAppGap(c.gaps, "metadata_byte_budget")
		}
		used = limit
	}
	c.remaining -= used
	if c.activeEnvironment != "" {
		c.allowances[c.activeEnvironment] -= used
	}
	if err != nil {
		return nil, err
	}
	after, err := root.Stat(rel)
	if err != nil || !sameRuntimeFile(before, after) {
		return nil, errors.New("application metadata changed while reading")
	}
	return b, nil
}

func (c *appCollector) list(root *os.Root, dir string, limit int) ([]os.DirEntry, bool, error) {
	if err := workload.Checkpoint(c.ctx, "枚举独立应用环境目录"); err != nil {
		return nil, false, err
	}
	if c.directoryEntries <= 0 {
		return nil, true, errors.New("application directory budget")
	}
	rel, err := appRelative(dir)
	if err != nil {
		return nil, false, err
	}
	f, err := root.Open(rel)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	limit = min(limit, c.directoryEntries)
	rows, err := f.ReadDir(limit + 1)
	c.directoryEntries -= len(rows)
	if err == io.EOF {
		err = nil
	}
	truncated := len(rows) > limit
	if truncated {
		rows = rows[:limit]
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Name() < rows[j].Name() })
	return rows, truncated, err
}

func (c *appCollector) collect(root *os.Root, scope ExecutionScope, ecosystem, dir, prefix string) *AppEnvironment {
	lookup := scope.ID + "\x00" + ecosystem + "\x00" + dir
	if id, known := c.lookups[lookup]; known {
		return c.environments[id]
	}
	if len(c.lookups) >= 8192 {
		c.gaps = appendAppGap(c.gaps, "environment_discovery_budget")
		return nil
	}
	c.lookups[lookup] = ""
	canonical, err := resolveAppPath(root, dir)
	if err != nil {
		if !os.IsNotExist(err) {
			c.gaps = appendAppGap(c.gaps, "environment_path_unreadable")
		}
		return nil
	}
	rel, _ := appRelative(canonical)
	before, err := root.Stat(rel)
	if err != nil || !before.IsDir() {
		return nil
	}
	id := digest("app-environment-v1", c.hostKey, scope.ID, ecosystem, canonical)
	c.lookups[lookup] = id
	if e := c.environments[id]; e != nil {
		return e
	}
	if ecosystem == "npm" {
		if at := strings.Index(canonical, "/node_modules/"); at >= 0 {
			prefix = canonical[:at]
		} else {
			prefix = strings.TrimSuffix(canonical, "/node_modules")
		}
	} else if ecosystem == "PyPI" {
		if actual := pythonSitePrefix(canonical); actual != "" {
			prefix = actual
		}
	}
	if len(c.environments) >= appEnvironmentLimit {
		c.gaps = appendAppGap(c.gaps, "environment_count_budget")
		return nil
	}
	e := &AppEnvironment{ID: id, HostKey: c.hostKey, ScopeID: scope.ID, ScopeKind: scope.Kind, Ecosystem: ecosystem, Path: canonical, Prefix: prefix, DirectoryIdentity: fileObjectIdentity(before), PositionState: "complete", SearchPathState: "unverified", Gaps: []string{}, SearchPathGaps: []string{"environment_variables_not_read", "dynamic_imports_not_observable"}, Dependencies: []AppDependency{}, Associations: []AppAssociation{}, CollectedAt: time.Now().UTC()}
	c.environments[id] = e
	if c.deferred {
		if c.roots == nil {
			c.roots = map[string]*os.Root{}
		}
		anchor := c.roots[scope.ID]
		if anchor == nil {
			var err error
			anchor, err = root.OpenRoot(".")
			if err != nil {
				appReadGap(e, "environment_path_unreadable")
				return e
			}
			c.roots[scope.ID] = anchor
		}
		e.PositionState = "pending"
		c.queue = append(c.queue, appScanRequest{anchor, e, before})
		return e
	}
	c.populate(root, e, before)
	return e
}

func (c *appCollector) populate(root *os.Root, e *AppEnvironment, before os.FileInfo) {
	parent := c.activeEnvironment
	c.activeEnvironment = e.ID
	c.allowances[e.ID] = 8 << 20
	defer func() { c.activeEnvironment = parent }()
	e.PositionState = "complete"
	if e.ScopeKind == "unknown" || e.ScopeID == "" {
		e.PositionState = "partial"
		e.Gaps = appendAppGap(e.Gaps, "execution_scope_unverified")
	}
	if e.Ecosystem == "npm" {
		c.node(root, e)
	} else if e.Ecosystem == "PyPI" {
		e.SearchPathGaps = appendAppGap(e.SearchPathGaps, "user_site_not_collected")
		c.python(root, e)
	} else {
		e.PositionState = "partial"
		e.Gaps = appendAppGap(e.Gaps, "ecosystem_unsupported")
	}
	rel, _ := appRelative(e.Path)
	after, err := root.Stat(rel)
	if err != nil || !sameRuntimeFile(before, after) {
		e.PositionState = "partial"
		e.Gaps = appendAppGap(e.Gaps, "directory_changed_during_scan")
	}
	sort.Slice(e.Dependencies, func(i, j int) bool { return e.Dependencies[i].ID < e.Dependencies[j].ID })
	data, _ := json.Marshal(struct {
		Directory    string
		State        string
		Gaps         []string
		Dependencies []AppDependency
	}{e.DirectoryIdentity, e.PositionState, e.Gaps, e.Dependencies})
	e.EvidenceID = digest("app-environment-evidence-v1", e.ID, string(data))
}

func (c *appCollector) drain() {
	for i := 0; i < len(c.queue); i++ {
		q := c.queue[i]
		if c.ctx.Err() != nil {
			appReadGap(q.environment, "collection_interrupted")
			continue
		}
		c.populate(q.root, q.environment, q.before)
	}
}

func (c *appCollector) close() {
	for _, root := range c.roots {
		root.Close()
	}
	c.roots = nil
	c.queue = nil
}

func (c *appCollector) nested(root *os.Root, e *AppEnvironment, dir string) {
	if dir == e.Path {
		return
	}
	canonical, err := resolveAppPath(root, dir)
	if os.IsNotExist(err) {
		return
	}
	if err != nil {
		appReadGap(e, "nested_location_not_collected")
		return
	}
	rel, err := appRelative(canonical)
	if err != nil {
		appReadGap(e, "nested_location_not_collected")
		return
	}
	info, err := root.Stat(rel)
	if os.IsNotExist(err) {
		return
	}
	if err != nil || !info.IsDir() {
		appReadGap(e, "nested_location_not_collected")
		return
	}
	child := c.collect(root, ExecutionScope{ID: e.ScopeID, Kind: e.ScopeKind}, e.Ecosystem, dir, e.Prefix)
	if child == nil {
		appReadGap(e, "nested_location_not_collected")
		return
	}
	if child.ID != e.ID && !contains(child.ParentIDs, e.ID) {
		child.ParentIDs = append(child.ParentIDs, e.ID)
	}
}

func (c *appCollector) add(e *AppEnvironment, d AppDependency) {
	if c.dependencies >= appDependencyLimit {
		e.PositionState = "partial"
		e.Gaps = appendAppGap(e.Gaps, "dependency_count_budget")
		return
	}
	for i := range e.Dependencies {
		old := &e.Dependencies[i]
		if old.ID == d.ID {
			if old.MetadataPath == d.MetadataPath && old.EvidenceID == d.EvidenceID {
				return
			}
			old.State = "conflict"
			old.Gaps = appendAppGap(old.Gaps, "multiple_installation_metadata")
			e.PositionState = "partial"
			e.Gaps = appendAppGap(e.Gaps, "duplicate_installation_identity")
			return
		}
	}
	e.Dependencies = append(e.Dependencies, d)
	c.dependencies++
}

func appReadGap(e *AppEnvironment, code string) {
	e.PositionState = "partial"
	e.Gaps = appendAppGap(e.Gaps, code)
}

type appNodeLockEntry struct {
	Version  string `json:"version"`
	Resolved string `json:"resolved"`
	Link     bool   `json:"link"`
}

func (c *appCollector) node(root *os.Root, e *AppEnvironment) {
	locks := map[string]appNodeLockEntry{}
	hintsComplete := true
	for _, file := range []string{path.Join(e.Prefix, "node_modules", ".package-lock.json"), path.Join(e.Prefix, "package-lock.json")} {
		b, err := c.read(root, file, 2<<20)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			e.OriginGaps = appendAppGap(e.OriginGaps, "lock_unreadable")
			hintsComplete = false
			continue
		}
		var lock struct {
			Packages map[string]appNodeLockEntry `json:"packages"`
		}
		if decodeAppJSON(b, &lock) != nil {
			e.OriginGaps = appendAppGap(e.OriginGaps, "lock_invalid")
			hintsComplete = false
			continue
		}
		for key, value := range lock.Packages {
			if previous, ok := locks[key]; ok && previous != value {
				e.OriginGaps = appendAppGap(e.OriginGaps, "lock_conflict")
				hintsComplete = false
				value = appNodeLockEntry{}
			}
			locks[key] = value
		}
	}
	entries, truncated, err := c.list(root, e.Path, 4096)
	if err != nil {
		appReadGap(e, "directory_unreadable")
	}
	if truncated {
		appReadGap(e, "directory_entry_budget")
	}
	paths := []string{}
	for _, entry := range entries {
		name := entry.Name()
		if name == ".pnpm" {
			store := path.Join(e.Path, name)
			items, cut, err := c.list(root, store, 1024)
			if cut || err != nil {
				appReadGap(e, "pnpm_store_partial")
			}
			c.nested(root, e, path.Join(store, "node_modules"))
			for _, item := range items {
				if item.IsDir() && item.Name() != "node_modules" {
					c.nested(root, e, path.Join(store, item.Name(), "node_modules"))
				}
			}
		}
		if strings.HasPrefix(name, ".") {
			continue
		}
		if strings.HasPrefix(name, "@") {
			scoped, cut, err := c.list(root, path.Join(e.Path, name), 512)
			if err != nil {
				appReadGap(e, "scope_directory_unreadable")
			}
			if cut {
				appReadGap(e, "directory_entry_budget")
			}
			for _, child := range scoped {
				paths = append(paths, name+"/"+child.Name())
			}
		} else {
			paths = append(paths, name)
		}
	}
	for _, name := range paths {
		if !depName.MatchString(name) {
			appReadGap(e, "invalid_package_path")
			continue
		}
		candidate := path.Join(e.Path, name)
		real, err := resolveAppPath(root, candidate)
		if err != nil {
			appReadGap(e, "package_path_unreadable")
			continue
		}
		file := path.Join(real, "package.json")
		b, err := c.read(root, file, 128<<10)
		if err != nil {
			appReadGap(e, "package_metadata_unreadable")
			continue
		}
		m, err := parseNodeManifest(b)
		if err != nil {
			appReadGap(e, "package_metadata_invalid")
			continue
		}
		origin := "unknown"
		gaps := []string{}
		lockKey := strings.TrimPrefix(candidate, strings.TrimSuffix(e.Prefix, "/")+"/")
		lock, ok := locks[lockKey]
		if m.Private || lock.Link {
			origin = "non_index"
		} else if hintsComplete && ok && lock.Version == m.Version {
			u, err := url.Parse(lock.Resolved)
			if err == nil && u.Scheme == "https" && u.Host == "registry.npmjs.org" && u.User == nil {
				origin = "index_metadata"
			}
		}
		if real != candidate && !strings.Contains(real, "/node_modules/.pnpm/") {
			origin = "non_index"
		}
		state := "collected"
		if !hintsComplete {
			gaps = append(gaps, "origin_hint_unavailable")
		}
		if m.Name != name {
			state = "unknown"
			gaps = append(gaps, "package_alias_unverified")
		}
		d := AppDependency{ID: digest("app-install-v1", c.hostKey, e.ScopeID, "npm", candidate), Name: m.Name, NormalizedName: m.Name, Version: m.Version, Ecosystem: "npm", Path: candidate, MetadataPath: file, Origin: origin, State: state, Gaps: gaps, EvidenceID: digest(file, string(b))}
		c.add(e, d)
		// Nested locations remain separate subjects, not a flattened name map.
		if strings.Count(real, "/node_modules/") < 8 {
			c.nested(root, e, path.Join(real, "node_modules"))
			if strings.Contains(real, "/node_modules/.pnpm/") {
				parent := path.Dir(real)
				if strings.HasPrefix(path.Base(parent), "@") {
					parent = path.Dir(parent)
				}
				c.nested(root, e, parent)
			}
		} else {
			appReadGap(e, "nested_environment_depth_budget")
		}
	}
}

func (c *appCollector) python(root *os.Root, e *AppEnvironment) {
	entries, truncated, err := c.list(root, e.Path, 4096)
	if err != nil {
		appReadGap(e, "directory_unreadable")
	}
	if truncated {
		appReadGap(e, "directory_entry_budget")
	}
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasSuffix(name, ".pth") {
			b, err := c.read(root, path.Join(e.Path, name), 64<<10)
			if err != nil {
				e.SearchPathGaps = appendAppGap(e.SearchPathGaps, "pth_unreadable")
				continue
			}
			for _, line := range strings.Split(string(b), "\n") {
				line = strings.TrimSpace(line)
				if line == "" || strings.HasPrefix(line, "#") {
					continue
				}
				if strings.HasPrefix(line, "import ") || strings.HasPrefix(line, "import\t") {
					e.SearchPathGaps = appendAppGap(e.SearchPathGaps, "executable_pth_not_evaluated")
					continue
				}
				target := line
				if !strings.HasPrefix(target, "/") {
					target = path.Join(e.Path, target)
				}
				c.collect(root, ExecutionScope{ID: e.ScopeID, Kind: e.ScopeKind}, "PyPI", path.Clean(target), e.Prefix)
			}
			continue
		}
		if !strings.HasSuffix(name, ".dist-info") && !strings.HasSuffix(name, ".egg-info") {
			continue
		}
		base := path.Join(e.Path, name)
		file := base
		if entry.IsDir() {
			file = path.Join(base, "METADATA")
		}
		b, err := c.read(root, file, 256<<10)
		if os.IsNotExist(err) && entry.IsDir() {
			file = path.Join(base, "PKG-INFO")
			b, err = c.read(root, file, 256<<10)
		}
		if err != nil {
			appReadGap(e, "package_metadata_unreadable")
			continue
		}
		display, version, err := parsePythonMetadata(b)
		if err != nil {
			appReadGap(e, "package_metadata_invalid")
			continue
		}
		normalized, _ := normalizePythonName(display)
		origin := "unknown"
		gaps := []string{}
		if entry.IsDir() {
			installer, ie := c.read(root, path.Join(base, "INSTALLER"), 4096)
			direct, de := c.read(root, path.Join(base, "direct_url.json"), 64<<10)
			if ie != nil && !os.IsNotExist(ie) || de != nil && !os.IsNotExist(de) {
				gaps = append(gaps, "origin_unreadable")
			} else {
				origin, err = pythonMetadataOrigin(string(installer), direct)
				if err != nil {
					gaps = append(gaps, "origin_invalid")
				}
				if origin == "unknown" && len(installer) == 0 && len(direct) == 0 && pythonDistributionDirectory.MatchString(e.Path) {
					origin = "distribution_candidate"
				}
			}
		} else if pythonDistributionDirectory.MatchString(e.Path) {
			origin = "distribution_candidate"
		}
		state := "collected"
		if len(gaps) > 0 {
			state = "unknown"
		}
		c.add(e, AppDependency{ID: digest("app-install-v1", c.hostKey, e.ScopeID, "PyPI", e.Path, normalized), Name: display, NormalizedName: normalized, Version: version, Ecosystem: "PyPI", Path: e.Path, MetadataPath: file, Origin: origin, State: state, Gaps: gaps, EvidenceID: digest(file, string(b))})
	}
}

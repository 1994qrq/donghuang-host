package inventory

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

func runtimeFiles(root *os.Root, prefix, exe string) (string, []string, []string) {
	evidence := []string{}
	mapped := []string{}
	state := "current"
	if strings.HasSuffix(exe, " (deleted)") {
		state = "stale"
		evidence = append(evidence, "executable_deleted")
	}
	if b, e := read(root, prefix+"maps", 2<<20); e == nil {
		for _, line := range strings.Split(string(b), "\n") {
			f := strings.Fields(line)
			if len(f) > 5 && (strings.HasPrefix(f[5], "/memfd:") || f[5] == "/dev/zero") {
				continue
			}
			if len(f) > 5 && strings.Contains(f[1], "x") && strings.HasPrefix(f[5], "/") && len(mapped) < 64 && !contains(mapped, f[5]) {
				mapped = append(mapped, f[5])
			}
			if len(f) > 6 && strings.HasPrefix(f[5], "/") && strings.Contains(f[1], "x") && strings.HasSuffix(line, " (deleted)") {
				state = "stale"
				if len(evidence) < 32 {
					evidence = append(evidence, "mapped_file_deleted:"+digest(line))
				}
			}
		}
	} else if state != "stale" {
		state = "unknown"
		evidence = append(evidence, "maps_unreadable")
	}
	return state, evidence, mapped
}

// Only read installed metadata or lock records; never invoke npm, pip, an
// interpreter, package scripts, or anything named by an untrusted manifest.
func installedDependencies(root *os.Root, cwd string, readers ...evidenceReader) []Dependency {
	read := chooseReader(readers)
	out := []Dependency{}
	seen := map[string]bool{}
	base := strings.TrimPrefix(filepath.ToSlash(cwd), "/")
	add := func(name, version, ecosystem, evidence, kind string) {
		key := ecosystem + "/" + name + "/" + version
		if depName.MatchString(name) && depVersion.MatchString(version) && len(out) < 256 && !seen[key] {
			out = append(out, Dependency{name, version, ecosystem, evidence, kind})
			seen[key] = true
		}
	}
	paths := map[string]bool{}
	if b, e := read(root, base+"/package.json", 256<<10); e == nil {
		var m struct {
			Dependencies map[string]string `json:"dependencies"`
		}
		if json.Unmarshal(b, &m) == nil {
			for name := range m.Dependencies {
				if depName.MatchString(name) {
					paths["node_modules/"+name] = true
				}
			}
		}
	}
	for _, lock := range []string{"node_modules/.package-lock.json", "package-lock.json"} {
		b, e := read(root, base+"/"+lock, 2<<20)
		if e != nil {
			continue
		}
		var m struct {
			Packages map[string]struct {
				Name    string `json:"name"`
				Version string `json:"version"`
			} `json:"packages"`
		}
		if json.Unmarshal(b, &m) != nil {
			continue
		}
		keys := []string{}
		for k := range m.Packages {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if len(paths) >= 512 {
				break
			}
			if strings.HasPrefix(k, "node_modules/") && !strings.Contains(k, "..") && !strings.ContainsAny(k, "\\\x00") && filepath.ToSlash(filepath.Clean(k)) == k {
				paths[k] = true
			}
		}
	}
	keys := []string{}
	for k := range paths {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, p := range keys {
		file := base + "/" + p + "/package.json"
		b, e := read(root, file, 128<<10)
		if e != nil {
			continue
		}
		var m struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		}
		if json.Unmarshal(b, &m) == nil {
			add(m.Name, m.Version, "npm", digest(file, string(b)), "installed")
		}
	}
	return out
}

func pythonDependencies(root *os.Root, cwd, exe string, readers ...evidenceReader) []Dependency {
	read := chooseReader(readers)
	if !strings.HasPrefix(filepath.Base(exe), "python") {
		return nil
	}
	out := []Dependency{}
	seen := map[string]bool{}
	base := strings.TrimPrefix(filepath.ToSlash(cwd), "/")
	add := func(name, version, ecosystem, evidence, kind string) {
		key := ecosystem + "/" + name + "/" + version
		if depName.MatchString(name) && depVersion.MatchString(version) && len(out) < 256 && !seen[key] {
			out = append(out, Dependency{name, version, ecosystem, evidence, kind})
			seen[key] = true
		}
	}
	// Virtual environments next to the running application's cwd. System Python
	// distributions are scanned separately below, without assuming declared pins.
	// Distribution-managed Python libraries must use the distributor's source
	// package/backport status, not an upstream PyPI version comparison.
	dirs := []string{}
	for _, parent := range []string{base + "/.venv/lib", base + "/venv/lib", "usr/local/lib"} {
		d, e := root.Open(parent)
		if e != nil {
			continue
		}
		entries, _ := d.ReadDir(128)
		d.Close()
		for _, v := range entries {
			if v.IsDir() && strings.HasPrefix(v.Name(), "python3.") {
				dirs = append(dirs, parent+"/"+v.Name()+"/site-packages", parent+"/"+v.Name()+"/dist-packages")
			}
		}
	}
	for _, dir := range dirs {
		d, e := root.Open(dir)
		if e != nil {
			continue
		}
		entries, _ := d.ReadDir(513)
		d.Close()
		sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
		for _, v := range entries {
			if !strings.HasSuffix(v.Name(), ".dist-info") && !strings.HasSuffix(v.Name(), ".egg-info") {
				continue
			}
			file := dir + "/" + v.Name() + "/METADATA"
			if !v.IsDir() && strings.HasSuffix(v.Name(), ".egg-info") {
				file = dir + "/" + v.Name()
			}
			b, e := read(root, file, 256<<10)
			if e != nil && v.IsDir() {
				file = dir + "/" + v.Name() + "/PKG-INFO"
				b, e = read(root, file, 256<<10)
			}
			if e != nil {
				continue
			}
			name, version, parseErr := parsePythonMetadata(b)
			if parseErr == nil {
				add(name, version, "PyPI", digest(file, string(b)), "installed")
			}
		}
	}
	return out
}

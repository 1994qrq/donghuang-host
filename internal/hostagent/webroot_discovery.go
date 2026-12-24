package hostagent

import (
	"context"
	"encoding/json"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"donghuang/internal/inventory"
)

// The default web root is /var/www. Hosts built by panel software keep sites
// elsewhere — a Baota install puts them under /www/wwwroot — so with the
// default configuration the script-write sensor covers nothing at all on those
// machines, and the console has no way to say so.
//
// Discovery uses only what the running service already exposes: the config
// file named on its command line, plus the include directory next to it. It
// reads those files as text; it never executes a config, never shells out, and
// never uses the service's own credentials.
//
// A discovered root is a candidate, not a verified fact about the site. It is
// reported alongside the configured roots and recorded when unreadable, so an
// uncovered host reads as uncovered instead of clean.

const (
	webRootMaxFiles = 24
	webRootMaxBytes = 256 << 10
	webRootMaxRoots = 16
)

var (
	nginxRootLine    = regexp.MustCompile(`(?m)^\s*root\s+([^;\s]+)\s*;`)
	apacheRootLine   = regexp.MustCompile(`(?mi)^\s*DocumentRoot\s+"?([^"\s]+)"?`)
	phpOpenBaseLine  = regexp.MustCompile(`(?mi)^\s*open_basedir\s*=\s*([^\r\n;]+)`)
	webRootInclude   = regexp.MustCompile(`(?m)^\s*include\s+([^;\s]+)\s*;`)
	webRootSafeChars = regexp.MustCompile(`^/[A-Za-z0-9._+\-/]+$`)
	unitExecStart    = regexp.MustCompile(`(?m)^\s*ExecStart(?:Pre|Post)?=\s*(?:[-+!@:]?)(.+)$`)
)

type discoveredWebRoot struct {
	Path   string
	Source string
}

// discoverWebRoots returns roots named by configs the service actually opened.
// It is bounded in files and bytes, and every unreadable candidate becomes an
// explicit entry rather than being dropped.
func discoverWebRoots(ctx context.Context, root string, s inventory.Snapshot, configured []string) (roots []string, gaps []string) {
	seen := map[string]bool{}
	add := func(p string) {
		p = path.Clean(p)
		if !webRootSafeChars.MatchString(p) || p == "/" || seen[p] {
			return
		}
		for _, have := range configured {
			if have == p {
				return
			}
		}
		if len(roots) >= webRootMaxRoots {
			gaps = append(gaps, "站点根目录候选人超过 16 项，未全部纳入")
			return
		}
		seen[p] = true
		roots = append(roots, p)
	}
	budget := int64(webRootMaxBytes)
	files := 0
	read := func(p string) string {
		if ctx.Err() != nil || files >= webRootMaxFiles || budget <= 0 {
			return ""
		}
		files++
		data, err := sensorRead(root, p, min(budget, 64<<10))
		if err != nil {
			return ""
		}
		budget -= int64(len(data))
		return string(data)
	}
	for _, asset := range s.Assets {
		kind := logServiceType(asset)
		if kind != "nginx" && kind != "apache" && kind != "php_fpm" {
			continue
		}
		for _, pr := range asset.Processes {
			if pr.PID <= 0 {
				continue
			}
			configs := serviceConfigCandidates(root, kind, pr, read)
			if len(configs) == 0 {
				gaps = append(gaps, "未找到服务配置候选："+kind+"/"+strconv.Itoa(pr.PID))
				continue
			}
			readAny := false
			for _, conf := range configs {
				text := read(conf)
				if text == "" {
					continue
				}
				readAny = true
				switch kind {
				case "nginx":
					collectNginxRoots(root, text, read, add, &gaps)
				case "apache":
					for _, m := range apacheRootLine.FindAllStringSubmatch(text, -1) {
						add(m[1])
					}
				}
				// PHP's open_basedir names the same directory from the other side.
				for _, m := range phpOpenBaseLine.FindAllStringSubmatch(text, -1) {
					for _, part := range strings.Split(m[1], ":") {
						add(strings.TrimSpace(part))
					}
				}
			}
			if !readAny {
				gaps = append(gaps, "配置文件不可读："+configs[0])
			}
		}
	}
	sort.Strings(roots)
	sort.Strings(gaps)
	return roots, gaps
}

// configFromCommandLine extracts the first explicit configuration path. A
// cmdline is NUL-separated on Linux.
func configFromCommandLine(raw string) string {
	paths := configPathsFromArgs(strings.Fields(strings.ReplaceAll(raw, "\x00", " ")))
	if len(paths) > 0 {
		return paths[0]
	}
	return ""
}

func configPathsFromArgs(fields []string) []string {
	paths := []string{}
	for i, f := range fields {
		if (f == "-c" || f == "-f" || f == "--config" || f == "--config-file") && i+1 < len(fields) {
			if strings.HasPrefix(fields[i+1], "/") {
				paths = append(paths, path.Clean(fields[i+1]))
			}
			continue
		}
		for _, prefix := range []string{"-c", "-f", "--config=", "--config-file="} {
			if strings.HasPrefix(f, prefix) && len(f) > len(prefix) && strings.HasPrefix(f[len(prefix):], "/") {
				paths = append(paths, path.Clean(f[len(prefix):]))
				break
			}
		}
	}
	return uniquePaths(paths)
}

func uniquePaths(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, p := range in {
		if p == "" || seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	return out
}

func serviceConfigCandidates(root, kind string, pr inventory.Process, read func(string) string) []string {
	paths := []string{}
	if pr.PID > 0 {
		paths = append(paths, configPathsFromArgs(strings.Fields(strings.ReplaceAll(read("/proc/"+strconv.Itoa(pr.PID)+"/cmdline"), "\x00", " ")))...)
	}
	if pr.Unit != "" {
		for _, unitPath := range []string{"/etc/systemd/system/" + pr.Unit, "/run/systemd/system/" + pr.Unit, "/usr/lib/systemd/system/" + pr.Unit, "/lib/systemd/system/" + pr.Unit} {
			unit := read(unitPath)
			if unit == "" {
				continue
			}
			for _, line := range unitExecStart.FindAllStringSubmatch(unit, -1) {
				paths = append(paths, configPathsFromArgs(strings.Fields(line[1]))...)
			}
		}
	}
	if config := builtInConfig(kind, pr.Executable); config != "" {
		paths = append(paths, config)
	}
	paths = append(paths, defaultServiceConfigs(kind)...)
	return uniquePaths(paths)
}

// builtInConfig is the file a server built from source reads when nothing else
// is named: the program is in PREFIX/sbin or PREFIX/bin, the file in PREFIX/conf.
func builtInConfig(kind, executable string) string {
	name := map[string]string{"nginx": "nginx.conf", "apache": "httpd.conf"}[kind]
	dir := path.Dir(strings.TrimSuffix(executable, " (deleted)"))
	prefix := path.Dir(dir)
	if name == "" || !path.IsAbs(executable) || prefix == "/" || prefix == "/usr" || path.Base(dir) != "sbin" && path.Base(dir) != "bin" {
		return ""
	}
	return prefix + "/conf/" + name
}

func defaultServiceConfigs(kind string) []string {
	switch kind {
	case "nginx":
		return []string{"/etc/nginx/nginx.conf", "/usr/local/nginx/conf/nginx.conf", "/www/server/nginx/conf/nginx.conf"}
	case "apache":
		return []string{"/etc/apache2/apache2.conf", "/etc/httpd/conf/httpd.conf", "/usr/local/apache2/conf/httpd.conf"}
	case "php_fpm":
		return []string{"/etc/php-fpm.conf", "/etc/php/8.3/fpm/php-fpm.conf", "/etc/php/8.2/fpm/php-fpm.conf", "/etc/php/8.1/fpm/php-fpm.conf"}
	default:
		return nil
	}
}

// collectNginxRoots reads root directives and one level of include, which is
// where panel software puts per-site files.
func collectNginxRoots(root, text string, read func(string) string, add func(string), gaps *[]string) {
	for _, m := range nginxRootLine.FindAllStringSubmatch(text, -1) {
		add(m[1])
	}
	dir := ""
	for _, m := range webRootInclude.FindAllStringSubmatch(text, -1) {
		inc := m[1]
		if strings.ContainsAny(inc, "*") {
			dir = path.Dir(inc)
			continue
		}
		if nested := read(inc); nested != "" {
			for _, r := range nginxRootLine.FindAllStringSubmatch(nested, -1) {
				add(r[1])
			}
		}
	}
	if dir != "" {
		// One bounded directory listing; entry names are not trusted as paths
		// until they pass the same character check as any other root.
		if entries, err := listDirLimited(root, dir); err == nil {
			for _, name := range entries {
				if !strings.HasSuffix(name, ".conf") {
					continue
				}
				if nested := read(path.Join(dir, name)); nested != "" {
					for _, r := range nginxRootLine.FindAllStringSubmatch(nested, -1) {
						add(r[1])
					}
				}
			}
		} else {
			*gaps = append(*gaps, "include 目录无法列举："+dir)
		}
	}
}

// listDirLimited lists one directory without following symlinks or recursing.
// The caller reads at most webRootMaxFiles entries after this.
func listDirLimited(root, dir string) ([]string, error) {
	fs, err := os.OpenRoot(root)
	if err != nil {
		return nil, err
	}
	defer fs.Close()
	f, err := fs.Open(strings.TrimPrefix(path.Clean(dir), "/"))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	entries, err := f.ReadDir(webRootMaxFiles)
	if err != nil && len(entries) == 0 {
		return nil, err
	}
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() && e.Type()&os.ModeSymlink == 0 {
			out = append(out, e.Name())
		}
	}
	return out, nil
}

// A hint is private agent state, never the administrator's configuration. The
// privileged adapter checks its owner, current boot, age and directory scope.
func (a *Agent) publishAuditCandidates(now time.Time, boot string, roots []string) error {
	data, err := json.Marshal(struct {
		Boot  string    `json:"boot"`
		At    time.Time `json:"at"`
		Roots []string  `json:"roots"`
	}{boot, now.UTC(), append([]string{}, roots...)})
	if err != nil {
		return err
	}
	return a.writeConfigBytes(filepath.Join(filepath.Dir(a.path), "web-root-candidates.json"), data)
}

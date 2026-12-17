package hostagent

import (
	"os"
	"path"
	"sort"
	"strconv"
	"strings"

	"donghuang/internal/inventory"
)

type discoveredLog struct {
	Path   string
	Assets []string
	Format string
	Error  string
	// Service names the parser a non-HTTP service log was recognised as. Empty
	// means an ordinary web access log, which is what every source was before
	// these existed.
	Service string
	// SampleOffset is where the sample that identified the file began. A
	// service log found this way starts reading there, not at EOF: the lines
	// that revealed what the file was are the ones worth keeping.
	SampleOffset int64
}

// A source-installed nginx can have no package ownership (e.g. Baota). The
// kernel-reported executable name is enough to select a log parser, but does
// not grant the asset a verified software identity or version for CVE matching.
func logServiceType(a inventory.Asset) string {
	if a.ObservedType != "" && a.ObservedType != "unknown" {
		return a.ObservedType
	}
	for _, p := range a.Processes {
		base := path.Base(strings.TrimSuffix(p.Executable, " (deleted)"))
		switch {
		case base == "nginx":
			return "nginx"
		case base == "apache2" || base == "httpd":
			return "apache"
		case base == "php-fpm" || strings.HasPrefix(base, "php-fpm"):
			return "php_fpm"
		case base == "node" || base == "nodejs":
			return "nodejs"
		case base == "python" || strings.HasPrefix(base, "python3"):
			return "python"
		}
	}
	return "unknown"
}

// Discover from files actually opened by observed service processes. This also
// covers nonstandard nginx/apache/php-fpm paths without executing their configs
// or inheriting provider credentials into discovered binaries.
func discoverLogs(root string, s inventory.Snapshot, manual []LogSource) []discoveredLog {
	fs, err := os.OpenRoot(root)
	if err != nil {
		return []discoveredLog{{Path: "host-root", Error: err.Error()}}
	}
	defer fs.Close()
	logs := map[string]*discoveredLog{}
	seen := map[string]bool{}
	visited := 0
	limited := false
	add := func(p, id, format string) {
		if !safeSensorPath(p) {
			return
		}
		v := logs[p]
		if v == nil {
			if len(logs) >= 64 {
				limited = true
				return
			}
			v = &discoveredLog{Path: p, Format: format}
			logs[p] = v
		}
		v.Assets = appendString(v.Assets, id)
	}
	for _, a := range s.Assets {
		kind := logServiceType(a)
		if kind != "nginx" && kind != "apache" && kind != "php_fpm" && kind != "nodejs" && kind != "python" {
			continue
		}
		found := false
		for _, pr := range a.Processes {
			key := a.ID + "/" + strconv.Itoa(pr.PID)
			if seen[key] || visited >= 256 {
				continue
			}
			seen[key] = true
			visited++
			dir := "proc/" + strconv.Itoa(pr.PID) + "/fd"
			f, e := fs.Open(dir)
			if e != nil {
				continue
			}
			entries, e := f.ReadDir(256)
			f.Close()
			if e != nil && len(entries) == 0 {
				continue
			}
			for _, fd := range entries {
				target, e := fs.Readlink(dir + "/" + fd.Name())
				if e != nil || strings.HasSuffix(target, " (deleted)") {
					continue
				}
				base := strings.ToLower(path.Base(target))
				writable := false
				if info, e := sensorRead(root, "/proc/"+strconv.Itoa(pr.PID)+"/fdinfo/"+fd.Name(), 4096); e == nil {
					for _, line := range strings.Split(string(info), "\n") {
						parts := strings.Fields(line)
						if len(parts) == 2 && parts[0] == "flags:" {
							flags, e := strconv.ParseUint(parts[1], 8, 64)
							writable = e == nil && flags&3 != 0
						}
					}
				}
				if !writable {
					continue
				}
				if (kind == "nodejs" || kind == "python") && !strings.Contains(base, "access") && !strings.Contains(base, "error") {
					continue
				}
				if at := strings.Index(target, ".log."); at >= 0 {
					target = target[:at+4]
				}
				if !strings.HasSuffix(target, ".log") {
					continue
				}
				format := "auto"
				if strings.Contains(base, "error") || strings.Contains(base, "fpm") && !strings.Contains(base, "access") {
					format = "error"
				}
				add(target, a.ID, format)
				found = true
			}
		}
		if !found && (kind == "nginx" || kind == "apache" || kind == "php_fpm") {
			name := "service:" + a.ID
			if len(logs) < 64 {
				logs[name] = &discoveredLog{Path: name, Assets: []string{a.ID}, Error: "未发现可读的打开日志；请核对访问日志是否启用或手动指定路径"}
			}
		}
	}
	for _, source := range manual {
		known := false
		for _, a := range s.Assets {
			known = known || a.ID == source.AssetID
		}
		if !known {
			logs["manual:"+source.Path] = &discoveredLog{Path: source.Path, Error: "指定的监听资产不存在，请更新映射"}
			continue
		}
		add(source.Path, source.AssetID, source.Format)
		if v := logs[source.Path]; v != nil {
			v.Format = source.Format
			v.Assets = []string{source.AssetID}
		}
	}
	out := []discoveredLog{}
	for _, v := range logs {
		sort.Strings(v.Assets)
		out = append(out, *v)
	}
	if limited {
		out = append(out, discoveredLog{Path: "discovery:limit", Error: "日志来源超过本机64项采集额度，存在未采集来源；请核对日志映射与防护覆盖"})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

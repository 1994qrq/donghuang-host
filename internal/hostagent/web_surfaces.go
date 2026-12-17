package hostagent

import (
	"context"
	"os"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"donghuang/internal/inventory"
)

// A decoy path only ever fires through a site's own access log, so the useful
// question on a real host is not "can we place bait" but "whose log are we
// reading". A panel keeps one access log per site and rewrites its vhost
// config whenever the owner adds, removes or moves a site; the log file is
// opened by the server process, which is how discoverLogs finds it without
// knowing the panel's layout.
//
// What that leaves unanswered is the map: which name, which directory, which
// backend, and — the only one that changes behaviour — whether any log of that
// server is actually being read. This file builds that map from the configs
// the running server already has open, and says plainly which sites are
// unwatched. It does not follow the panel's own database and it does not
// assume a layout: the vhost directories it visits are the ones the server's
// own config includes.
//
// Every surface is a claim about configuration, not about traffic. A surface
// with no readable log is reported as uncovered rather than assumed silent.

const (
	webSurfaceMaxFiles  = 64
	webSurfaceMaxBytes  = 512 << 10
	webSurfaceMaxListed = 64
)

type webSurface struct {
	Server          string   `json:"server"`
	Names           []string `json:"names,omitempty"`
	Root            string   `json:"root,omitempty"`
	Backends        []string `json:"backends,omitempty"`
	Config          string   `json:"config"`
	AssetID         string   `json:"asset_id,omitempty"`
	Watched         bool     `json:"watched"`
	AccessLogs      []string `json:"access_logs,omitempty"`
	LogState        string   `json:"log_state,omitempty"`
	AuditState      string   `json:"audit_state,omitempty"`
	ListenPorts     []uint16 `json:"configured_listen_ports,omitempty"`
	ListenEndpoints []string `json:"configured_listen_endpoints,omitempty"`
}

var (
	nginxNameLine  = regexp.MustCompile(`(?m)^\s*server_name\s+([^;]+);`)
	nginxFindRoot  = regexp.MustCompile(`(?m)^\s*root\s+([^;]+);`)
	nginxUpstream  = regexp.MustCompile(`(?m)^\s*(?:proxy_pass|fastcgi_pass|uwsgi_pass|grpc_pass)\s+([^;]+);`)
	nginxAccess    = regexp.MustCompile(`(?m)^\s*access_log\s+([^;]+);`)
	nginxListen    = regexp.MustCompile(`(?m)^\s*listen\s+([^;]+);`)
	apacheAccess   = regexp.MustCompile(`(?mi)^\s*CustomLog\s+([^\s]+)([^\n]*)`)
	apacheName     = regexp.MustCompile(`(?mi)^\s*Server(?:Name|Alias)\s+(\S+)`)
	apacheUpstream = regexp.MustCompile(`(?mi)^\s*ProxyPass\s+"?([^"\s]+)"?`)
)

func configuredListenPorts(raw string) []uint16 {
	out := []uint16{}
	for _, m := range nginxListen.FindAllStringSubmatch(raw, -1) {
		fields := strings.Fields(m[1])
		if len(fields) == 0 || strings.ContainsAny(fields[0], "$/") || strings.HasPrefix(fields[0], "unix:") {
			continue
		}
		addr := strings.Trim(fields[0], `"'`)
		port, err := strconv.ParseUint(addr[strings.LastIndexByte(addr, ':')+1:], 10, 16)
		if err == nil && port > 0 && !containsPort(out, uint16(port)) && len(out) < 16 {
			out = append(out, uint16(port))
		}
	}
	return out
}
func containsPort(a []uint16, p uint16) bool {
	for _, x := range a {
		if x == p {
			return true
		}
	}
	return false
}

// discoverWebSurfaces reads the same bounded set of files as the root
// discovery and keeps the structure around them: names, document root and the
// upstream each site forwards to. Unreadable includes and over-budget files
// become gaps, never silent omissions.
func discoverWebSurfaces(ctx context.Context, root string, s inventory.Snapshot) (surfaces []webSurface, gaps []string) {
	budget := int64(webSurfaceMaxBytes)
	files := 0
	limited := false
	cache := map[string]string{}
	read := func(p string) string {
		if body, ok := cache[p]; ok {
			return body
		}
		if ctx.Err() != nil || files >= webSurfaceMaxFiles || budget <= 0 {
			limited = true
			return ""
		}
		files++
		cache[p] = ""
		data, err := readSiteFile(root, p, min(budget, 64<<10))
		if err != nil {
			return ""
		}
		budget -= int64(len(data))
		cache[p] = string(data)
		return cache[p]
	}
	seen := map[string]bool{}
	dirs := map[string]bool{}
	for _, asset := range s.Assets {
		kind := logServiceType(asset)
		if kind != "nginx" && kind != "apache" {
			continue
		}
		foundConfig := false
		for _, pr := range asset.Processes {
			if pr.PID <= 0 {
				continue
			}
			configs := serviceConfigCandidates(root, kind, pr, read)
			var collect func(string, string)
			collect = func(file, body string) {
				if dirs[file] {
					return
				}
				dirs[file] = true
				for _, surface := range parseWebConfig(kind, file, body) {
					key := file + "\x00" + surface.Root + "\x00" + strings.Join(surface.Names, ",")
					if seen[key] {
						continue
					}
					if len(surfaces) >= webSurfaceMaxListed {
						gaps = append(gaps, "站点数量超过 64 个，未全部列出")
						return
					}
					seen[key] = true
					surface.AssetID = asset.ID
					surfaces = append(surfaces, surface)
				}
				// Site files usually live in a directory this config includes.
				for i, inc := range webRootInclude.FindAllStringSubmatch(body, webSurfaceMaxFiles+1) {
					if i == webSurfaceMaxFiles {
						limited = true
						break
					}
					if limited || len(gaps) >= webSurfaceMaxFiles {
						limited = true
						break
					}
					target := strings.Trim(inc[1], `"'`)
					if !path.IsAbs(target) || strings.Contains(target, "$") {
						gaps = appendString(gaps, "站点配置引用路径无法确认："+file)
						continue
					}
					complete := true
					matches := sensorGlobLimited(root, target, webSurfaceMaxFiles, &complete)
					if !complete {
						gaps = appendString(gaps, "站点配置目录无法完整列举："+path.Dir(target))
					}
					for _, nested := range matches {
						if limited || len(gaps) >= webSurfaceMaxFiles {
							limited = true
							break
						}
						if dirs[nested] {
							continue
						}
						if child := read(nested); child != "" {
							collect(nested, child)
						} else if !limited {
							gaps = appendString(gaps, "站点引用配置为空或无法读取："+nested)
						}
					}
				}
			}
			for _, conf := range configs {
				if body := read(conf); body != "" {
					foundConfig = true
					collect(conf, body)
				}
			}
		}
		if !foundConfig && !limited {
			gaps = appendString(gaps, "未找到可读的站点配置："+kind+"/"+asset.ID)
		}
		if limited || len(gaps) >= webSurfaceMaxFiles {
			limited = true
			break
		}
	}
	if limited {
		gaps = appendString(gaps, "站点配置读取达到预算或已中断，部分站点未核实")
	}
	sort.Slice(surfaces, func(i, j int) bool {
		if surfaces[i].Config != surfaces[j].Config {
			return surfaces[i].Config < surfaces[j].Config
		}
		return surfaces[i].Root < surfaces[j].Root
	})
	sort.Strings(gaps)
	return surfaces, gaps
}

// Debian and Ubuntu ship both extensionless files and links here. Resolve a
// link only to the matching sites-available directory, within the host root.
func readSiteFile(root, name string, limit int64) ([]byte, error) {
	dir := path.Dir(name)
	if dir != "/etc/nginx/sites-enabled" && dir != "/etc/apache2/sites-enabled" {
		return sensorRead(root, name, limit)
	}
	fs, err := os.OpenRoot(root)
	if err != nil {
		return nil, err
	}
	defer fs.Close()
	target := resolveHost(fs, name, true)
	if target != name && path.Dir(target) != path.Join(path.Dir(dir), "sites-available") {
		return nil, os.ErrPermission
	}
	return sensorRead(root, target, limit)
}

// parseWebConfig extracts one entry per virtual host. The brace scan is
// deliberately literal: it counts braces and skips comments and quoted
// strings, which is enough to keep two neighbouring server blocks apart
// without pretending to be a full nginx parser.
func parseWebConfig(kind, file, text string) []webSurface {
	switch kind {
	case "nginx":
		return nginxSurfaces(file, text)
	case "apache":
		return apacheSurfaces(file, text)
	}
	return nil
}

func nginxSurfaces(file, text string) []webSurface {
	out := []webSurface{}
	for _, block := range nginxServerBodies(text) {
		body := block.directives
		s := webSurface{Server: "nginx", Config: file, ListenPorts: configuredListenPorts(body)}
		for _, m := range nginxListen.FindAllStringSubmatch(body, -1) {
			f := strings.Fields(m[1])
			if len(f) > 0 && len(f[0]) <= 128 && !strings.ContainsAny(f[0], "$/") && len(s.ListenEndpoints) < 16 {
				s.ListenEndpoints = appendString(s.ListenEndpoints, strings.Trim(f[0], `"'`))
			}
		}
		for _, m := range nginxAccess.FindAllStringSubmatch(body, -1) {
			f := strings.Fields(m[1])
			if len(f) == 0 {
				continue
			}
			if f[0] == "off" {
				s.LogState = "disabled"
				continue
			}
			if strings.Contains(m[1], "if=") {
				s.LogState = "conditional"
			}
			if p := cleanRoot(f[0]); p != "" {
				s.AccessLogs = appendString(s.AccessLogs, p)
			}
		}
		if block.partialLogs && s.LogState != "disabled" {
			s.LogState = "conditional"
		}
		for _, m := range nginxNameLine.FindAllStringSubmatch(body, -1) {
			s.Names = appendNames(s.Names, m[1])
		}
		if m := nginxFindRoot.FindStringSubmatch(body); m != nil {
			s.Root = cleanRoot(m[1])
		}
		for _, m := range nginxUpstream.FindAllStringSubmatch(body, -1) {
			s.Backends = appendNames(s.Backends, m[1])
		}
		if len(s.Names) == 0 && s.Root == "" && len(s.Backends) == 0 {
			continue
		}
		out = append(out, s)
	}
	return out
}

func apacheSurfaces(file, text string) []webSurface {
	out := []webSurface{}
	for _, body := range apacheBlocks(text) {
		s := webSurface{Server: "apache", Config: file}
		for _, m := range apacheAccess.FindAllStringSubmatch(body, -1) {
			if strings.Contains(m[2], "env=") || strings.Contains(m[2], "expr=") {
				s.LogState = "conditional"
			}
			if p := cleanRoot(m[1]); p != "" {
				s.AccessLogs = appendString(s.AccessLogs, p)
			}
		}
		for _, m := range apacheName.FindAllStringSubmatch(body, -1) {
			s.Names = appendNames(s.Names, m[1])
		}
		if m := apacheRootLine.FindStringSubmatch(body); m != nil {
			s.Root = cleanRoot(m[1])
		}
		for _, m := range apacheUpstream.FindAllStringSubmatch(body, -1) {
			s.Backends = appendNames(s.Backends, m[1])
		}
		if len(s.Names) == 0 && s.Root == "" && len(s.Backends) == 0 {
			continue
		}
		out = append(out, s)
	}
	return out
}

type nginxServerBody struct {
	directives  string
	partialLogs bool
}

// nginxServerBodies accepts both a separate vhost file and the main nginx.conf.
// Only direct HTTP children are sites. Never borrow logging from a location or
// a different server. Produce one directive per line, even for compact configs.
func nginxServerBodies(text string) []nginxServerBody {
	var out []nginxServerBody
	partialLogs := false
	var directive, body strings.Builder
	depth, httpDepth, serverDepth := 0, -1, -1
	flush := func() string {
		value := strings.TrimSpace(directive.String())
		directive.Reset()
		return value
	}
	for i := 0; i < len(text); i++ {
		switch text[i] {
		case '#':
			for i < len(text) && text[i] != '\n' {
				i++
			}
			directive.WriteByte(' ')
		case '"', '\'':
			quote := text[i]
			directive.WriteByte(quote)
			for i++; i < len(text) && text[i] != quote; i++ {
				if text[i] == '\\' {
					directive.WriteByte('\\')
					i++
					if i == len(text) {
						return out
					}
				}
				if text[i] == '\n' || text[i] == '\r' || text[i] == ';' {
					directive.WriteByte(' ')
				} else {
					directive.WriteByte(text[i])
				}
			}
			directive.WriteByte(quote)
		case '\\':
			directive.WriteByte('\\')
			i++
			if i < len(text) && text[i] != '\n' && text[i] != '\r' {
				directive.WriteByte(text[i])
			}
		case ';':
			value := flush()
			if serverDepth < 0 {
				continue
			}
			fields := strings.Fields(value)
			if len(fields) == 0 {
				continue
			}
			if depth > serverDepth {
				switch fields[0] {
				case "proxy_pass", "fastcgi_pass", "uwsgi_pass", "grpc_pass":
				case "access_log":
					// An override can make the site log incomplete.
					partialLogs = true
					continue
				default:
					continue
				}
			}
			body.WriteString(value)
			body.WriteString(";\n")
		case '{':
			if i > 0 && text[i-1] == '$' {
				end := strings.IndexByte(text[i:], '}')
				if end < 0 {
					return out
				}
				directive.WriteString(text[i : i+end+1])
				i += end
				continue
			}
			head := flush()
			if depth == 0 && head == "http" {
				httpDepth = depth + 1
			} else if head == "server" && (depth == 0 || depth == httpDepth) {
				serverDepth = depth + 1
				body.Reset()
				partialLogs = false
			}
			depth++
		case '}':
			directive.Reset()
			if depth == 0 {
				continue
			}
			if depth == serverDepth {
				out = append(out, nginxServerBody{directives: body.String(), partialLogs: partialLogs})
				serverDepth = -1
			}
			if depth == httpDepth {
				httpDepth = -1
			}
			depth--
		case '\r', '\n':
			directive.WriteByte(' ')
		default:
			directive.WriteByte(text[i])
		}
	}
	return out
}

func apacheBlocks(text string) []string {
	out := []string{}
	lower := strings.ToLower(text)
	for rest := 0; rest < len(lower); {
		open := strings.Index(lower[rest:], "<virtualhost")
		if open < 0 {
			break
		}
		open += rest
		gt := strings.IndexByte(lower[open:], '>')
		if gt < 0 {
			break
		}
		bodyStart := open + gt + 1
		end := strings.Index(lower[bodyStart:], "</virtualhost>")
		if end < 0 {
			break
		}
		out = append(out, text[bodyStart:bodyStart+end])
		rest = bodyStart + end + len("</virtualhost>")
	}
	return out
}

func appendNames(dst []string, raw string) []string {
	for _, part := range strings.Fields(strings.TrimSpace(raw)) {
		part = strings.Trim(part, `"'`)
		if part == "" || len(dst) >= 8 {
			continue
		}
		dup := false
		for _, have := range dst {
			if have == part {
				dup = true
			}
		}
		if !dup {
			dst = append(dst, part)
		}
	}
	return dst
}

func cleanRoot(raw string) string {
	p := strings.Trim(strings.TrimSpace(raw), `"'`)
	if p == "" || !strings.HasPrefix(p, "/") {
		return ""
	}
	p = path.Clean(p)
	if p == "/" || !webRootSafeChars.MatchString(p) {
		return ""
	}
	return p
}

// A sibling's opened log is not evidence for this vhost. A shared log without
// per-record vhost identity is deliberately not presented as site coverage.
func coverageOf(surfaces []webSurface, statuses []SensorSourceStatus) []webSurface {
	owners := map[string]int{}
	for _, s := range surfaces {
		for _, p := range s.AccessLogs {
			owners[p]++
		}
	}
	out := append([]webSurface(nil), surfaces...)
	for i := range out {
		s := &out[i]
		s.Watched = false
		if s.LogState == "disabled" || s.LogState == "conditional" {
			continue
		}
		s.LogState = "unverified"
		for _, p := range s.AccessLogs {
			if owners[p] != 1 {
				continue
			}
			for _, l := range statuses {
				if l.Path == p && l.Service == "" && stringIn(l.AssetIDs, s.AssetID) && l.State == "active" {
					s.Watched = true
					s.LogState = "reading"
					break
				}
			}
		}
	}
	return out
}

// backendPort reads the port out of an upstream target such as
// http://127.0.0.1:3000, 10.0.0.5:8080 or unix:/run/php.sock. It is used only
// to avoid reporting a site's own backend as an unknown website.
func backendPort(target string) uint16 {
	target = strings.TrimSpace(target)
	if target == "" || strings.HasPrefix(target, "unix:") {
		return 0
	}
	target = strings.TrimRight(target, "/")
	if slash := strings.LastIndexByte(target, '/'); slash >= 0 {
		target = target[slash+1:]
	}
	colon := strings.LastIndexByte(target, ':')
	if colon < 0 || colon+1 >= len(target) {
		return 0
	}
	n, err := strconv.Atoi(target[colon+1:])
	if err != nil || n <= 0 || n > 65535 {
		return 0
	}
	return uint16(n)
}

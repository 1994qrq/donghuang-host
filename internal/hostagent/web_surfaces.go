package hostagent

import (
	"context"
	"path"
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
	// A panel writes four small files for every site it creates.
	webSurfaceMaxFiles  = 320
	webSurfaceMaxBytes  = 512 << 10
	webSurfaceMaxFile   = 256 << 10
	webSurfaceMaxWork   = 8 << 20
	webSurfaceMaxListed = 64
)

type webSurface struct {
	Server          string   `json:"server"`
	Names           []string `json:"names,omitempty"`
	Root            string   `json:"root,omitempty"`
	Files           bool     `json:"files,omitempty"` // serves files, also when their directory is not known
	Backends        []string `json:"backends,omitempty"`
	Config          string   `json:"config"`
	AssetID         string   `json:"asset_id,omitempty"`
	Watched         bool     `json:"watched"`
	AccessLogs      []string `json:"access_logs,omitempty"`
	LogState        string   `json:"log_state,omitempty"`
	AuditState      string   `json:"audit_state,omitempty"`
	ListenPorts     []uint16 `json:"configured_listen_ports,omitempty"`
	ListenEndpoints []string `json:"configured_listen_endpoints,omitempty"`
	// LocationLogs is read from the configuration, Unlogged is what remains of
	// it when the logs that are being read are taken into account.
	LocationLogs []webLocationLog `json:"location_logs,omitempty"`
	Unlogged     []string         `json:"unlogged,omitempty"`
	// LocalOnly is a site meant for this machine alone: nobody else can reach
	// it, or it has only status pages, as the one a panel keeps.
	LocalOnly bool `json:"local_only,omitempty"`
}

func containsPort(a []uint16, p uint16) bool {
	for _, x := range a {
		if x == p {
			return true
		}
	}
	return false
}

// webServer is one running server: every port it listens on and the sites its
// configuration describes.
type webServer struct {
	kind   string
	config string
	assets []inventory.Asset
	sites  []webSurface
}

// discoverWebSurfaces reads the configuration of each running server and keeps
// the structure around the document roots: names, logs and the upstream each
// site forwards to. Unreadable includes and over-budget files become gaps,
// never silent omissions.
func discoverWebSurfaces(ctx context.Context, root string, s inventory.Snapshot) (surfaces []webSurface, gaps []string) {
	r := newSiteReader(ctx, root)
	servers := []*webServer{}
	for _, asset := range s.Assets {
		kind := logServiceType(asset)
		if kind != "nginx" && kind != "apache" {
			continue
		}
		if server := r.server(kind, asset, servers); server == nil {
			if !r.limited {
				r.gap("未找到可读的站点配置：" + kind + "（端口 " + itoa(int(asset.Port)) + "）")
			}
		} else if len(server.assets) == 0 {
			server.assets = append(server.assets, asset)
			server.sites = readSites(kind, server.config, r.plain(server.config), r)
			servers = append(servers, server)
		} else {
			server.assets = append(server.assets, asset)
		}
		if r.limited {
			break
		}
	}
	for _, server := range servers {
		for _, site := range server.sites {
			if len(surfaces) >= webSurfaceMaxListed {
				r.gaps = appendString(r.gaps, "站点数量超过 64 个，未全部列出")
				break
			}
			site.AssetID = server.assetFor(site)
			surfaces = append(surfaces, site)
		}
	}
	if gaps = r.gaps; r.limited {
		gaps = appendString(gaps, "站点配置读取达到预算或已中断，部分站点未核实")
	}
	sort.SliceStable(surfaces, func(i, j int) bool {
		if surfaces[i].Config != surfaces[j].Config {
			return surfaces[i].Config < surfaces[j].Config
		}
		return surfaces[i].Root < surfaces[j].Root
	})
	sort.Strings(gaps)
	return surfaces, gaps
}

// server finds the main configuration of the program behind an asset. A path on
// the command line, which only the first of its processes shows, is the one in
// use, and when it cannot be read no other file stands in for it. Otherwise the
// first that can be read is taken from the places a distribution or a panel
// would put it.
func (r *siteReader) server(kind string, asset inventory.Asset, known []*webServer) *webServer {
	at := func(config string) *webServer {
		for _, server := range known {
			if server.kind == kind && server.config == config {
				return server
			}
		}
		return &webServer{kind: kind, config: config}
	}
	for _, pr := range asset.Processes {
		if pr.PID <= 0 {
			continue
		}
		named := configPathsFromArgs(strings.Fields(strings.ReplaceAll(r.plain("/proc/"+itoa(pr.PID)+"/cmdline"), "\x00", " ")))
		if len(named) == 0 {
			continue
		}
		if r.plain(named[0]) != "" {
			return at(named[0])
		}
		if !r.limited {
			r.gap("站点引用配置无法读取：" + named[0])
		}
		return nil
	}
	for _, pr := range asset.Processes {
		if pr.PID <= 0 {
			continue
		}
		for _, config := range serviceConfigCandidates(r.root, kind, pr, r.plain) {
			if r.plain(config) != "" {
				return at(config)
			}
		}
	}
	return nil
}

func (w *webServer) assetFor(site webSurface) string {
	for _, port := range site.ListenPorts {
		for _, asset := range w.assets {
			if asset.Port == port {
				return asset.ID
			}
		}
	}
	return w.assets[0].ID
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

// A sibling's opened log is not evidence for this site. A log that several
// sites write to is being read, but it cannot say which of them was asked, and
// that is a state of its own. Watched means that the site's log is being read;
// Unlogged names the parts whose requests never reach it.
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
		s.Watched, s.Unlogged = false, nil
		read := func(p string) bool {
			for _, l := range statuses {
				if l.Path == p && l.Service == "" && stringIn(l.AssetIDs, s.AssetID) && l.State == "active" {
					return true
				}
			}
			return false
		}
		if s.LogState != "disabled" {
			s.LogState = "unverified"
		}
		for _, p := range s.AccessLogs {
			if !read(p) {
				continue
			}
			s.Watched = true
			if s.LogState = "shared"; owners[p] == 1 {
				s.LogState = "reading"
				break
			}
		}
		if !s.Watched {
			if s.LocalOnly {
				s.LogState = "local"
			}
			continue
		}
		for _, part := range s.LocationLogs {
			if part.Log == "" || !read(part.Log) {
				s.Unlogged = append(s.Unlogged, part.Location)
			}
		}
		if len(s.Unlogged) > 0 {
			if s.LogState = "partial"; s.LocalOnly {
				s.LogState = "local"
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

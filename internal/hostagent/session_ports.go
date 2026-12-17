package hostagent

import (
	"donghuang/internal/inventory"
	"net/netip"
	"path"
	"sort"
	"strings"
	"time"
)

// A password guess against a database, a cache, FTP, mail or frp does not look
// like a port scan: it hammers one port instead of sweeping many, so the
// per-port deduplication in port_scan never counts it. What it does look like
// is a storm of completed connections to a service that a person opens one
// connection to and keeps. A client of MySQL, Redis or an FTP server connects
// once and stays; a guessing tool reconnects for every attempt.
//
// The service identity comes from the inventory — which program holds the
// listener — not from a list of port numbers that goes stale. A listener bound
// to loopback cannot be reached from off this host and is left out, and ports
// held by web servers are left out too: a browser opens many connections per
// page, so the same count there means nothing.
//
// The count is a lower bound. The kernel logs new connections under a global
// rate limit (firewall.go), so a fast tool can outrun the log; the alert says
// so rather than implying the total is known.

const (
	// sessionGuessFloor is how many completed connections one source may open
	// to one non-web service inside the window before it stops looking like a
	// client. At one per six seconds over the default window this is well past
	// any pooled client and well short of a guessing tool's first hundred.
	sessionGuessFloor = 20
	// sessionGuessHigh is the count no ordinary client reaches.
	sessionGuessHigh = 60
	// sessionGuessMaxKeys and sessionGuessMaxPerKey bound the memory one
	// detector may use. The oldest key is evicted rather than refusing new
	// ones, so a busy host loses history instead of losing detection.
	sessionGuessMaxKeys   = 1024
	sessionGuessMaxPerKey = 256
)

// serviceInfo is what the inventory says about one listening port.
type serviceInfo struct {
	Variants []serviceInfo
	Skip     bool
	Label    string
	Context  AssetContext
	// AssetID is the inventory record of the listener, so the alert points at
	// the service instead of only at a port number.
	AssetID string
	// Auth is true when the program speaks a protocol whose first act is a
	// login, so repeated connections are repeated attempts. An unrecognised
	// program is labelled and reported but never treated as proof.
	Auth             bool
	Relay            bool
	RemoteManagement bool
}

type sessionOpen struct {
	at    time.Time
	id    string
	tuple string
}

// sessionPortsLocked maps each listening port that the open internet can reach
// to the program holding it. Called on the inventory beat, never per event.
func (a *Agent) sessionPortsLocked() map[uint16]serviceInfo {
	out := map[uint16]serviceInfo{}
	for _, asset := range a.inventory.Assets {
		if asset.Protocol != "tcp" || asset.Port == 0 {
			continue
		}
		// Only a wildcard or specific non-loopback bind is reachable from off
		// this host. A unix socket is not a port at all.
		if asset.BindScope == "loopback" || asset.BindScope == "local_socket" {
			continue
		}
		skip := false
		switch logServiceType(asset) {
		case "nginx", "apache", "php_fpm", "nodejs", "python":
			skip = true
		}
		identity := asset.Listener()
		program := identity.Program
		if program == "" {
			// Another namespace's socket, or a process we were not allowed to
			// read. Naming it is still useful; claiming to know the protocol
			// would not be.
			appendSessionPort(out, asset.Port, serviceInfo{Label: "端口 " + itoa(int(asset.Port)) + " 上的服务（进程身份未取得）", AssetID: asset.ID, Context: listenerContext(asset, identity, a.inventory.CollectedAt), Skip: skip})
			continue
		}
		label, auth := serviceLabel(program)
		if identity.Service != "" && program != "mysqld" && program != "mariadbd" {
			label = identity.Service
		}
		if program == "sshd" || program == "dropbear" {
			// SSH failures are read directly from the daemon's own log, which
			// names the account and the result. Counting its connections here
			// as well would report the same attempt twice.
			skip = true
		}
		relay := program == "frps" || program == "frpc"
		remote := false
		if identity.ApplicationBasis == "local_protocol_handshake" && !identity.ApplicationObservedAt.IsZero() && time.Since(identity.ApplicationObservedAt) < 15*time.Minute {
			switch identity.Application {
			case "RDP", "SSH", "VNC":
				remote, auth = true, true
			case "MySQL":
				auth = true
			case "HTTP", "HTTPS":
				skip = true
			}
			label += " → " + identity.Application
		}
		appendSessionPort(out, asset.Port, serviceInfo{Label: label + "（端口 " + itoa(int(asset.Port)) + "）", Auth: auth && (!relay || remote || identity.Application == "MySQL"), Relay: relay, RemoteManagement: remote, AssetID: asset.ID, Context: listenerContext(asset, identity, a.inventory.CollectedAt), Skip: skip})
	}
	for port, info := range out {
		if info.Skip {
			delete(out, port)
		}
	}
	return out
}

func appendSessionPort(ports map[uint16]serviceInfo, port uint16, info serviceInfo) {
	prior, found := ports[port]
	if !found {
		ports[port] = info
		return
	}
	variants := prior.Variants
	if len(variants) == 0 {
		variants = []serviceInfo{prior}
	}
	variants = append(variants, info)
	aggregate := serviceInfo{Label: "端口 " + itoa(int(port)) + " 上的多个监听（按目标地址匹配）", Variants: variants, Skip: true}
	allSame := true
	for _, v := range variants {
		aggregate.Skip = aggregate.Skip && v.Skip
		if v.Label != variants[0].Label || v.Auth != variants[0].Auth || v.Skip != variants[0].Skip {
			allSame = false
		}
	}
	if allSame {
		aggregate.Label, aggregate.Auth = info.Label, info.Auth
	}
	ports[port] = aggregate
}

// Keep IPv4 and IPv6 endpoints visible. Select by actual destination, never
// pick one arbitrary process just because it shares a port number.
func sessionEndpointInfo(info serviceInfo, destination string) (serviceInfo, bool) {
	if len(info.Variants) == 0 {
		return info, !info.Skip
	}
	dst, err := netip.ParseAddr(destination)
	if err != nil {
		return serviceInfo{Label: "多个监听共用端口，目标地址缺失；协议与归属待核验"}, true
	}
	dst = dst.Unmap()
	var exact, wildcard []serviceInfo
	for _, v := range info.Variants {
		addr, e := netip.ParseAddr(v.Context.Address)
		if e != nil {
			if v.Context.Address == "" && v.Context.BindScope == "all_interfaces" {
				wildcard = append(wildcard, v)
			}
			continue
		}
		addr = addr.Unmap()
		if addr == dst {
			exact = append(exact, v)
		} else if addr.IsUnspecified() && addr.Is4() == dst.Is4() {
			wildcard = append(wildcard, v)
		}
	}
	if len(exact) == 0 {
		exact = wildcard
	}
	if len(exact) == 1 {
		return exact[0], !exact[0].Skip
	}
	if len(exact) > 1 {
		return serviceInfo{Label: "多个监听匹配同一目标，协议与进程归属待核验"}, true
	}
	return serviceInfo{}, false
}

func listenerContext(a inventory.Asset, id inventory.ListenerIdentity, at time.Time) AssetContext {
	return AssetContext{ID: a.ID, Type: a.ObservedType, Address: a.Address, Port: a.Port, Protocol: a.Protocol, BindScope: a.BindScope, ObservedAt: at, Listener: &id, ListenerBasisTime: at}
}

// serviceLabel turns a program name into something a person recognises and
// says whether its protocol starts with a login. An unknown program is named
// as it is and is not called an authentication service: guessing what it does
// from its port is exactly the shortcut that gets this wrong.
func serviceLabel(program string) (string, bool) {
	switch strings.ToLower(path.Base(program)) {
	case "mysqld", "mariadbd", "mariadbd-safe":
		return "MySQL/MariaDB", true
	case "postgres", "postmaster":
		return "PostgreSQL", true
	case "redis-server", "redis-sentinel":
		return "Redis", true
	case "mongod", "mongos":
		return "MongoDB", true
	case "sqlservr":
		return "SQL Server", true
	case "memcached":
		return "Memcached", false
	case "vsftpd", "pure-ftpd", "proftpd", "ftpd", "filezilla-server":
		return "FTP", true
	case "frps":
		return "frp 服务端", false
	case "frpc":
		return "frp 客户端", false
	case "sshd", "dropbear":
		return "SSH", true
	case "xrdp":
		return "远程桌面", true
	case "vncserver", "xvnc", "x11vnc":
		return "VNC", true
	case "dovecot", "imapd", "pop3d":
		return "邮件服务", true
	case "smbd":
		return "文件共享", false
	case "elasticsearch", "java":
		return program, false
	case "rabbitmq-server", "beam.smp":
		return "消息队列", true
	}
	if len(program) > 40 {
		program = program[:40]
	}
	return program, false
}

// SessionGuess folds one completed connection to a non-web service into the
// per-(source, port) count and reports when the count stops looking like a
// client. Repeat suppression uses the caller's per-source cooldown.
func (d *Detector) SessionGuess(ev Event, now time.Time, info serviceInfo) *Alert {
	if ev.Source == "" || ev.Port == 0 || ev.Kind != "network_probe" || ev.Protocol != "TCP" || info.Label == "" {
		return nil
	}
	if info.RemoteManagement && info.Context.Listener != nil && now.Sub(info.Context.Listener.ApplicationObservedAt) > 15*time.Minute {
		info.RemoteManagement, info.Auth = false, false
	}
	window := time.Duration(d.config.WindowSeconds) * time.Second
	if ev.Time.After(now.Add(time.Minute)) || ev.Time.Before(now.Add(-window)) {
		return nil
	}
	key := ev.Source + "/" + itoa(int(ev.Port)) + "/" + ev.Destination + "/" + info.AssetID
	tuple := ""
	if ev.SourcePort != 0 && ev.Destination != "" {
		tuple = ev.Destination + ":" + itoa(int(ev.SourcePort))
	}
	opens := d.sessions[key]
	kept := opens[:0]
	duplicate := false
	for _, open := range opens {
		if open.at.After(now.Add(-window)) {
			kept = append(kept, open)
			if open.id == ev.ID || tuple != "" && open.tuple == tuple {
				duplicate = true
			}
		}
	}
	if !duplicate {
		kept = append(kept, sessionOpen{at: ev.Time, id: ev.ID, tuple: tuple})
	}
	if len(kept) > sessionGuessMaxPerKey {
		kept = append([]sessionOpen{}, kept[len(kept)-sessionGuessMaxPerKey:]...)
	}
	if opens == nil && len(d.sessions) >= sessionGuessMaxKeys {
		d.evictOldestSessionLocked(now)
	}
	if d.sessions == nil {
		d.sessions = map[string][]sessionOpen{}
	}
	d.sessions[key] = kept
	if duplicate {
		return nil
	}

	count := len(kept)
	independent := 0
	for _, open := range kept {
		if open.tuple != "" {
			independent++
		}
	}
	level, severity := "", ""
	switch {
	case independent >= 30 && info.RemoteManagement:
		level, severity = "heavy", "high"
	case independent >= sessionGuessHigh && info.Auth:
		level, severity = "heavy", "high"
	case count >= sessionGuessHigh:
		// Sixty completed connections in two minutes is not a client either,
		// but the protocol is unknown, so this is reported without being
		// called a password guess and without reaching the level that acts.
		level, severity = "busy", "medium"
	case count >= sessionGuessFloor && (info.Auth || info.Relay):
		level, severity = "sustained", "medium"
	}
	if level == "" {
		return nil
	}
	s := d.sources[ev.Source]
	if s == nil {
		s = &sourceWindow{LastAlert: map[string]time.Time{}}
		d.sources[ev.Source] = s
	}
	kind := "service_connect:" + itoa(int(ev.Port)) + ":" + ev.Destination + ":" + info.AssetID + ":" + level
	if now.Sub(s.LastAlert[kind]) < time.Duration(d.config.BlockSeconds)*time.Second {
		return nil
	}
	s.LastAlert[kind] = now
	evidence := make([]string, 0, 32)
	for _, open := range kept {
		evidence = append(evidence, open.id)
	}
	if len(evidence) > 32 {
		evidence = evidence[len(evidence)-32:]
	}
	summary := "同一来源在 " + itoa(d.config.WindowSeconds) + " 秒内访问 " + info.Label + "，内核记录了 " + itoa(count) + " 条 TCP 新连接采样；未记录握手或认证结果。"
	detail := "内核记录 ct state new 的入站包，记录数是采样下限；重传也可能被计入，不能当作独立会话或失败登录次数"
	if independent > 0 {
		summary = "同一来源在 " + itoa(d.config.WindowSeconds) + " 秒内向 " + info.Label + " 发起至少 " + itoa(independent) + " 组不同地址/端口组合的连接尝试；已排除相同组合的重复采样"
		detail = "依据内核记录的源地址、源端口、目标地址与目标端口去重；这是连接尝试，不是握手成功数或密码错误数"
	}
	switch level {
	case "sustained":
		detail += "；未达到高频档，仅告警"
	case "busy":
		detail += "；协议未确认，仅告警，不据此自动封禁"
	}
	if info.Auth {
		detail += "；这个服务本来就不该对公网开放的话，关闭对外监听比封来源更彻底"
	}
	alert := &Alert{ID: ev.ID + "-service_connect", Time: now.UTC(), Kind: "service_connect", Source: ev.Source,
		Severity: severity, Summary: summary, Evidence: evidence, Action: "observe", ActionDetail: detail}
	if info.Relay && !info.Auth {
		alert.Pattern = "relay_connections"
		alert.ActionDetail = "已记录代理端口上的 TCP 新连接采样，需要业务认证日志才能判断是否在猜密码"
	}
	if severity == "high" {
		alert.Pattern = "independent_connections"
		if info.RemoteManagement {
			alert.Pattern = "remote_management_burst"
			alert.Summary += "；远程管理入口出现异常密集连接，疑似自动探测或口令攻击"
		}
	}
	if info.AssetID != "" {
		alert.AssetIDs = []string{info.AssetID}
		if info.Context.ID == info.AssetID {
			alert.AssetContext = []AssetContext{info.Context}
		}
	}
	return alert
}

// credentialGuess reports the alert kinds that are a machine trying passwords
// against a public login service. These may stop the source on their own,
// because the owner's own clients do not do this and the consequence of being
// wrong is a temporary block of one address.
func credentialGuess(alert *Alert) bool {
	if alert.Kind == "ssh_bruteforce" {
		return true
	}
	// A program we could not identify is reported but not acted on: its
	// protocol may have no login, so the count alone is not evidence of
	// guessing.
	return alert.Kind == "service_connect" && alert.Severity == "high" && (alert.Pattern == "remote_management_burst" || alert.Pattern == "independent_connections")
}

// evictOldestSessionLocked drops the key whose newest connection is oldest, so
// a new source is always counted at the cost of the stalest history.
func (d *Detector) evictOldestSessionLocked(now time.Time) {
	oldestKey, oldest := "", now
	for key, opens := range d.sessions {
		newest := time.Time{}
		for _, open := range opens {
			if open.at.After(newest) {
				newest = open.at
			}
		}
		if oldestKey == "" || newest.Before(oldest) {
			oldestKey, oldest = key, newest
		}
	}
	if oldestKey != "" {
		delete(d.sessions, oldestKey)
	}
}

// sessionPortList renders the map for the sensors endpoint, so the console can
// show which listening services are being watched for this pattern and which
// are not — the difference between "nobody guessed" and "nobody looked".
func sessionPortList(ports map[uint16]serviceInfo) []map[string]any {
	keys := make([]int, 0, len(ports))
	for port := range ports {
		keys = append(keys, int(port))
	}
	sort.Ints(keys)
	out := make([]map[string]any, 0, len(keys))
	for _, port := range keys {
		info := ports[uint16(port)]
		out = append(out, map[string]any{"port": port, "label": info.Label, "auth_service": info.Auth})
		if len(info.Variants) > 0 {
			var endpoints []map[string]any
			for _, v := range info.Variants {
				endpoints = append(endpoints, map[string]any{"address": v.Context.Address, "asset_id": v.AssetID, "label": v.Label, "auth_service": v.Auth, "connection_monitor": !v.Skip})
			}
			out[len(out)-1]["endpoints"] = endpoints
		}
	}
	return out
}

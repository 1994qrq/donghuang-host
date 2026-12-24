package hostagent

import (
	"strings"

	"donghuang/internal/inventory"
)

// siteList is one group of sites with the same shortcoming on one server.
type siteList struct {
	asset string
	sites []webSurface
}

func groupSites(surfaces []webSurface, want func(webSurface) bool) []siteList {
	out := []siteList{}
next:
	for _, s := range surfaces {
		if !want(s) {
			continue
		}
		for i := range out {
			if out[i].asset == s.AssetID {
				out[i].sites = append(out[i].sites, s)
				continue next
			}
		}
		out = append(out, siteList{s.AssetID, []webSurface{s}})
	}
	return out
}

// names is what the owner calls these sites, for a title.
func (l siteList) names() string {
	names := []string{}
	for _, s := range l.sites {
		names = appendString(names, s.label())
	}
	return clipRunes(strings.Join(names, "、"), 60)
}

// configs says where to look, as evidence.
func (l siteList) configs() string {
	files := []string{}
	for _, s := range l.sites {
		files = appendString(files, s.Config)
	}
	if len(files) > 3 {
		return strings.Join(files[:3], "、") + " 等 " + itoa(len(files)) + " 个文件"
	}
	return strings.Join(files, "、")
}

// digest makes a decision about these sites a decision about these sites: one
// that joins them later is asked about again.
func (l siteList) digest() string {
	parts := []string{l.asset}
	for _, s := range l.sites {
		parts = append(parts, s.Config, s.label(), strings.Join(s.Unlogged, "\n"))
	}
	return sensorID(parts...)
}

func (l siteList) items(line func(webSurface) string) []string {
	out := []string{}
	for _, s := range l.sites {
		if len(out) == 12 {
			return append(out, "另有 "+itoa(len(l.sites)-12)+" 个没有列出")
		}
		out = append(out, line(s))
	}
	return out
}

func (s webSurface) label() string {
	if !s.catchAll() {
		return strings.Join(s.Names, "、")
	}
	if s.Root != "" {
		return s.Root
	}
	return s.Config
}

// catchAll is the site that takes every request whose host name is unknown,
// such as those made to the bare address.
func (s webSurface) catchAll() bool {
	for _, name := range s.Names {
		if name != "_" {
			return false
		}
	}
	return true
}

// unknownWebListenersLocked are ports that serve something web-shaped and that
// no configuration we read explains. A port of a server whose configuration
// was read is explained, even when it only forwards connections; so is the
// program behind a site.
func (a *Agent) unknownWebListenersLocked(surfaces []webSurface) (unknown []inventory.Asset, listeners int) {
	owned, upstream, read := map[string]bool{}, map[uint16]bool{}, map[int]bool{}
	for _, s := range surfaces {
		owned[s.AssetID] = true
		for _, back := range s.Backends {
			upstream[backendPort(back)] = true
		}
	}
	for _, asset := range a.inventory.Assets {
		if !owned[asset.ID] {
			continue
		}
		for _, p := range asset.Processes {
			read[p.PID] = p.PID > 0
		}
	}
	for _, asset := range a.inventory.Assets {
		if asset.Protocol != "tcp" || asset.Port == 0 {
			continue
		}
		kind := logServiceType(asset)
		if kind != "nginx" && kind != "apache" && kind != "nodejs" && kind != "python" {
			if kind == "php_fpm" {
				listeners++
			}
			continue
		}
		listeners++
		explained := owned[asset.ID] || upstream[asset.Port] || asset.BindScope == "loopback" || asset.BindScope == "local_socket"
		for _, p := range asset.Processes {
			explained = explained || read[p.PID]
		}
		if !explained {
			unknown = append(unknown, asset)
		}
	}
	return unknown, listeners
}

func panelListener(asset inventory.Asset) bool {
	for _, p := range asset.Processes {
		if strings.HasPrefix(p.Executable, panelRoot+"panel/") {
			return true
		}
	}
	return false
}

// webCoverageLocked reports the one thing silence cannot say: which of this
// host's websites nobody is reading logs for. A site whose server log is not
// followed produces no evidence at all, so "no alerts" there means nothing.
// The check is driven by the site map the log reader already builds, so it
// costs no extra reads.
func (a *Agent) webCoverageLocked() PostureCheck {
	check := PostureCheck{ID: "web_coverage", State: "unknown", Title: "本机的网站都在被日志监视", Detail: "还没有解析到网站配置", Findings: []PostureFinding{}}
	surfaces, gaps := []webSurface{}, []string{}
	if p := a.webSurfaces.Load(); p != nil {
		surfaces = *p
	}
	if p := a.webSurfaceGaps.Load(); p != nil {
		gaps = *p
	}
	add := func(f PostureFinding) {
		f.Check = check.ID
		check.Findings = append(check.Findings, f)
	}
	unknown, listeners := a.unknownWebListenersLocked(surfaces)
	for _, asset := range unknown {
		add(unknownListenerFinding(asset))
	}
	if len(surfaces) == 0 && len(unknown) == 0 && listeners > 0 {
		add(PostureFinding{Key: "web_coverage:unparsed", Severity: "medium", Title: "有网站在运行，但没能读出它的站点配置",
			Evidence: "发现 " + itoa(listeners) + " 个网站类监听端口，但没有从它们的配置里解析出任何站点",
			Explain:  "网站可能在容器里、由别的程序代理，或者配置放在不常见的位置。这种情况下它的访问日志也没有被发现，针对它的扫描不会被记录。",
			Steps:    []string{"让 AI 巡检一遍，它会用监听端口、进程和配置逐项核对这台机器上到底有哪些网站。", "确认后把访问日志路径填入下面的自定义日志，或在网站配置里把日志写到 /www/wwwlogs 之类的常见位置。"}})
	}
	is := func(state string, catchAll bool) func(webSurface) bool {
		return func(s webSurface) bool {
			return s.siteLogState() == state && s.catchAll() == catchAll
		}
	}
	for _, list := range groupSites(surfaces, is("disabled", false)) {
		add(list.disabledFinding(a.webHomeLocked(list.asset)))
	}
	for _, list := range groupSites(surfaces, is("disabled", true)) {
		// Without files or a program behind it there is nothing to attack.
		if list = list.serving(); len(list.sites) > 0 {
			add(list.catchAllFinding(a.webHomeLocked(list.asset)))
		}
	}
	for _, list := range groupSites(surfaces, func(s webSurface) bool { return s.siteLogState() == "unverified" }) {
		add(list.unverifiedFinding())
	}
	for _, list := range groupSites(surfaces, func(s webSurface) bool { return s.siteLogState() == "partial" }) {
		add(list.partialFinding())
	}
	if len(gaps) > 0 {
		shown := gaps
		if len(shown) > 12 {
			shown = append(append([]string{}, gaps[:12]...), "另有 "+itoa(len(gaps)-12)+" 处没有列出")
		}
		add(PostureFinding{Key: "web_coverage:gaps", Severity: "low", Title: "站点清单不完整", Evidence: "有 " + itoa(len(gaps)) + " 处网站配置没有读到", Items: shown, ReviewDigest: sensorID(gaps...),
			Explain: "有一部分站点配置读不到，清单可能缺站点；缺了的站点等于没有被监视。",
			Steps:   []string{"让 AI 巡检一遍，用监听和进程核对缺了哪些网站。", "核对文件权限，让主机代理能读到网站配置。"}})
	}
	switch {
	case len(check.Findings) > 0:
		check.State = "findings"
		check.Detail = "已解析到 " + itoa(len(surfaces)) + " 个站点，另有 " + itoa(len(check.Findings)) + " 项日志覆盖问题待核对"
	case len(surfaces) > 0:
		check.State = "pass"
		check.Detail = "已解析到 " + itoa(len(surfaces)) + " 个站点，对应服务的日志都在读取"
	}
	return check
}

// siteLogState names the state a site is in, also for one that nothing has
// looked at yet.
func (s webSurface) siteLogState() string {
	switch {
	case s.LogState != "":
		return s.LogState
	case s.Watched:
		return "reading"
	}
	return "unverified"
}

func (l siteList) serving() siteList {
	out := siteList{asset: l.asset}
	for _, s := range l.sites {
		if s.Root != "" || s.Files || len(s.Backends) > 0 {
			out.sites = append(out.sites, s)
		}
	}
	return out
}

func unknownListenerFinding(asset inventory.Asset) PostureFinding {
	port := itoa(int(asset.Port))
	f := PostureFinding{Key: "web_coverage:listener:" + asset.ID, Severity: "medium", AssetID: asset.ID, Port: asset.Port, Protocol: "tcp"}
	if panelListener(asset) {
		f.Severity = "low"
		f.Title = "宝塔面板的登录没有被监视（端口 " + port + "）"
		f.Evidence = "这个端口是宝塔面板自己的登录入口，面板把登录记录存在自己的数据库里，不写成日志文件"
		f.Explain = "有人反复猜面板的密码，或者用偷来的密码登录进去，都不会出现在这里的告警里。登录了面板就等于拿到了整台服务器，所以要靠面板自己的设置来挡。"
		f.Steps = []string{"打开宝塔面板的「面板设置 → 安全设置」，确认设了安全入口；能固定上网地址的话再填上授权 IP，只让自己的地址打开面板。", "打开「动态口令认证」，这样只有密码也登不进去。", "想知道有谁登录过，看面板「日志」里的登录记录。", "都设好以后点「这是有意的」，这一条就不再提醒。"}
		return f
	}
	f.Title = "端口 " + port + " 上的网站没有被识别"
	f.Evidence = "这个端口由 " + logServiceType(asset) + " 程序监听，但它既没有可读的站点配置，也不是已识别站点的上游"
	f.Explain = "如果它是对外的网站或接口，它的访问日志不在我们的读取范围里：攻击者扫描它、猜它的密码、往上放文件，都不会出现在告警里。"
	f.Steps = []string{"确认这个端口对外提供什么；如果是网站，找到它的访问日志位置并加入自定义日志。", "如果它只在容器里运行，容器内的日志需要在容器里另行部署主机代理。"}
	return f
}

const logFoundText = "新的日志文件会被自动找到并开始读取，不用另外设置。"

func (l siteList) disabledFinding(home webHome) PostureFinding {
	return PostureFinding{Key: "web_coverage:off:" + l.asset, Severity: "medium", AssetID: l.asset, ReviewDigest: l.digest(),
		Title:    "有网站关闭了访问日志：" + l.names(),
		Evidence: "网站配置里写的是不记录访问：" + l.configs(),
		Items:    l.items(func(s webSurface) string { return s.label() + "（" + s.Config + "）" }),
		Explain:  "对这些网站的访问没有留下任何记录。有人扫描它、猜它的密码、往上放文件，都不会出现在告警里，事后也查不到是谁做的。",
		Steps:    []string{home.siteLogText(l.sites[0].Server), logFoundText, checkAgain}}
}

func (l siteList) catchAllFinding(home webHome) PostureFinding {
	return PostureFinding{Key: "web_coverage:default:" + l.asset, Severity: "medium", AssetID: l.asset, ReviewDigest: l.digest(),
		Title:    "直接用 IP 访问的请求没有日志",
		Evidence: "默认站点没有开访问日志：" + l.configs(),
		Explain:  "扫描器多半不知道你的域名，只对着 IP 一个个去试。这样的请求落在默认站点上，而默认站点没有开访问日志，所以它们不会出现在告警里。有域名的网站不受影响。",
		Steps:    []string{home.defaultLogText(l.sites[0].Server), logFoundText, checkAgain}}
}

func (l siteList) unverifiedFinding() PostureFinding {
	return PostureFinding{Key: "web_coverage:unread:" + l.asset, Severity: "medium", AssetID: l.asset, ReviewDigest: l.digest(),
		Title:    "有网站没有被日志监视：" + l.names(),
		Evidence: "尚未核实站点与可读访问日志的对应关系：" + l.configs(),
		Items: l.items(func(s webSurface) string {
			if len(s.AccessLogs) == 0 {
				return s.label() + "（配置里没有写访问日志的位置）"
			}
			return s.label() + "（配置里的日志：" + strings.Join(s.AccessLogs, "、") + "）"
		}),
		Explain: "日志可能放在读不到的地方，或者无法和网站对上。这里无法据访问日志排除异常；主机文件审计是否覆盖需另行核对。",
		Steps:   []string{"确认该网站的访问日志在哪里：通常在网站配置的 access_log 一行（Apache 是 CustomLog）。", "如果日志在常见目录之外，把路径加到自定义日志里；如果是容器里的网站，需要在容器内单独部署主机代理。"}}
}

func (l siteList) partialFinding() PostureFinding {
	return PostureFinding{Key: "web_coverage:partial:" + l.asset, Severity: "low", AssetID: l.asset, ReviewDigest: l.digest(),
		Title:    "有网站的一部分访问没有日志：" + l.names(),
		Evidence: "网站的日志在读，但配置里有几处单独关掉了日志，或者写到了没有读取的文件：" + l.configs(),
		Items:    l.items(func(s webSurface) string { return s.label() + "：" + strings.Join(s.Unlogged, "、") }),
		Explain:  "对这些地址的访问不会出现在告警里。图片、样式一类的文件不算在内，除非那一段把请求转给了网站后面的程序。",
		Steps:    []string{"如果是健康检查一类不重要的地址，点「这是有意的」。", "如果是登录、上传或者接口，把配置里这一段的 access_log 一行删掉，然后重新加载网站服务。", checkAgain}}
}

const nginxReloadText = "，然后运行 sudo nginx -t && sudo nginx -s reload。"

// siteLogText says how to make one site write a log again.
func (h webHome) siteLogText(server string) string {
	switch {
	case server == "apache" && h.panel:
		return "在宝塔面板里打开这个网站的「设置 → 配置文件」，把 CustomLog 一行的 /dev/null 换成 /www/wwwlogs/ 加网站名再加 -access_log，然后保存。"
	case server == "apache":
		return "在网站配置里把 CustomLog 一行的 /dev/null 换成一个日志文件，然后运行 " + h.apacheReload() + "。"
	case h.panel:
		return "在宝塔面板里打开这个网站的「设置 → 配置文件」，把 access_log off; 换成 access_log /www/wwwlogs/ 加网站名再加 .log;（server { } 里没有这一行就加上），然后保存。"
	}
	return "在这个网站的 server { } 里把 access_log off; 换成 access_log /var/log/nginx/ 加网站名再加 .log;（没有这一行就加上）" + nginxReloadText
}

func (h webHome) defaultLogText(server string) string {
	switch {
	case server == "apache":
		return h.siteLogText(server)
	case h.panel:
		return "打开宝塔面板的「软件商店 → Nginx → 设置 → 配置修改」，把 http { } 里的 access_log off; 换成 access_log /www/wwwlogs/access.log;，保存。"
	}
	return "在默认站点的 server { } 里加一行 access_log /var/log/nginx/default.log;" + nginxReloadText
}

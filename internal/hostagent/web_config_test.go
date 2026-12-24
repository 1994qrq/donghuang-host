package hostagent

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"donghuang/internal/inventory"
)

func webServerAt(id, exe string, port uint16, pid int) inventory.Asset {
	asset := listener(id, exe, port, "all_interfaces")
	asset.Processes[0].PID = pid
	return asset
}

func siteNamed(t *testing.T, sites []webSurface, name string) webSurface {
	t.Helper()
	for _, s := range sites {
		if stringIn(s.Names, name) {
			return s
		}
	}
	t.Fatalf("site %s is missing from %+v", name, sites)
	return webSurface{}
}

// panelSite is what 宝塔 writes for one site: includes of files that are empty
// until the owner uses the feature, and no log for pictures and styles.
func panelSite(name string) string {
	return `server
{
    listen 80;
    listen 443 ssl;
    server_name ` + name + `;
    index index.php index.html;
    root /www/wwwroot/` + name + `;
    #CERT-APPLY-CHECK--START
    include /www/server/panel/vhost/nginx/well-known/` + name + `.conf;
    #CERT-APPLY-CHECK--END
    include /www/server/panel/vhost/nginx/extension/` + name + `/*.conf;
    include enable-php-74.conf;
    include /www/server/panel/vhost/rewrite/` + name + `.conf;
    location ~* /(\.git|\.svn|node_modules|runtime)/ {
        return 404;
    }
    if ( $uri ~ "^/\.well-known/.*\.(php|jsp|py|js)$" ) {
        return 403;
    }
    location ~ .*\.(gif|jpg|jpeg|png|bmp|swf)$
    {
        expires      30d;
        error_log /dev/null;
        access_log /dev/null;
    }
    location ~ .*\.(js|css)?$
    {
        expires      12h;
        error_log /dev/null;
        access_log /dev/null;
    }
    access_log  /www/wwwlogs/` + name + `.log;
    error_log  /www/wwwlogs/` + name + `.error.log;
}`
}

func panelFiles(sites ...string) map[string]string {
	const vhost = "/www/server/panel/vhost/"
	files := map[string]string{
		"/www/server/nginx/conf/nginx.conf": `user  www www;
stream {
    access_log /www/wwwlogs/tcp-access.log tcp_format;
    include /www/server/panel/vhost/nginx/tcp/*.conf;
}
events
    {
        use epoll;
    }
http
    {
        include       mime.types;
		#include luawaf.conf;
		include proxy.conf;
        lua_package_path "/www/server/nginx/lib/lua/?.lua;;";
        access_log off;
server
    {
        listen 888;
        server_name phpmyadmin;
        root  /www/server/phpmyadmin;
        include enable-php.conf;
        location ~ .*\.(js|css)?$
        {
            expires      12h;
        }
        access_log  /www/wwwlogs/access.log;
    }
include /www/server/panel/vhost/nginx/*.conf;
}
`,
		"/www/server/nginx/conf/mime.types":         "types { text/html html htm; }",
		"/www/server/nginx/conf/proxy.conf":         "proxy_temp_path /www/server/nginx/proxy_temp_dir;",
		"/www/server/nginx/conf/enable-php.conf":    "location ~ [^/]\\.php(/|$) { fastcgi_pass unix:/tmp/php-cgi.sock; }",
		"/www/server/nginx/conf/enable-php-74.conf": "location ~ [^/]\\.php(/|$) { fastcgi_pass unix:/tmp/php-cgi-74.sock; }",
		vhost + "nginx/tcp/db.conf":                 "server { listen 13306; proxy_pass 10.0.0.9:3306; }",
		vhost + "nginx/0.default.conf":              "server\n{\n    listen 80;\n    server_name _;\n    index index.html;\n    root /www/server/nginx/html;\n}",
		vhost + "nginx/0.websocket.conf":            "map $http_upgrade $connection_upgrade {\n    default upgrade;\n    ''  close;\n}",
		vhost + "nginx/0.log_format.conf":           "log_format site_total escape=json '{'\n '\"host\":\"$http_host\",'\n '\"status\":$status'\n '}';",
		vhost + "nginx/phpfpm_status.conf":          "server {\n listen 80;\n server_name 127.0.0.1;\n allow 127.0.0.1;\n location /nginx_status { stub_status on; access_log off; }\n location /phpfpm_74_status { fastcgi_pass unix:/tmp/php-cgi-74.sock; }\n}",
	}
	for _, name := range sites {
		files[vhost+"nginx/"+name+".conf"] = panelSite(name)
		files[vhost+"nginx/well-known/"+name+".conf"] = ""
		files[vhost+"nginx/extension/"+name+"/"] = ""
		files[vhost+"rewrite/"+name+".conf"] = ""
	}
	return files
}

const panelNginx = "/www/server/nginx/sbin/nginx"

func readingLogs(asset string, logs ...string) []SensorSourceStatus {
	out := []SensorSourceStatus{}
	for _, log := range logs {
		out = append(out, SensorSourceStatus{Path: log, AssetIDs: strings.Split(asset, ","), State: "active"})
	}
	return out
}

// A panel's sites are read as they are: nothing it leaves empty is a missing
// site, pictures without a log are no blind spot, and the one site that really
// keeps no log is the one that is named.
func TestPanelSitesAreReadAsTheyAre(t *testing.T) {
	assets := []inventory.Asset{webServerAt("web", panelNginx, 80, 10), webServerAt("tls", panelNginx, 443, 10), webServerAt("pma", panelNginx, 888, 10), webServerAt("tcp", panelNginx, 13306, 10),
		webServerAt("panel", "/www/server/panel/pyenv/bin/python3.13", 36425, 20)}
	sites, gaps := discoverWebSurfaces(context.Background(), hostFiles(t, panelFiles("blog.example.test", "shop.example.test")), inventory.Snapshot{Assets: assets})
	if len(gaps) != 0 || len(sites) != 5 {
		t.Fatalf("%d sites, gaps %v: %+v", len(sites), gaps, sites)
	}
	blog, admin := siteNamed(t, sites, "blog.example.test"), siteNamed(t, sites, "phpmyadmin")
	if blog.AssetID != "web" || blog.Root != "/www/wwwroot/blog.example.test" || len(blog.LocationLogs) != 0 || !slices.Equal(blog.Backends, []string{"unix:/tmp/php-cgi-74.sock"}) || !slices.Equal(blog.AccessLogs, []string{"/www/wwwlogs/blog.example.test.log"}) {
		t.Fatalf("blog = %+v", blog)
	}
	if admin.AssetID != "pma" || !slices.Equal(admin.AccessLogs, []string{"/www/wwwlogs/access.log"}) {
		t.Fatalf("phpmyadmin = %+v", admin)
	}
	view := coverageOf(sites, readingLogs("web,tls,pma", "/www/wwwlogs/blog.example.test.log", "/www/wwwlogs/shop.example.test.log", "/www/wwwlogs/access.log"))
	if s := siteNamed(t, view, "blog.example.test"); s.LogState != "reading" || !s.Watched {
		t.Fatalf("blog = %+v", s)
	}
	if s := siteNamed(t, view, "127.0.0.1"); s.LogState != "local" {
		t.Fatalf("the status page asks for a log: %+v", s)
	}

	a := &Agent{}
	a.inventory = inventory.Snapshot{Assets: assets}
	a.webSurfaces.Store(&view)
	check := a.webCoverageLocked()
	if len(check.Findings) != 2 {
		t.Fatalf("findings = %+v", check.Findings)
	}
	panel, bare := check.Findings[0], check.Findings[1]
	if panel.Port != 36425 || !strings.Contains(panel.Title, "宝塔面板") || panel.Severity != "low" {
		t.Fatalf("panel = %+v", panel)
	}
	if !strings.Contains(bare.Title, "用 IP 访问") || !strings.Contains(bare.Steps[0], "/www/wwwlogs/access.log") || !strings.Contains(bare.Evidence, "0.default.conf") {
		t.Fatalf("default site = %+v", bare)
	}
}

// The step the default site's advice names is the step that settles it.
func TestLoggingInTheMainFileCoversTheDefaultSite(t *testing.T) {
	files := panelFiles("blog.example.test")
	const conf = "/www/server/nginx/conf/nginx.conf"
	files[conf] = strings.Replace(files[conf], "access_log off;", "access_log /www/wwwlogs/access.log;", 1)
	assets := []inventory.Asset{webServerAt("web", panelNginx, 80, 10), webServerAt("pma", panelNginx, 888, 10)}
	sites, _ := discoverWebSurfaces(context.Background(), hostFiles(t, files), inventory.Snapshot{Assets: assets})
	view := coverageOf(sites, readingLogs("web,pma", "/www/wwwlogs/blog.example.test.log", "/www/wwwlogs/access.log"))
	if s := siteNamed(t, view, "_"); !s.Watched || s.LogState != "shared" {
		t.Fatalf("default site = %+v", s)
	}
	a := &Agent{}
	a.inventory = inventory.Snapshot{Assets: assets}
	a.webSurfaces.Store(&view)
	if check := a.webCoverageLocked(); check.State != "pass" {
		t.Fatalf("check = %+v", check)
	}
}

// A panel with more sites than the list holds says so instead of stopping
// quietly, and one with many sites is still read completely.
func TestManyPanelSitesFitTheBudget(t *testing.T) {
	names := []string{}
	for i := range 55 {
		names = append(names, "s"+itoa(i)+".example.test")
	}
	sites, gaps := discoverWebSurfaces(context.Background(), hostFiles(t, panelFiles(names...)), inventory.Snapshot{Assets: []inventory.Asset{webServerAt("web", panelNginx, 80, 10)}})
	if len(sites) != 58 || len(gaps) != 0 {
		t.Fatalf("%d sites, gaps %v", len(sites), gaps)
	}
}

func TestMissingIncludeIsAGap(t *testing.T) {
	_, gaps := discoverWebSurfaces(context.Background(), hostFiles(t, map[string]string{
		"/etc/nginx/nginx.conf": "http { include sites/shop.conf; include /etc/nginx/none/*.conf; server { server_name a.test; } }",
	}), inventory.Snapshot{Assets: []inventory.Asset{webServerAt("web", "/usr/sbin/nginx", 80, 10)}})
	if len(gaps) != 1 || !strings.Contains(gaps[0], "/etc/nginx/sites/shop.conf") {
		t.Fatalf("gaps = %v", gaps)
	}
}

// Two servers on one host have a configuration each.
func TestEachRunningServerIsReadFromItsOwnFile(t *testing.T) {
	root := hostFiles(t, map[string]string{
		"/etc/nginx/nginx.conf":            "http { access_log /var/log/nginx/access.log; server { server_name first.test; root /srv/first; } }",
		"/opt/nginx/conf/nginx.conf":       "http { server { listen 8080; server_name second.test; root /srv/second; access_log logs/second.log; } }",
		"/opt/nginx/logs/second.log":       "",
		"/usr/local/nginx/conf/nginx.conf": "http { server { server_name unused.test; } }",
	})
	sites, gaps := discoverWebSurfaces(context.Background(), root, inventory.Snapshot{Assets: []inventory.Asset{webServerAt("one", "/usr/sbin/nginx", 80, 10), webServerAt("two", "/opt/nginx/sbin/nginx", 8080, 20)}})
	if len(sites) != 2 || len(gaps) != 0 {
		t.Fatalf("sites %+v gaps %v", sites, gaps)
	}
	first, second := siteNamed(t, sites, "first.test"), siteNamed(t, sites, "second.test")
	if first.AssetID != "one" || !slices.Equal(first.AccessLogs, []string{"/var/log/nginx/access.log"}) || !slices.Equal(first.ListenPorts, []uint16{80}) {
		t.Fatalf("first = %+v", first)
	}
	if second.AssetID != "two" || !slices.Equal(second.AccessLogs, []string{"/opt/nginx/logs/second.log"}) {
		t.Fatalf("second = %+v", second)
	}
}

// A site of this machine is one that nobody else reaches. The name decides
// nothing: whoever asks for "localhost" by name gets that site from anywhere.
func TestOnlyAnUnreachableSiteIsLocal(t *testing.T) {
	const (
		first  = "server { listen 80; server_name a.test; } "
		stock  = "server { listen 80; server_name localhost; root /usr/share/nginx/html; }"
		status = "server { listen 80; server_name 127.0.0.1; allow 127.0.0.1; location /nginx_status { stub_status on; access_log off; } location /phpfpm_74_status { fastcgi_pass unix:/tmp/php-cgi-74.sock; } }"
		shut   = "server { listen 80; server_name in.test; root /srv/in; allow 127.0.0.1; allow ::1; deny all; "
	)
	for cfg, want := range map[string]bool{
		stock:         false,
		first + stock: false,
		first + strings.Replace(stock, "80;", "80 default_server;", 1):                                          false,
		"server { listen 127.0.0.1:80; server_name 127.0.0.1; location / { proxy_pass http://127.0.0.1:81; } }": true,
		"server { listen 127.0.0.1:81; root /srv/in; }":                                                         true,
		"server { listen 127.0.0.1:80; server_name tunnel.test; root /srv/tunnel; }":                            false,
		first + status: true,
		status:         false,
		first + status[:len(status)-1] + "location /adminer { fastcgi_pass unix:/tmp/php-cgi-74.sock; } }":           false,
		first + status[:len(status)-1] + "location /shipping { proxy_pass http://127.0.0.1:81; } }":                  false,
		first + status[:len(status)-1] + "location ~ ^/(status|ping)$ { fastcgi_pass unix:/tmp/php-cgi-74.sock; } }": true,
		first + status[:len(status)-1] + "location /files { alias /srv/files; } }":                                   false,
		shut + "}":                                                            true,
		shut + "satisfy any; auth_basic x; }":                                 false,
		shut + "location /pay { allow all; } }":                               false,
		shut + "location /pay { deny 203.0.113.9; } }":                        false,
		strings.Replace(shut, "allow ::1;", "allow 203.0.113.0/24;", 1) + "}": false,
	} {
		sites := coverageOf(sitesIn(t, "nginx", "/etc/nginx/nginx.conf", "http { access_log off; "+cfg+" }"), nil)
		if got := sites[len(sites)-1].LogState == "local"; got != want {
			t.Errorf("%s: %+v", cfg, sites[len(sites)-1])
		}
	}
}

// Many sites name their directory in a location, or relative to the server's
// own directory. They serve files all the same.
func TestASiteServesFilesHoweverItNamesThem(t *testing.T) {
	for cfg, want := range map[string]string{
		"server { listen 80 default_server; location / { root html; } }":                                        "/opt/nginx/html",
		"server { listen 80 default_server; location / { root /srv/a; } location /b { root /srv/b; } }":         "/srv/a",
		"server { listen 80 default_server; location / { root /srv/a; } root /srv/c; }":                         "/srv/c",
		"server { listen 80 default_server; root $some_root; }":                                                 "/opt/nginx/conf/nginx.conf",
		"server { listen 80 default_server; location /d/ { alias /srv/d/; } }":                                  "/srv/d",
		"server { listen 80 default_server; return 444; }":                                                      "",
		"server { listen 80 default_server; location = /50x.html { root html; } location / { return 301 /; } }": "",
	} {
		sites := sitesIn(t, "nginx", "/opt/nginx/conf/nginx.conf", "http { access_log off; "+cfg+" }")
		list := siteList{sites: coverageOf(sites, nil)}.serving()
		if want == "" && len(list.sites) == 0 {
			continue
		}
		if len(list.sites) != 1 || !list.sites[0].Files || list.sites[0].label() != want {
			t.Errorf("%s: %+v", cfg, sites)
		}
	}
}

// A location for pictures that hands them to a program also takes
// /login.php/a.css.
func TestPicturesAnsweredByAProgramAreNotSilent(t *testing.T) {
	const site = `http { server { server_name a.test; access_log /var/log/a.log; location ~* \.(js|css|png)$ { %access_log off; expires 7d; } } }`
	for with, want := range map[string][]string{"": nil, "proxy_pass http://127.0.0.1:3000; ": {`~* \.(js|css|png)$`}} {
		sites := sitesIn(t, "nginx", "/etc/nginx/nginx.conf", strings.Replace(site, "%", with, 1))
		sites[0].AssetID = "web"
		if s := coverageOf(sites, readingLogs("web", "/var/log/a.log"))[0]; !slices.Equal(s.Unlogged, want) {
			t.Errorf("%q: %+v", with, s)
		}
	}
}

// The file on the command line is the one in use. When it cannot be read, the
// one a distribution would use says nothing about this server.
func TestAnUnreadableConfigIsNotReplacedByAnother(t *testing.T) {
	files := map[string]string{
		"/proc/10/cmdline":      "nginx: worker process",
		"/proc/11/cmdline":      "nginx: master process /usr/sbin/nginx -c /srv/own/nginx.conf",
		"/etc/nginx/nginx.conf": "http { server { listen 80; server_name old.test; root /srv/old; } }",
	}
	asset := webServerAt("web", "/usr/sbin/nginx", 80, 10)
	master := asset.Processes[0]
	master.PID = 11
	asset.Processes = append(asset.Processes, master)
	sites, gaps := discoverWebSurfaces(context.Background(), hostFiles(t, files), inventory.Snapshot{Assets: []inventory.Asset{asset}})
	if len(sites) != 0 || !stringIn(gaps, "站点引用配置无法读取：/srv/own/nginx.conf") {
		t.Fatalf("sites %+v gaps %v", sites, gaps)
	}
	files["/srv/own/nginx.conf"] = "http { server { listen 80; server_name own.test; root /srv/own/www; } }"
	sites, gaps = discoverWebSurfaces(context.Background(), hostFiles(t, files), inventory.Snapshot{Assets: []inventory.Asset{asset}})
	if len(sites) != 1 || len(gaps) != 0 || sites[0].Names[0] != "own.test" {
		t.Fatalf("sites %+v gaps %v", sites, gaps)
	}
}

// Files are read once each, but what they include of each other is not bounded
// by that: eight files of this kind would otherwise be expanded for hours.
func TestIncludesOfEachOtherEnd(t *testing.T) {
	files := map[string]string{"/etc/nginx/nginx.conf": "http { include /etc/nginx/x/*.conf; }"}
	for _, name := range []string{"a", "b", "c", "d", "e", "f", "g", "h"} {
		files["/etc/nginx/x/"+name+".conf"] = strings.Repeat("include /etc/nginx/x/*.conf;\n", 200)
	}
	start := time.Now()
	_, gaps := discoverWebSurfaces(context.Background(), hostFiles(t, files), inventory.Snapshot{Assets: []inventory.Asset{webServerAt("web", "/usr/sbin/nginx", 80, 10)}})
	if !stringIn(gaps, "站点配置读取达到预算或已中断，部分站点未核实") || time.Since(start) > 30*time.Second {
		t.Fatalf("gaps %v after %v", gaps, time.Since(start))
	}
}

func TestApacheVariablesDoNotGrowWithoutEnd(t *testing.T) {
	var doubling strings.Builder
	doubling.WriteString("Define v0 0123456789abcdef\n")
	for i := 1; i < 40; i++ {
		doubling.WriteString("Define v" + itoa(i) + " ${v" + itoa(i-1) + "}${v" + itoa(i-1) + "}\n")
	}
	doubling.WriteString("Define top /srv\nDefine site ${top}/shop\n<VirtualHost *:80>\nServerName shop.test\nDocumentRoot ${site}\n</VirtualHost>\n" +
		"Define long " + strings.Repeat("x", 1000) + "\nServerAlias " + strings.Repeat("${long}", 200) + "\n")
	r := newSiteReader(context.Background(), t.TempDir())
	sites := readSites("apache", "/etc/httpd/conf/httpd.conf", doubling.String(), r)
	if len(sites) != 1 || sites[0].Root != "/srv/shop" || !stringIn(r.gaps, "站点引用配置无法读取：/etc/httpd/conf/httpd.conf") {
		t.Fatalf("sites %+v gaps %v", sites, r.gaps)
	}
	for name, value := range r.vars {
		if len(value) > apacheMaxValue {
			t.Fatalf("%s holds %d characters", name, len(value))
		}
	}
}

func TestConditionalLogNamesItsCondition(t *testing.T) {
	sites := sitesIn(t, "nginx", "/etc/nginx/nginx.conf", "http { server { server_name a.test; access_log /var/log/a.log combined if=$loggable; location = /favicon.ico { access_log off; } } }")
	sites[0].AssetID = "web"
	if s := coverageOf(sites, readingLogs("web", "/var/log/a.log"))[0]; s.LogState != "partial" || !slices.Equal(s.Unlogged, []string{"if=$loggable"}) {
		t.Fatalf("site = %+v", s)
	}
}

func TestStaticFilesAreTheOnlySilentLocations(t *testing.T) {
	for location, want := range map[string]bool{
		`~ .*\.(gif|jpg|jpeg|png|bmp|swf)$`: true, `~ .*\.(js|css)?$`: true, `~* \.(js|css|png|ico|woff2)$`: true, `= /favicon.ico`: true, `= /robots.txt`: true,
		`/`: false, `/static/`: false, `~ \.php$`: false, `~* \.(js|php)$`: false, `= /login`: false, `~ .*`: false, `~ (`: false, `= /install.php`: false,
	} {
		if staticFilesOnly(location) != want {
			t.Errorf("staticFilesOnly(%q) = %v", location, !want)
		}
	}
}

func TestApacheIncludesAreFollowed(t *testing.T) {
	debian := hostFiles(t, map[string]string{
		"/etc/apache2/apache2.conf":               "ServerRoot \"/etc/apache2\"\nErrorLog ${APACHE_LOG_DIR}/error.log\nIncludeOptional mods-enabled/*.conf\nInclude ports.conf\n<Directory /var/www/>\n\tRequire all granted\n</Directory>\nIncludeOptional sites-enabled/*.conf\n",
		"/etc/apache2/envvars":                    "unset HOME\nif [ \"${APACHE_CONFDIR##/etc/apache2-}\" != \"${APACHE_CONFDIR}\" ] ; then\n\tSUFFIX=\"-x\"\nelse\n\tSUFFIX=\nfi\nexport APACHE_RUN_USER=www-data\nexport APACHE_LOG_DIR=/var/log/apache2$SUFFIX\n",
		"/etc/apache2/ports.conf":                 "Listen 80\n<IfModule ssl_module>\n\tListen 443\n</IfModule>\n",
		"/etc/apache2/sites-enabled/000-def.conf": "<VirtualHost *:80>\n\t# ServerName www.example.com\n\tDocumentRoot /var/www/html\n\tCustomLog ${APACHE_LOG_DIR}/access.log combined\n</VirtualHost>\n",
		"/etc/apache2/sites-enabled/shop.conf":    "<VirtualHost *:80>\n\tServerName shop.test\n\tDocumentRoot /var/www/shop\n\tCustomLog ${APACHE_LOG_DIR}/shop.log combined\n\tProxyPass /api http://127.0.0.1:9000/\n</VirtualHost>\n",
	})
	sites, gaps := discoverWebSurfaces(context.Background(), debian, inventory.Snapshot{Assets: []inventory.Asset{webServerAt("web", "/usr/sbin/apache2", 80, 10)}})
	if len(sites) != 2 || len(gaps) != 0 {
		t.Fatalf("sites %+v gaps %v", sites, gaps)
	}
	shop := siteNamed(t, sites, "shop.test")
	if shop.Config != "/etc/apache2/sites-enabled/shop.conf" || !slices.Equal(shop.AccessLogs, []string{"/var/log/apache2/shop.log"}) || !slices.Equal(shop.Backends, []string{"http://127.0.0.1:9000/"}) {
		t.Fatalf("shop = %+v", shop)
	}

	redhat := hostFiles(t, map[string]string{
		"/etc/httpd/conf/httpd.conf": "ServerRoot \"/etc/httpd\"\nListen 80\nInclude conf.modules.d/*.conf\nDocumentRoot \"/var/www/html\"\n<IfModule log_config_module>\n    CustomLog \"logs/access_log\" combined\n</IfModule>\nIncludeOptional conf.d/*.conf\n",
		"/etc/httpd/conf.d/x.conf":   "Alias /x /srv/x\n",
	})
	sites, gaps = discoverWebSurfaces(context.Background(), redhat, inventory.Snapshot{Assets: []inventory.Asset{webServerAt("web", "/usr/sbin/httpd", 80, 10)}})
	if len(sites) != 1 || len(gaps) != 0 || sites[0].Root != "/var/www/html" || !slices.Equal(sites[0].AccessLogs, []string{"/etc/httpd/logs/access_log"}) || !slices.Equal(sites[0].ListenPorts, []uint16{80}) {
		t.Fatalf("sites %+v gaps %v", sites, gaps)
	}
}

// Real systems reach sites, modules and logs through links.
func TestSiteLinksAreFollowed(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("links need a privilege on Windows")
	}
	root := hostFiles(t, map[string]string{
		"/etc/httpd/conf/httpd.conf":                      "ServerRoot \"/etc/httpd\"\nListen 80\nDocumentRoot \"/var/www/html\"\nCustomLog \"logs/access_log\" combined\n",
		"/var/log/httpd/access_log":                       "",
		"/etc/nginx/nginx.conf":                           "include /etc/nginx/modules-enabled/*.conf;\nhttp { include /etc/nginx/sites-enabled/*; }",
		"/etc/nginx/modules-enabled/":                     "",
		"/etc/nginx/sites-enabled/":                       "",
		"/etc/nginx/sites-available/default":              "server { listen 8080 default_server; root /var/www/html; server_name _; access_log /var/log/nginx/a.log; }",
		"/usr/share/nginx/modules-available/mod-geo.conf": "load_module modules/ngx_http_geoip_module.so;",
	})
	for link, target := range map[string]string{
		"/etc/httpd/logs": "../../var/log/httpd", "/etc/nginx/modules-enabled/50-mod-geo.conf": "/usr/share/nginx/modules-available/mod-geo.conf", "/etc/nginx/sites-enabled/default": "/etc/nginx/sites-available/default",
	} {
		if err := os.Symlink(target, filepath.Join(root, link)); err != nil {
			t.Fatal(err)
		}
	}
	sites, gaps := discoverWebSurfaces(context.Background(), root, inventory.Snapshot{Assets: []inventory.Asset{webServerAt("httpd", "/usr/sbin/httpd", 80, 10), webServerAt("nginx", "/usr/sbin/nginx", 8080, 20)}})
	if len(sites) != 2 || len(gaps) != 0 {
		t.Fatalf("sites %+v gaps %v", sites, gaps)
	}
	for _, s := range sites {
		if s.Server == "apache" && !slices.Equal(s.AccessLogs, []string{"/var/log/httpd/access_log"}) {
			t.Fatalf("log behind a link = %v", s.AccessLogs)
		}
	}
}

// Each shortcoming is one finding with its own way out, and a decision about
// it holds only for the sites it was made about.
func TestCoverageFindingsFitTheirCause(t *testing.T) {
	a := &Agent{}
	a.inventory = inventory.Snapshot{OS: map[string]string{"ID": "ubuntu"}, Assets: []inventory.Asset{webServerAt("web", "/usr/sbin/nginx", 80, 10)}}
	view := func(sites ...webSurface) map[string]PostureFinding {
		t.Helper()
		for i := range sites {
			sites[i].Server, sites[i].AssetID, sites[i].Config = "nginx", "web", "/etc/nginx/conf.d/"+itoa(i)+".conf"
		}
		a.webSurfaces.Store(&sites)
		out := map[string]PostureFinding{}
		for _, f := range a.webCoverageLocked().Findings {
			if len(f.Key) > 96 || f.Check != "web_coverage" || len(f.Steps) == 0 || f.Explain == "" {
				t.Fatalf("unusable finding %+v", f)
			}
			out[f.Key] = f
		}
		return out
	}
	off := webSurface{Names: []string{"off.test"}, Root: "/srv/off", LogState: "disabled"}
	got := view(off,
		webSurface{Names: []string{"part.test"}, Watched: true, LogState: "partial", Unlogged: []string{"/api"}},
		webSurface{Names: []string{"none.test"}, LogState: "unverified"},
		webSurface{Names: []string{"_"}, LogState: "disabled"},
		webSurface{Names: []string{"shared.test"}, Watched: true, LogState: "shared"},
		webSurface{Names: []string{"localhost"}, LogState: "local"})
	if len(got) != 3 {
		t.Fatalf("findings = %+v", got)
	}
	disabled, partial, unread := got["web_coverage:off:web"], got["web_coverage:partial:web"], got["web_coverage:unread:web"]
	if !strings.Contains(disabled.Title, "off.test") || !strings.Contains(disabled.Steps[0], "sudo nginx -t") || partial.Severity != "low" || !strings.Contains(strings.Join(partial.Items, ""), "/api") || !strings.Contains(unread.Title, "none.test") {
		t.Fatalf("findings = %+v", got)
	}
	again := view(off)["web_coverage:off:web"]
	more := view(off, webSurface{Names: []string{"new.test"}, LogState: "disabled"})["web_coverage:off:web"]
	if again.ReviewDigest != disabled.ReviewDigest || more.ReviewDigest == disabled.ReviewDigest || disabled.ReviewDigest == "" {
		t.Fatal("a decision about one site would cover a site added later")
	}
}

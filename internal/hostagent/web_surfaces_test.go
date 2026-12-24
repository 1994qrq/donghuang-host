package hostagent

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"donghuang/internal/inventory"
)

func TestSurfaceDiscoveryUsesBoundedSitesEnabledAndReportsGaps(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux nginx layout")
	}
	root := t.TempDir()
	add := func(name, body string) {
		t.Helper()
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0644); err != nil {
			t.Fatal(err)
		}
	}
	add("etc/nginx/nginx.conf", "http {\n include /etc/nginx/sites-enabled/*;\n}\n")
	add("etc/nginx/sites-enabled/direct", "server { server_name direct.example; }")
	add("etc/nginx/sites-available/default", "server { server_name linked.example; }")
	add("etc/outside", "server { server_name unrelated.example; }")
	for file, target := range map[string]string{"default": "/etc/nginx/sites-available/default", "outside": "/etc/outside"} {
		if err := os.Symlink(target, filepath.Join(root, "etc/nginx/sites-enabled", file)); err != nil {
			t.Fatal(err)
		}
	}
	inv := inventory.Snapshot{Assets: []inventory.Asset{{ID: "web", ObservedType: "nginx", Processes: []inventory.Process{{PID: 11}}}}}
	sites, gaps := discoverWebSurfaces(context.Background(), root, inv)
	if len(sites) != 2 || !stringIn(sites[0].Names, "linked.example") || !stringIn(sites[1].Names, "direct.example") || len(gaps) != 1 || !strings.Contains(gaps[0], "outside") {
		t.Fatalf("sites or unreadable include not accounted for: %+v %v", sites, gaps)
	}
	for i := 0; i < 70; i++ {
		add(fmt.Sprintf("etc/nginx/sites-enabled/s%d", i), "server { server_name more.example; }")
	}
	sites, gaps = discoverWebSurfaces(context.Background(), root, inv)
	if len(sites) > webSurfaceMaxListed || len(gaps) == 0 {
		t.Fatalf("over-budget list not reported: %d %v", len(sites), gaps)
	}
}

// sitesIn reads one configuration without a host around it.
func sitesIn(t *testing.T, kind, file, text string) []webSurface {
	t.Helper()
	return readSites(kind, file, text, newSiteReader(context.Background(), t.TempDir()))
}

func TestNginxLocationLoggingCannotProveWholeSite(t *testing.T) {
	for _, override := range []string{"off", "/var/log/special.log"} {
		cfg := `http { server { server_name one.example; access_log /var/log/site.log;
location /special { access_log ` + override + `; proxy_pass http://127.0.0.1:9099; } } }`
		sites := sitesIn(t, "nginx", "/etc/nginx/nginx.conf", cfg)
		if len(sites) != 1 || len(sites[0].AccessLogs) != 1 || len(sites[0].Backends) != 1 {
			t.Fatalf("misleading site: %+v", sites)
		}
		sites[0].AssetID = "site"
		site := coverageOf(sites, []SensorSourceStatus{{Path: "/var/log/site.log", State: "active", AssetIDs: []string{"site"}}})[0]
		if site.LogState != "partial" || len(site.Unlogged) != 1 || site.Unlogged[0] != "/special" {
			t.Fatalf("partial log counted as full coverage: %+v", site)
		}
	}
}

func TestNginxMainConfigDoesNotMistakeStreamOrLocationForHTTP(t *testing.T) {
	cfg := `worker_processes 1;
events { worker_connections 128; }
stream { server { listen 9000; server_name stream.example; } }
http {
    access_log off;
    # server { server_name comment.example; }
    server {
        listen 127.0.0.1:9090;
        server_name one.example;
        root /srv/one;
        access_log /srv/logs/one.log;
        location /probe { return 200 "server { }"; }
    }
    server { listen 127.0.0.1:9090; server_name two.example; root /srv/two; access_log off; }
}`
	sites := sitesIn(t, "nginx", "/srv/nginx.conf", cfg)
	if len(sites) != 2 || !stringIn(sites[0].Names, "one.example") || !stringIn(sites[1].Names, "two.example") {
		t.Fatalf("wrong sites from a complete nginx.conf: %+v", sites)
	}
	for i := range sites {
		sites[i].AssetID = "nginx"
	}
	view := coverageOf(sites, []SensorSourceStatus{{Path: "/srv/logs/one.log", State: "active", AssetIDs: []string{"nginx"}}})
	if !view[0].Watched || view[1].Watched || view[1].LogState != "disabled" || view[1].Root != "/srv/two" || !containsPort(view[1].ListenPorts, 9090) {
		t.Fatalf("site evidence must stay separate: %+v", view)
	}
}

// The map has to survive what a panel actually writes: several server blocks
// in a file, a comment between them, and a nested location block whose brace
// must not be mistaken for the end of the site.
func TestWebSurfaceParsesEachSiteSeparately(t *testing.T) {
	cfg := `# /www/server/panel/vhost/nginx/www.example.com.conf
server {
    listen 80;
    server_name www.example.com example.com;
    root /www/wwwroot/example;
    location / {
        proxy_pass http://127.0.0.1:3000;
    }
}

# second site
server {
    server_name shop.example.net;
    root /www/wwwroot/shop;
    location ~ \.php$ {
        fastcgi_pass unix:/run/php/php8.2-fpm.sock;
    }
}
`
	got := sitesIn(t, "nginx", "/etc/nginx/conf.d/a.conf", cfg)
	if len(got) != 2 {
		t.Fatalf("parsed %d sites, want 2: %+v", len(got), got)
	}
	first := got[0]
	if first.Root != "/www/wwwroot/example" {
		t.Errorf("root = %q", first.Root)
	}
	if len(first.Names) != 2 || first.Names[0] != "www.example.com" {
		t.Errorf("names = %v", first.Names)
	}
	if len(first.Backends) != 1 || first.Backends[0] != "http://127.0.0.1:3000" {
		t.Errorf("backends = %v", first.Backends)
	}
	second := got[1]
	if second.Root != "/www/wwwroot/shop" || len(second.Backends) != 1 {
		t.Fatalf("second site lost its shape: %+v", second)
	}
	if second.Names[0] != "shop.example.net" {
		t.Errorf("second site names = %v", second.Names)
	}
}

// A site with no server block of its own must not borrow its neighbour's root.
func TestWebSurfaceDoesNotMergeSites(t *testing.T) {
	cfg := "server {\n  server_name a.test;\n  root /srv/a;\n}\nserver {\n  server_name b.test;\n}\n"
	got := sitesIn(t, "nginx", "/x.conf", cfg)
	if len(got) != 2 {
		t.Fatalf("sites = %d", len(got))
	}
	if got[1].Root != "" {
		t.Fatalf("a site inherited another site's root: %+v", got[1])
	}
}

func TestApacheVirtualHostsAreSeparate(t *testing.T) {
	cfg := `<VirtualHost *:80>
  ServerName a.test
  ServerAlias www.a.test
  DocumentRoot "/srv/a"
  ProxyPass / http://127.0.0.1:8080/
</VirtualHost>
<VirtualHost *:443>
  ServerName b.test
  DocumentRoot /srv/b
</VirtualHost>
`
	got := sitesIn(t, "apache", "/sites.conf", cfg)
	if len(got) != 2 {
		t.Fatalf("vhosts = %d: %+v", len(got), got)
	}
	if got[0].Root != "/srv/a" || len(got[0].Names) != 2 || len(got[0].Backends) != 1 {
		t.Errorf("first vhost = %+v", got[0])
	}
	if got[1].Root != "/srv/b" || got[1].Names[0] != "b.test" {
		t.Errorf("second vhost = %+v", got[1])
	}
}

// An unwatched server must say so. This is the difference between "no attack"
// and "we were not looking" — the failure mode that matters.
func TestSurfaceReportsWhetherItsServerIsWatched(t *testing.T) {
	surfaces := []webSurface{
		{Config: "a.conf", AssetID: "nginx-1", Root: "/srv/a", AccessLogs: []string{"/var/log/a.log"}},
		{Config: "b.conf", AssetID: "nginx-1", Root: "/srv/b", LogState: "disabled"},
	}
	got := coverageOf(surfaces, []SensorSourceStatus{{Path: "/var/log/a.log", State: "active", AssetIDs: []string{"nginx-1"}}})
	if !got[0].Watched || got[1].Watched {
		t.Fatalf("coverage = %+v", got)
	}
}

// Silence from an unwatched site is not good news, and the check has to say
// which site produced it.
func TestCoverageCheckNamesTheUnwatchedSite(t *testing.T) {
	a := &Agent{}
	surfaces := []webSurface{{Server: "nginx", AssetID: "web1", Config: "/etc/nginx/conf.d/a.conf", Names: []string{"a.test"}, Root: "/srv/a"}}
	a.webSurfaces.Store(&surfaces)
	check := a.webCoverageLocked()
	if check.ID != "web_coverage" || check.State != "findings" || len(check.Findings) != 1 {
		t.Fatalf("unwatched site not reported: %+v", check)
	}
	if !strings.Contains(check.Findings[0].Title, "a.test") {
		t.Fatalf("finding does not name the site: %q", check.Findings[0].Title)
	}

	surfaces[0].Watched = true
	a.webSurfaces.Store(&surfaces)
	if check := a.webCoverageLocked(); check.State != "pass" {
		t.Fatalf("watched site still reported: %+v", check)
	}
}

func TestBackendPortReadsTheUpstreamTarget(t *testing.T) {
	for target, want := range map[string]uint16{
		"http://127.0.0.1:3000":   3000,
		"http://127.0.0.1:3000/":  3000,
		"10.0.0.5:8080":           8080,
		"unix:/run/php/php.sock":  0,
		"http://backend.internal": 0,
		"":                        0,
	} {
		if got := backendPort(target); got != want {
			t.Errorf("backendPort(%q) = %d, want %d", target, got, want)
		}
	}
}

// A backend the site forwards to is not an unknown website: it is the site.
func TestUpstreamIsNotReportedAsUnwatchedSite(t *testing.T) {
	a := &Agent{}
	surfaces := []webSurface{{Server: "nginx", AssetID: "nginx1", Config: "/etc/nginx/conf.d/a.conf", Names: []string{"a.test"}, Backends: []string{"http://127.0.0.1:3000"}, Watched: true}}
	a.webSurfaces.Store(&surfaces)
	a.inventory = inventory.Snapshot{Assets: []inventory.Asset{
		{ID: "nginx1", Protocol: "tcp", Port: 80, BindScope: "all_interfaces", ObservedType: "nginx"},
		{ID: "node1", Protocol: "tcp", Port: 3000, BindScope: "loopback", ObservedType: "nodejs"},
	}}
	if check := a.webCoverageLocked(); check.State != "pass" {
		t.Fatalf("an upstream was reported as an unwatched website: %+v", check)
	}
}

// A public port serving something web-shaped with no config we can read is a
// blind spot and has to be named.
func TestUnknownWebListenerIsReported(t *testing.T) {
	a := &Agent{}
	a.inventory = inventory.Snapshot{Assets: []inventory.Asset{
		{ID: "node2", Protocol: "tcp", Port: 8090, BindScope: "all_interfaces", ObservedType: "nodejs"},
	}}
	check := a.webCoverageLocked()
	if check.State != "findings" || len(check.Findings) != 1 || check.Findings[0].Port != 8090 {
		t.Fatalf("unknown web listener not reported: %+v", check)
	}
}

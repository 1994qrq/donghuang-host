package hostagent

import (
	"testing"

	"donghuang/internal/inventory"
)

func TestConfigPathsFromArgsKeepsOnlyAbsoluteConfigValues(t *testing.T) {
	got := configPathsFromArgs([]string{"nginx", "-g", "daemon", "-c", "/etc/nginx/nginx.conf", "--config=/srv/site/httpd.conf", "-frelative.conf", "--config", "relative.conf"})
	want := []string{"/etc/nginx/nginx.conf", "/srv/site/httpd.conf"}
	if len(got) != len(want) {
		t.Fatalf("paths = %#v, want %#v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("paths = %#v, want %#v", got, want)
		}
	}
}

func TestServiceConfigCandidatesUsesUnitAndDefaults(t *testing.T) {
	reads := map[string]string{
		"/proc/77/cmdline":                  "nginx\x00-g\x00daemon\x00",
		"/etc/systemd/system/nginx.service": "[Service]\nExecStart=/usr/sbin/nginx -c /srv/site/nginx.conf\n",
		"/srv/site/nginx.conf":              "server { root /srv/site/public; }",
	}
	read := func(p string) string { return reads[p] }
	got := serviceConfigCandidates("/", "nginx", inventory.Process{PID: 77, Unit: "nginx.service"}, read)
	if len(got) < 4 || got[0] != "/srv/site/nginx.conf" {
		t.Fatalf("candidates = %#v", got)
	}
	if got[len(got)-3] != "/etc/nginx/nginx.conf" || got[len(got)-2] != "/usr/local/nginx/conf/nginx.conf" || got[len(got)-1] != "/www/server/nginx/conf/nginx.conf" {
		t.Fatalf("defaults missing from candidates = %#v", got)
	}
}

func TestServiceConfigCandidatesKeepsExplicitProcessConfigFirst(t *testing.T) {
	reads := map[string]string{
		"/proc/9/cmdline": "httpd\x00-f\x00/etc/httpd/conf/custom.conf\x00",
	}
	got := serviceConfigCandidates("/", "apache", inventory.Process{PID: 9}, func(p string) string { return reads[p] })
	if len(got) == 0 || got[0] != "/etc/httpd/conf/custom.conf" {
		t.Fatalf("candidates = %#v", got)
	}
}

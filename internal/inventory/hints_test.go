package inventory

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"donghuang/internal/intelligence"
)

func TestCommandHintsKeepNamesNeverValues(t *testing.T) {
	for _, tc := range []struct {
		exe  string
		args []string
		want string
	}{
		{"/usr/bin/python3.12", []string{"/usr/bin/python3", "/srv/acme/venv/bin/uvicorn", "main:app", "--host=0.0.0.0", "--port", "8000", "--password", "hunter2"}, "uvicorn --host= --port --password"},
		{"/usr/bin/python3.12", []string{"python3", "-m", "http.server", "8000"}, "-m http.server"},
		{"/usr/bin/python3.12", []string{"python3", "-X", "dev", "app.py", "--debug"}, "-X app.py --debug"},
		{"/usr/bin/node", []string{"node", "/srv/shop/dist/server.js", "--secret=abc123", "plainword"}, "server.js --secret="},
		{"/usr/bin/node", []string{"node", "/srv/shop/run.py"}, ""},
		{"/usr/bin/php8.3", []string{"php", "/var/www/artisan.php", "serve"}, "artisan.php"},
		{"/usr/lib/jvm/bin/java", []string{"java", "-Xmx512m", "-jar", "/opt/app/billing-2.1.jar", "--server.port=8080"}, "-jar billing-2.1.jar"},
		{"/opt/x/gitea", []string{"/opt/x/gitea", "web", "--config", "/etc/gitea/customer-a.ini"}, "--config"},
		{"/srv/venv/bin/gunicorn", []string{"gunicorn", "--config", "/srv/private/gunicorn-private.conf.py", "app:app"}, "--config"},
		{"/opt/custom-server", []string{"custom-server", "--password", "CANARY_SECRET.py"}, "--password"},
		{"/opt/custom-server", []string{"custom-server", "--", "CANARY_INPUT.js"}, ""},
		{"/opt/custom-server", []string{"custom-server", "-pCANARY_SECRET"}, ""},
		{"/opt/custom-server", []string{"custom-server", "--verbose", "CANARY_POSITIONAL.js"}, "--verbose"},
		// Entry points are only accepted for a verified interpreter executable.
		{"/opt/review/native-server", []string{"native-server", "CANARY_TOKEN.py"}, ""},
		{"/opt/review/native-server", []string{"native-server", "-m", "CANARY_TOKEN"}, "-m"},
		{"/opt/review/native-server", []string{"python3", "CANARY_TOKEN.py"}, ""},
		{"/opt/review/native-server", []string{"java", "-jar", "CANARY.jar"}, ""},
		{"/usr/bin/python3 (deleted)", []string{"python3", "app.py"}, "app.py"},
		// Inline code: later positionals are arguments to that code, not entries.
		{"/usr/bin/python3.12", []string{"python3", "-c", "pass", "CANARY.py"}, "-c"},
		{"/usr/bin/node", []string{"node", "-e", "void 0", "CANARY.js"}, "-e"},
		{"/usr/bin/node", []string{"node", "--eval=void 0", "CANARY.js"}, "--eval="},
		{"/usr/bin/php8.3", []string{"php", "-r", "/* x */", "CANARY.php"}, "-r"},
		{"/usr/bin/bash", []string{"bash", "-c", ":", "CANARY.sh"}, "-c"},
		{"/usr/bin/perl", []string{"perl", "-e", "1", "CANARY.pl"}, "-e"},
		{"/usr/bin/python3.12", []string{"python3", "-Bc", "CANARY.py"}, ""},
		{"/usr/bin/python3.12", []string{"python3", "-", "CANARY.py"}, ""},
		{"/usr/bin/node", []string{"node", "-e", "x", "-m", "CANARY"}, "-e -m"},
		{"/usr/lib/jvm/bin/java", []string{"java", "-cp", "CANARY.jar", "Main"}, ""},
	} {
		if got := strings.Join(commandHints(tc.exe, tc.args), " "); got != tc.want {
			t.Fatalf("%s %q: got %q, want %q", tc.exe, tc.args, got, tc.want)
		}
	}
	long := []string{"x"}
	for i := 0; i < 100; i++ {
		long = append(long, fmt.Sprintf("--flag%d", i))
	}
	if len(commandHints("/usr/bin/x", long)) != 12 {
		t.Fatal("hints must be bounded")
	}
}

func TestNativeProcessOutboundUsesExecutableIdentity(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux proc symlink fixture")
	}
	for name, cmdline := range map[string]string{
		"native_first_positional": "native-server\x00CANARY_TOKEN.py\x00",
		"native_m_option":         "native-server\x00-m\x00CANARY_TOKEN\x00",
		"spoofed_argv0":           "python3\x00CANARY_TOKEN.py\x00",
	} {
		dir := writeTree(t, map[string]string{
			"etc/os-release":      "ID=ubuntu\nVERSION_ID=24.04\n",
			"proc/net/tcp":        "header\n0: 00000000:0BB8 00000000:0000 0A 0 0 0 0 0 321\n",
			"proc/net/unix":       "header\n",
			"proc/7/status":       "Uid:\t998\t998\n",
			"proc/7/cgroup":       "0::/system.slice/review-native.service\n",
			"proc/7/cmdline":      cmdline,
			"var/lib/dpkg/status": "",
		}, map[string]string{"proc/7/exe": "/opt/review/native-server", "proc/7/cwd": "/srv/review", "proc/7/fd/4": "socket:[321]"})
		s, err := Scan(context.Background(), dir)
		if err != nil || len(s.Assets) != 1 {
			t.Fatal(s, err)
		}
		out, _ := json.Marshal(s.OutboundAssets())
		if strings.Contains(string(out), "CANARY_TOKEN") {
			t.Fatalf("%s: native executable parameter reached model payload: %s", name, out)
		}
	}
}

func TestSystemdUnitsDropInstancesAndAddresses(t *testing.T) {
	for unit, want := range map[string]string{
		"gitea.service": "gitea.service",
		"ssh@0-192.0.2.10:22-198.51.100.23:53117.service": "ssh@.service",
		"app@tenant-a.service":                            "app@.service",
		"proxy-10.0.0.5.service":                          "",
		"svc:8080.service":                                "",
		"evil\nunit.service":                              "",
		"":                                                "",
	} {
		if got := outboundUnit(unit); got != want {
			t.Fatalf("%q: got %q, want %q", unit, got, want)
		}
	}
	asset := Asset{ID: "a", ObservedType: "unknown", Processes: []Process{{PID: 7, UID: "998", Executable: "/usr/sbin/sshd", Unit: "ssh@0-192.0.2.10:22-198.51.100.23:53117.service"}}}
	out, _ := json.Marshal((Snapshot{Assets: []Asset{asset}}).OutboundAssets())
	if strings.Contains(string(out), "192.0.2.10") || strings.Contains(string(out), "198.51.100.23") {
		t.Fatalf("instance addresses escaped: %s", out)
	}
}

func writeTree(t *testing.T, files map[string]string, links map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for path, data := range files {
		full := filepath.Join(dir, path)
		os.MkdirAll(filepath.Dir(full), 0700)
		if err := os.WriteFile(full, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for path, target := range links {
		full := filepath.Join(dir, path)
		os.MkdirAll(filepath.Dir(full), 0700)
		if err := os.Symlink(target, full); err != nil {
			t.Skip("symlinks unavailable:", err)
		}
	}
	if runtime.GOOS == "linux" {
		for path := range links {
			parts := strings.Split(filepath.ToSlash(path), "/")
			if len(parts) == 3 && parts[0] == "proc" && parts[2] == "exe" {
				var pid int
				if _, err := fmt.Sscanf(parts[1], "%d", &pid); err == nil {
					seedProcFixtureIdentity(t, dir, pid)
				}
			}
		}
	}
	return dir
}

func TestManifestNameReadsDeclaredIdentityOnly(t *testing.T) {
	dir := writeTree(t, map[string]string{"srv/a/package.json": `{"name":"acme-billing"}`, "srv/b/composer.json": `{"name":"acme/shop"}`, "srv/c/package.json": `{"name":"bad name; rm -rf"}`}, nil)
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	for cwd, want := range map[string]string{"/srv/a": "acme-billing", "/srv/b": "acme/shop", "/srv/c": "", "/srv/missing": "", "/": "", "relative": ""} {
		if got := manifestName(root, cwd); got != want {
			t.Fatalf("%s: got %q want %q", cwd, got, want)
		}
	}
}

func TestOutboundCarriesRedactedIdentificationHints(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux proc symlink fixture")
	}
	dir := writeTree(t, map[string]string{
		"etc/os-release":        "ID=ubuntu\nVERSION_ID=24.04\n",
		"proc/net/tcp":          "header\n0: 00000000:0BB8 00000000:0000 0A 0 0 0 0 0 321\n",
		"proc/net/unix":         "header\n",
		"proc/7/status":         "Uid:\t998\t998\n",
		"proc/7/cgroup":         "0::/system.slice/gitea.service\n",
		"proc/7/cmdline":        "/opt/acme-internal/gitea\x00web\x00--config\x00/etc/gitea/app.ini\x00--token=s3cr3t\x00",
		"var/lib/dpkg/status":   "",
		"srv/acme/package.json": `{"name":"acme-billing","dependencies":{}}`,
	}, map[string]string{"proc/7/exe": "/opt/acme-internal/gitea", "proc/7/cwd": "/srv/acme", "proc/7/fd/4": "socket:[321]"})
	s, err := Scan(context.Background(), dir)
	if err != nil || len(s.Assets) != 1 {
		t.Fatal(s, err)
	}
	out, _ := json.Marshal(s.OutboundAssets())
	for _, want := range []string{`"systemd_unit":"gitea.service"`, `"--config"`, `"--token="`} {
		if !strings.Contains(string(out), want) {
			t.Fatalf("missing hint %s in %s", want, out)
		}
	}
	if strings.Contains(string(out), `"app_manifest_name"`) {
		t.Fatal("unverified offline cwd supplied a manifest")
	}
	for _, secret := range []string{"s3cr3t", "/opt/acme-internal", "/etc/gitea", "app.ini", "/srv/acme", "998", `"web"`} {
		if strings.Contains(string(out), secret) {
			t.Fatalf("unredacted %s in %s", secret, out)
		}
	}
}

func profileWith(t *testing.T, content string, asset Asset) (Profile, error) {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{"message": map[string]string{"content": content}}}})
	}))
	defer s.Close()
	client := intelligence.NewHTTPClient()
	defer client.CloseIdleConnections()
	profiles, err := ProfileBatch(context.Background(), client, intelligence.Provider{Endpoint: s.URL, TimeoutMS: 1000}, []Asset{asset})
	return profiles[asset.ID], err
}

func TestInferenceRequiresIdentifyingEvidence(t *testing.T) {
	proc := Process{PID: 7, Executable: "/opt/x/gitea", UID: "998", Unit: "gitea.service", CommandHints: []string{"--config"}}
	procID := digest("process", "7", proc.Executable, proc.UID, proc.Unit)
	asset := Asset{ID: "a", ObservedType: "unknown", Processes: []Process{proc}, EvidenceIDs: []string{"socket-evidence", procID}}
	reply := func(inference string) string {
		return `{"assets":[{"asset_id":"a","service_type":"unknown","confidence":0.3,"summary":"未归属到软件包","evidence_ids":["socket-evidence"],"inference":` + inference + `}]}`
	}
	p, err := profileWith(t, reply(`{"service":"Gitea","category":"web_app","confidence":0.97,"evidence_ids":["`+procID+`"]}`), asset)
	if err != nil || p.Inference == nil || p.Inference.Service != "Gitea" || p.Inference.Confidence != .85 {
		t.Fatalf("supported inference rejected or uncapped: %v %+v", err, p.Inference)
	}
	for _, bad := range []string{
		`{"service":"Gitea","category":"web_app","confidence":0.6,"evidence_ids":["socket-evidence"]}`,
		`{"service":"Gitea","category":"web_app","confidence":0.6,"evidence_ids":["invented"]}`,
		`{"service":"<img src=x>","category":"web_app","confidence":0.6,"evidence_ids":["` + procID + `"]}`,
		`{"service":"Gitea","category":"hacking","confidence":0.6,"evidence_ids":["` + procID + `"]}`,
		`{"service":"","category":"web_app","confidence":0.6,"evidence_ids":["` + procID + `"]}`,
	} {
		p, err := profileWith(t, reply(bad), asset)
		if err != nil || p.Status != "ready" || p.Inference != nil {
			t.Fatalf("unsupported inference must be dropped while keeping the profile: %s -> %v %+v", bad, err, p.Inference)
		}
	}
	bare := asset
	bare.Processes = []Process{{PID: 7, Executable: "/opt/x/gitea", UID: "998"}}
	bareID := digest("process", "7", "/opt/x/gitea", "998", "")
	bare.EvidenceIDs = []string{"socket-evidence", bareID}
	p, _ = profileWith(t, reply(`{"service":"Gitea","category":"web_app","confidence":0.6,"evidence_ids":["`+bareID+`"]}`), bare)
	if p.Inference != nil {
		t.Fatal("a process record without unit, command or manifest hints cannot support an inference")
	}
	known := asset
	known.ObservedType = "nginx"
	p, _ = profileWith(t, reply(`{"service":"Gitea","category":"web_app","confidence":0.6,"evidence_ids":["`+procID+`"]}`), known)
	if p.Inference != nil {
		t.Fatal("deterministically identified assets must not carry a model inference")
	}
}

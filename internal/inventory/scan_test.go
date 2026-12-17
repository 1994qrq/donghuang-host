package inventory

import (
	"context"
	"donghuang/internal/intelligence"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestProcAddresses(t *testing.T) {
	for _, tc := range []struct {
		raw, ip string
		port    uint16
	}{{"0100007F:0016", "127.0.0.1", 22}, {"00000000:0CEA", "0.0.0.0", 3306}, {"00000000000000000000000001000000:0016", "::1", 22}} {
		ip, port, err := procAddress(tc.raw)
		if err != nil || ip.String() != tc.ip || port != tc.port {
			t.Fatal(ip, port, err)
		}
	}
}

func TestEvidenceHashExcludesInterpretationButTracksVersions(t *testing.T) {
	a := Asset{ID: "asset", ObservedType: "nginx", Packages: []Package{{Name: "nginx", Version: "1"}}, EvidenceIDs: []string{"evidence"}}
	before := EvidenceHash(a)
	a.Profile = Profile{Status: "ready", Summary: "model output"}
	if EvidenceHash(a) != before {
		t.Fatal("model output invalidates evidence cache")
	}
	a.Packages[0].Version = "2"
	if EvidenceHash(a) == before {
		t.Fatal("software version change reused inference")
	}
}

func TestMulticallAndForwardedSocketIdentity(t *testing.T) {
	if identify("/usr/bin/redis-check-rdb", []Package{{Name: "redis-tools"}}, "redis-server.service") != "redis" {
		t.Fatal("Ubuntu Redis multicall executable lost service evidence")
	}
	if identify("/usr/bin/redis-check-rdb", []Package{{Name: "redis-tools"}}, "unrelated.service") != "unknown" {
		t.Fatal("Redis tool incorrectly identified as server")
	}
	if identify("/usr/sbin/sshd", []Package{{Name: "openssh-server"}}, "") != "unknown" {
		t.Fatal("SSH forwarded socket incorrectly identified as SSH protocol")
	}
}
func TestLinuxInventoryEvidenceAndRedaction(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux proc symlink fixture")
	}
	dir := t.TempDir()
	files := map[string]string{"etc/os-release": "ID=ubuntu\nVERSION_ID=24.04\n", "proc/net/tcp": "header\n0: 00000000:0016 00000000:0000 0A 0 0 0 0 0 123\n", "proc/net/unix": "header\n", "proc/42/status": "Uid:\t1001\t1001\n", "proc/42/cgroup": "0::/system.slice/unknown.service\n", "var/lib/dpkg/status": "Package: private-test\nVersion: 1.0\nArchitecture: amd64\nStatus: install ok installed\n", "var/lib/dpkg/info/private-test.list": "/usr/bin/mystery\n", "srv/private/package.json": `{"dependencies":{"express":"^4.0.0","secret":"https://fixture-user:example-only@private/repo"}}`}
	for path, data := range files {
		full := filepath.Join(dir, path)
		os.MkdirAll(filepath.Dir(full), 0700)
		if err := os.WriteFile(full, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	os.MkdirAll(filepath.Join(dir, "proc/42/fd"), 0700)
	for name, target := range map[string]string{"exe": "/usr/bin/mystery", "cwd": "/srv/private", "fd/3": "socket:[123]"} {
		if err := os.Symlink(target, filepath.Join(dir, "proc/42", name)); err != nil {
			t.Fatal(err)
		}
	}
	seedProcFixtureIdentity(t, dir, 42)
	s, err := Scan(context.Background(), dir)
	if err != nil || len(s.Assets) != 1 {
		t.Fatal(s, err)
	}
	a := s.Assets[0]
	if a.ObservedType != "unknown" || len(a.Processes) != 1 || a.Processes[0].PID != 42 || len(a.Packages) != 0 || len(a.Dependencies) != 0 {
		t.Fatalf("evidence lost or unknown guessed: %+v", a)
	}
	out, _ := json.Marshal(s.OutboundAssets())
	for _, secret := range []string{"/srv/private", "/usr/bin/mystery", "1001", "private/repo", "fixture-user", "example-only", "\"pid\""} {
		if strings.Contains(string(out), secret) {
			t.Fatalf("unredacted %s", secret)
		}
	}
}
func TestProfileRejectsGuessesAndFabricatedEvidence(t *testing.T) {
	for _, content := range []string{`{"assets":[{"asset_id":"a","service_type":"ssh","confidence":0.9,"summary":"port 22","evidence_ids":["socket-evidence"]}]}`, `{"assets":[{"asset_id":"a","service_type":"unknown","confidence":0.1,"summary":"unknown","evidence_ids":["invented"]}]}`} {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{"message": map[string]string{"content": content}}}})
		}))
		client := intelligence.NewHTTPClient()
		_, err := ProfileBatch(context.Background(), client, intelligence.Provider{Endpoint: s.URL, TimeoutMS: 1000}, []Asset{{ID: "a", ObservedType: "unknown", EvidenceIDs: []string{"socket-evidence"}}})
		s.Close()
		client.CloseIdleConnections()
		if err == nil {
			t.Fatal("unsupported model inference accepted")
		}
	}
}

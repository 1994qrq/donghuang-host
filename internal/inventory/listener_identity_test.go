package inventory

import (
	"fmt"
	"net/netip"
	"testing"
	"time"
)

func TestPassiveEvidenceBindsLocalEndpointNotPortNumber(t *testing.T) {
	now := time.Now()
	ip := netip.MustParseAddr("192.0.2.150")
	own := map[netip.Addr]bool{ip: true}
	a := []Asset{{Port: 49180, Address: "0.0.0.0", Protocol: "tcp", ObservedType: "unknown", Processes: []Process{{Executable: "/opt/frps"}}}}
	row := func(host string, local bool, ts int64) []byte {
		return []byte(fmt.Sprintf(`{"ts":%d,"id.resp_h":%q,"id.resp_p":49180,"proto":"tcp","service":"ssh","local_resp":%t}`, ts, host, local))
	}
	for _, b := range [][]byte{row("192.0.2.151", true, now.Unix()), row(ip.String(), false, now.Unix()), row(ip.String(), true, now.Add(-6*time.Minute).Unix())} {
		applyZeekRows(a, own, nil, b, now)
		if a[0].Listener().Application != "unverified" {
			t.Fatal("associated unrelated or stale flow")
		}
	}
	applyZeekRows(a, own, nil, row(ip.String(), true, now.Unix()), now)
	id := a[0].Listener()
	if id.Service != "frp 服务端" || id.Application != "SSH" || id.ApplicationBasis != "zeek_local_flow" || a[0].ObservedType != "unknown" {
		t.Fatal(id)
	}
	h := []byte("#fields\tts\tid.resp_h\tid.resp_p\tproto\tservice\tlocal_resp\n")
	applyZeekRows(a, own, h, []byte(fmt.Sprintf("%d\t192.0.2.150\t49180\ttcp\tssl\tT", now.Unix())), now)
	if a[0].Listener().Application != "TLS" {
		t.Fatal("standard Zeek TSV not recognized")
	}
}

func TestFRPPortRolesDoNotAssumeEveryListenerIsTheControlPort(t *testing.T) {
	m := parseFRPRoles("bindPort = 49181\nvhostHTTPPort = 49182\n[webServer]\nport=19110\n")
	if m[49181] != "frp 控制协议" || m[49182] != "HTTP" || m[49180] != "" {
		t.Fatal(m)
	}
	if parseFRPRoles("bindPort=49181\nvhostHTTPPort=49181") != nil || parseFRPRoles("includes=['other.toml']\nbindPort=49181") != nil {
		t.Fatal("ambiguous or incomplete configuration accepted")
	}
}

func TestListenerIdentityRecognizesCommonNonPanelServices(t *testing.T) {
	for _, tc := range []struct {
		name string
		path string
		want string
	}{
		{"alist", "/opt/alist/alist", "Alist"},
		{"docker", "/usr/bin/dockerd", "Docker"},
		{"postfix", "/usr/libexec/postfix/master", "Postfix"},
	} {
		a := Asset{Processes: []Process{{Executable: tc.path}}}
		if got := a.Listener().Service; got != tc.want {
			t.Fatalf("%s: service=%q want %q", tc.name, got, tc.want)
		}
	}
}

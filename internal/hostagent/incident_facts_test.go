package hostagent

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"donghuang/internal/inventory"
)

func TestRequestFactsDistinguishMissingAndSafeParameters(t *testing.T) {
	now := time.Now().UTC()
	for _, tc := range []struct {
		line, want string
		n          int
	}{{`{"remote_addr":"192.0.2.1","method":"GET","path":"/overview","status":200}`, "unavailable", 0}, {`{"remote_addr":"192.0.2.1","method":"GET","request_uri":"/overview","status":200,"body_bytes_sent":0}`, "none", 0}, {`{"remote_addr":"192.0.2.1","method":"GET","path":"/overview","args":"page=2&token=fixture-private&custom=fixture-private","status":200}`, "redacted", 2}, {`{"remote_addr":"192.0.2.1","method":"GET","uri":"/overview","request":"GET /overview?order=asc&id=fixture-private HTTP/1.1","status":200}`, "redacted", 2}} {
		e, ok := parseWebLine([]byte(tc.line), "auto", now)
		if !ok || e.Request == nil || e.Request.QueryState != tc.want || len(e.Request.Parameters) != tc.n {
			t.Fatalf("want %s/%d, got %+v", tc.want, tc.n, e.Request)
		}
		out, _ := json.Marshal(e)
		if strings.Contains(string(out), "fixture-private") {
			t.Fatal("raw query leaked")
		}
		if e.Request.BytesState == "body" && e.ReplyBytes != 0 {
			t.Fatal("known zero should stay zero")
		}
	}
}

func TestRetainedWebDetailAndChatUseTheSameRecoveredEvidence(t *testing.T) {
	a, root, _, now := checkpointWebAgent(t)
	stamp := now.Truncate(time.Second)
	const site = "fixture.example"
	const p = "/www/wwwlogs/fixture.example.log"
	line := fmt.Sprintf("203.0.113.31 - - [%s] \"GET /info.php?page=3&token=fixture-private HTTP/1.1\" 200 712 \"-\" \"browser\"\n", stamp.Format("02/Jan/2006:15:04:05 -0700"))
	file := filepath.Join(root, filepath.FromSlash(p[1:]))
	if err := os.MkdirAll(filepath.Dir(file), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte(line), 0600); err != nil {
		t.Fatal(err)
	}
	old, _ := parseWebLine([]byte(line), "auto", stamp)
	old.Request = nil
	old.ID = "retained"
	old.Detail = "；日志：" + p + "；源地址来自服务日志，未采信转发头"
	a.state.Events = []Event{old}
	a.state.Alerts = []Alert{{ID: "case", Kind: "web_probe", Source: old.Source, Time: stamp, Evidence: []string{old.ID}}}
	a.sensorSources = []SensorSourceStatus{{Path: p, State: "ambiguous"}}
	sites := []webSurface{{Names: []string{site}, AccessLogs: []string{p}}}
	a.webSurfaces.Store(&sites)
	// Starting AI from the inbox must not depend on a prior drawer read.
	refs := []ChatRef{{Kind: "alert", ID: "case", Handle: "告警1"}}
	a.recoverChatRequests(refs)
	firstChat, _ := json.Marshal(a.chatContextLocked(Conversation{Refs: refs}, newAliaser(nil, nil), now))
	if !strings.Contains(string(firstChat), "page=3") || strings.Contains(string(firstChat), "fixture-private") {
		t.Fatal("a cold AI request did not receive the recovered, redacted query")
	}
	a.requestFactsCache = nil
	detail, ok := a.alertDetail("case")
	if !ok {
		t.Fatal("missing detail")
	}
	rows := detail["evidence"].([]Event)
	r := rows[0].Request
	if !r.Recovered || r.Site != site || r.SiteBasis != "current_site_log" || r.QueryState != "redacted" || strings.Join(r.Parameters, "&") != "page=3&token=已隐藏" || a.state.Events[0].Request != nil {
		t.Fatalf("bad history attribution: %+v", r)
	}
	z := newAliaser(nil, nil)
	payload := a.chatContextLocked(Conversation{Refs: []ChatRef{{Kind: "alert", ID: "case", Handle: "告警1"}}}, z, now)
	b, _ := json.Marshal(payload)
	if strings.Contains(string(b), "fixture-private") || strings.Contains(string(b), site) || !strings.Contains(string(b), "page=3") || !strings.Contains(string(b), "712") {
		t.Fatal("AI did not receive the same redacted request")
	}
	a.requestFactsCache = nil
	w := strings.Replace(line, "page=3", "page=9", 1)
	os.WriteFile(file, []byte(w), 0600)
	detail, _ = a.alertDetail("case")
	if r := detail["evidence"].([]Event)[0].Request; r.QueryState != "unavailable" || r.Recovered {
		t.Fatal("different raw line accepted as historical evidence")
	}
	f := HTTPRequestFacts{LogPath: p}
	setLogSite(&f, append(sites, sites...), false)
	if f.Site != "" || f.SiteBasis != "shared_log" {
		t.Fatal("shared file presented as one vhost")
	}
}

func TestProxyStormKeepsProcessIdentityWithoutInventingLogins(t *testing.T) {
	a, _ := enforcingAgent(t)
	a.inventory = inventory.Snapshot{Assets: []inventory.Asset{serviceAsset("relay", 15648, "all_interfaces", "/opt/frps")}, CollectedAt: time.Now().UTC()}
	info := a.sessionPortsLocked()[15648]
	if info.Auth || !info.Relay {
		t.Fatal("a forwarding process was mistaken for an authenticated endpoint")
	}
	now := time.Now().UTC()
	d := NewDetector(DefaultConfig())
	n := 0
	for i := 0; i < sessionGuessHigh; i++ {
		al := d.SessionGuess(Event{ID: fmt.Sprint(i), Kind: "network_probe", Source: "192.0.2.4", Protocol: "TCP", Port: 15648, Time: now}, now, info)
		if al == nil {
			continue
		}
		n++
		if credentialGuess(al) || len(al.AssetContext) != 1 || al.AssetContext[0].Listener.Program != "frps" || !strings.Contains(al.Summary, "采样") {
			t.Fatal("missing listener evidence or unjustified auth conclusion")
		}
		a.state.Alerts = []Alert{*al}
		if !a.observationOnlyCaseLocked("alert:" + al.ID) {
			t.Fatal("AI action admission accepted relay-only samples")
		}
	}
	if n != 2 {
		t.Fatalf("expected two rate tiers, got %d", n)
	}
	// Old alerts only have the inventory ID. Both views may use a later
	// inventory observation, but must keep its timestamp and attribution.
	old := Alert{ID: "old-relay", Kind: "service_connect", Time: now.Add(-time.Hour), AssetIDs: []string{"relay"}}
	a.state.Alerts = []Alert{old}
	ctx := a.chatContextLocked(Conversation{Refs: []ChatRef{{Kind: "alert", ID: old.ID, Handle: "告警1"}}}, newAliaser(nil, nil), now)
	out, _ := json.Marshal(ctx)
	if !strings.Contains(string(out), `"observed_after_alert":true`) || !strings.Contains(string(out), `"port":15648`) || !strings.Contains(string(out), `"program":"frps"`) {
		t.Fatal("old alert's AI context lost later, timestamped listener evidence")
	}
	a.inventory.Assets = append(a.inventory.Assets, serviceAsset("other", 15648, "specific_address", "/usr/bin/postgres"))
	if info, ok := a.sessionPortsLocked()[15648]; !ok || info.AssetID != "" || len(info.Variants) != 2 {
		t.Fatal("multi-owner port was hidden or attributed to one owner")
	}
	r, _ := a.checkListenersPage(checkRequest{Port: 15648}, newAliaser(nil, nil))
	j, _ := json.Marshal(r)
	if !strings.Contains(string(j), "frp 服务端") {
		t.Fatal("AI listeners tool lost the process identity")
	}
}

package hostagent

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	"donghuang/internal/inventory"
)

func egressAgent() *Agent {
	return &Agent{state: State{Reviews: map[string]AlertReview{}}, inventory: inventory.Snapshot{Assets: []inventory.Asset{{ID: "web", ObservedType: "php_fpm",
		Processes: []inventory.Process{{PID: 40, Executable: feedPHP + " (deleted)"}}}}}}
}

func TestOnlyAnUnusualConnectionIsRated(t *testing.T) {
	a := egressAgent()
	for _, c := range []struct {
		exe, address string
		port         uint16
		want         string
	}{
		{feedPHP, "192.168.0.2", 53, "low"},     // a name is looked up
		{feedPHP, "198.51.100.7", 443, "low"},   // an update is asked for
		{feedPHP, "198.51.100.7", 465, "low"},   // mail is sent
		{feedPHP, "2001:db8::7", 443, "low"},    // the same over IPv6
		{feedPHP, "10.0.0.5", 3306, "low"},      // the database is on another machine
		{feedPHP, "100.100.2.136", 53, "low"},   // Alibaba Cloud's own name server
		{feedPHP, "169.254.169.253", 53, "low"}, // and that of AWS
		{feedPHP, "198.51.100.7", 4444, "medium"},
		{feedPHP, "198.51.100.7", 3306, "medium"},
		{"/usr/bin/msmtp", "198.51.100.7", 587, "low"}, // the program it leaves its mail to
		{"/usr/bin/msmtp", "198.51.100.7", 443, "medium"},
		{"/usr/bin/msmtp", "10.0.0.5", 3306, "medium"},
		{"/tmp/msmtp", "198.51.100.7", 587, "medium"},
		{"/usr/bin/curl", "198.51.100.7", 443, "medium"},
		{"/usr/bin/bash", "10.0.0.5", 3306, "medium"},
		{feedPHP, "169.254.169.254", 80, "medium"},
		{feedPHP, "::ffff:169.254.169.254", 80, "medium"},
		{feedPHP, "100.100.100.200", 80, "medium"},
		{feedPHP, "fd00:ec2::254", 80, "medium"},
	} {
		chain := []ProcessEvidence{{PID: 41, Executable: c.exe}, {PID: 40, Executable: feedPHP}}
		if got := a.egressSeverityLocked(chain, []string{"web"}, netip.MustParseAddr(c.address), c.port); got != c.want {
			t.Errorf("%s to %s port %d is %s, want %s", c.exe, c.address, c.port, got, c.want)
		}
	}
	if got := a.egressSeverityLocked(nil, []string{"web"}, netip.MustParseAddr("198.51.100.7"), 443); got != "medium" {
		t.Error("a connection of an unknown program passed as the site's own")
	}
}

func TestOrdinaryConnectionsAreNotADanger(t *testing.T) {
	now := time.Now().UTC()
	a := egressAgent()
	connect := func(alert, exe, address string, port uint16) {
		id := alert + address + exe
		a.state.Events = append(a.state.Events, Event{ID: id, Kind: "web_egress", Path: exe, Destination: address, Port: port, Time: now, AssetIDs: []string{"web"},
			ProcessChain: []ProcessEvidence{{PID: 41, Executable: exe}, {PID: 40, Executable: feedPHP}}})
		for i := range a.state.Alerts {
			if al := &a.state.Alerts[i]; al.ID == alert {
				al.Evidence, al.Count = append(al.Evidence, id, "record of "+id), al.Count+1
			}
		}
	}
	for id, severity := range map[string]string{"plain": "low", "tool": "medium", "keys": "medium", "earlier": "medium", "worn": "medium"} {
		a.state.Alerts = append(a.state.Alerts, Alert{ID: id, Kind: "web_egress", Source: "local", Severity: severity, Time: now, AssetIDs: []string{"web"}})
	}
	connect("plain", feedPHP, "192.168.0.2", 53)
	for _, last := range []string{"1", "2", "3"} {
		connect("plain", feedPHP, "198.51.100."+last, 443)
	}
	connect("tool", "/usr/bin/curl", "198.51.100.9", 443)
	connect("keys", feedPHP, "198.51.100.9", 443)
	connect("keys", feedPHP, "100.100.100.200", 80)
	// Saved by a version that rated every connection the same.
	connect("earlier", feedPHP, "198.51.100.9", 443)
	// One of its two connections is no longer on record and may have been unusual.
	connect("worn", feedPHP, "198.51.100.9", 443)
	for i := range a.state.Alerts {
		if a.state.Alerts[i].ID == "worn" {
			a.state.Alerts[i].Count++
		}
	}

	groups := map[string]InboxGroup{}
	where := map[string]string{}
	for _, g := range a.inboxLocked(now) {
		groups[g.ID] = g
		for _, id := range g.AlertIDs {
			where[id] = g.ID
		}
	}
	for id, want := range map[string]string{"plain": "kind:web_egress", "earlier": "kind:web_egress", "tool": "danger:web_egress", "worn": "danger:web_egress", "keys": "danger:web_egress:metadata"} {
		if where[id] != want {
			t.Errorf("%s is listed under %s, want %s", id, where[id], want)
		}
	}
	if groups["kind:web_egress"].Risk != riskRoutine || groups["danger:web_egress:metadata"].Risk != riskDanger {
		t.Errorf("wrong risk: %+v", groups)
	}
	listed := ""
	for _, item := range groups["kind:web_egress"].Items {
		listed += item.Text + "\n"
	}
	if !strings.Contains(listed, "网站程序主动连接外部：192.168.0.2:53, 198.51.100.1:443, 198.51.100.2:443 等 4 个地址") {
		t.Errorf("the list does not name the addresses:\n%s", listed)
	}
	counts, err := a.inboxCountsContext(context.Background(), now, nil)
	if err != nil || counts["danger"] != 2 || counts["groups"] != 3 {
		t.Errorf("counts %v, %v", counts, err)
	}
}

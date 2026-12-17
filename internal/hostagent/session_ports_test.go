package hostagent

import (
	"strings"
	"testing"
	"time"

	"donghuang/internal/inventory"
)

func serviceAsset(id string, port uint16, scope, exe string) inventory.Asset {
	return inventory.Asset{ID: id, Protocol: "tcp", Port: port, BindScope: scope, Namespace: "host", ObservedType: "unknown",
		Processes: []inventory.Process{{PID: int(port), Executable: exe}}}
}

// The label has to come from the program holding the port, and a port only
// this host can reach is not guessable at all.
func TestServicePortsNameTheProgramAndSkipLocalBinds(t *testing.T) {
	a := &Agent{}
	a.inventory = inventory.Snapshot{Assets: []inventory.Asset{
		serviceAsset("mysql", 3306, "all_interfaces", "/usr/sbin/mysqld"),
		serviceAsset("local-db", 5432, "loopback", "/usr/lib/postgresql/16/bin/postgres"),
		serviceAsset("web", 80, "all_interfaces", "/usr/sbin/nginx"),
		serviceAsset("unknown-svc", 9000, "all_interfaces", "/opt/acme/svc"),
	}}
	ports := a.sessionPortsLocked()
	if info, ok := ports[3306]; !ok || !info.Auth || !strings.Contains(info.Label, "MySQL") || !strings.Contains(info.Label, "3306") {
		t.Fatalf("mysql = %+v, ok=%v", info, ok)
	} else if info.AssetID != "mysql" {
		t.Fatalf("alert would not point at the listener's asset: %q", info.AssetID)
	}
	if _, ok := ports[5432]; ok {
		t.Fatal("a listener bound to loopback was counted as reachable")
	}
	if _, ok := ports[80]; ok {
		t.Fatal("a web listener was counted as a login service")
	}
	info, ok := ports[9000]
	if !ok {
		t.Fatal("unknown listener is not watched at all")
	}
	if info.Auth {
		t.Fatal("an unidentified program was called an authentication service")
	}
	if !strings.Contains(info.Label, "svc") {
		t.Fatalf("unknown program not named as it is: %q", info.Label)
	}
}

// SSH failures already come from sshd's own log with the account name; another
// count from the connection side would report the same attempt twice.
func TestSSHIsNotCountedTwice(t *testing.T) {
	a := &Agent{}
	a.inventory = inventory.Snapshot{Assets: []inventory.Asset{serviceAsset("ssh", 22, "all_interfaces", "/usr/sbin/sshd")}}
	if _, ok := a.sessionPortsLocked()[22]; ok {
		t.Fatal("sshd counted as a connection-rate service")
	}
}

// A person's client opens one connection and keeps it. Twenty reconnects in
// two minutes is a program trying passwords.
func TestRepeatedConnectionsToALoginServiceAreGuessed(t *testing.T) {
	d := NewDetector(DefaultConfig())
	now := time.Now()
	info := serviceInfo{Label: "MySQL/MariaDB（端口 3306）", Auth: true}
	var alert *Alert
	for i := 0; i < sessionGuessFloor; i++ {
		alert = d.SessionGuess(Event{ID: "c" + itoa(i), Time: now, Kind: "network_probe", Source: "203.0.113.9", Port: 3306, Protocol: "TCP"}, now, info)
	}
	if alert == nil {
		t.Fatal("no alert at the floor")
	}
	if alert.Kind != "service_connect" || alert.Severity != "medium" || alert.Source != "203.0.113.9" {
		t.Fatalf("alert = %+v", alert)
	}
	if !strings.Contains(alert.Summary, "3306") || !strings.Contains(alert.Summary, "MySQL") {
		t.Fatalf("summary does not say which service: %q", alert.Summary)
	}
	if !strings.Contains(alert.ActionDetail, "下限") {
		t.Fatalf("detail hides the sampling limit: %q", alert.ActionDetail)
	}
	// The same episode does not repeat the alert on every further connection.
	if next := d.SessionGuess(Event{ID: "c-extra", Time: now, Kind: "network_probe", Source: "203.0.113.9", Port: 3306, Protocol: "TCP"}, now, info); next != nil {
		t.Fatalf("alert repeated inside the cooldown: %+v", next)
	}
}

// Below the floor nothing fires: a client that reconnects a few times is
// ordinary, and a detector that cries at every pool restart gets turned off.
func TestAFewReconnectsAreNotAnAlert(t *testing.T) {
	d := NewDetector(DefaultConfig())
	now := time.Now()
	info := serviceInfo{Label: "Redis（端口 6379）", Auth: true}
	for i := 0; i < sessionGuessFloor-1; i++ {
		if alert := d.SessionGuess(Event{ID: itoa(i), Time: now, Kind: "network_probe", Source: "203.0.113.10", Port: 6379, Protocol: "TCP"}, now, info); alert != nil {
			t.Fatalf("alert after %d connections: %+v", i+1, alert)
		}
	}
}

// The same connections spread across different services are a scan, not a
// guess against one account, and must not add up into this alert.
func TestConnectionsToDifferentPortsDoNotAddUp(t *testing.T) {
	d := NewDetector(DefaultConfig())
	now := time.Now()
	for i := 0; i < sessionGuessFloor; i++ {
		port := uint16(3000 + i)
		info := serviceInfo{Label: "服务（端口 " + itoa(int(port)) + "）", Auth: true}
		if alert := d.SessionGuess(Event{ID: itoa(i), Time: now, Kind: "network_probe", Source: "203.0.113.11", Port: port, Protocol: "TCP"}, now, info); alert != nil {
			t.Fatalf("scan of many ports raised a password-guess alert: %+v", alert)
		}
	}
}

// An unidentified program reconnecting is reported, but the summary must not
// claim it is a login attempt and it must not reach the level that blocks.
func TestUnknownProgramIsNotCalledALoginAttempt(t *testing.T) {
	d := NewDetector(DefaultConfig())
	now := time.Now()
	info := serviceInfo{Label: "svc（端口 9000）", Auth: false}
	var alert *Alert
	for i := 0; i < sessionGuessFloor; i++ {
		if early := d.SessionGuess(Event{ID: itoa(i), Time: now, Kind: "network_probe", Source: "203.0.113.12", Port: 9000, Protocol: "TCP"}, now, info); early != nil {
			t.Fatalf("an unidentified protocol alerted at the login-service floor: %+v", early)
		}
	}
	for i := sessionGuessFloor; i < sessionGuessHigh; i++ {
		alert = d.SessionGuess(Event{ID: itoa(i), Time: now, Kind: "network_probe", Source: "203.0.113.12", Port: 9000, Protocol: "TCP"}, now, info)
	}
	if alert == nil {
		t.Fatal("unknown program reconnecting at the heavy count was not reported at all")
	}
	if strings.Contains(alert.Summary, "反复尝试登录") {
		t.Fatalf("claims a login attempt for an unidentified protocol: %q", alert.Summary)
	}
	if credentialGuess(alert) {
		t.Fatal("an unidentified program reached the automatic-block level")
	}
	if want := "端口 9000"; !strings.Contains(alert.Summary, want) {
		t.Fatalf("summary does not name the port: %q", alert.Summary)
	}
}

// At the heavy level a source that keeps going is stopped on its own, and the
// same alert for an identified service is what the enforce path looks for.
func TestHeavyGuessingIsEligibleForABlock(t *testing.T) {
	d := NewDetector(DefaultConfig())
	now := time.Now()
	info := serviceInfo{Label: "MySQL/MariaDB（端口 3306）", Auth: true}
	var alert *Alert
	for i := 0; i < sessionGuessHigh; i++ {
		alert = d.SessionGuess(Event{ID: itoa(i), Time: now, Kind: "network_probe", Source: "203.0.113.13", SourcePort: uint16(20000 + i), Destination: "192.0.2.1", Port: 3306, Protocol: "TCP"}, now, info)
	}
	if alert == nil || alert.Severity != "high" {
		t.Fatalf("no heavy alert: %+v", alert)
	}
	if !credentialGuess(alert) {
		t.Fatal("heavy guessing is not eligible for the automatic block")
	}
}

// Old connections must fall out of the window; otherwise a long-lived client
// would eventually cross the floor on ordinary reconnects.
func TestSessionCountExpiresWithTheWindow(t *testing.T) {
	d := NewDetector(DefaultConfig())
	start := time.Now()
	info := serviceInfo{Label: "Redis（端口 6379）", Auth: true}
	for i := 0; i < sessionGuessFloor; i++ {
		d.SessionGuess(Event{ID: itoa(i), Time: start, Kind: "network_probe", Source: "203.0.113.14", Port: 6379, Protocol: "TCP"}, start, info)
	}
	later := start.Add(time.Duration(DefaultConfig().WindowSeconds+60) * time.Second)
	if alert := d.SessionGuess(Event{ID: "late", Time: later, Kind: "network_probe", Source: "203.0.113.14", Port: 6379, Protocol: "TCP"}, later, info); alert != nil {
		t.Fatalf("expired connections were still counted: %+v", alert)
	}
}

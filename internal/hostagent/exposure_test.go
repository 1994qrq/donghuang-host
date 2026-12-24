package hostagent

import (
	"context"
	"donghuang/internal/inventory"
	"strings"
	"testing"
	"time"
)

func view(port uint16, scope, program string) listenerView {
	address := "0.0.0.0"
	if scope == "loopback" {
		address = "127.0.0.1"
	}
	return listenerView{Port: port, Protocol: "tcp", Address: address, BindScope: scope, Program: program, AssetID: "a-" + program}
}

func kinds(findings []exposureFinding) []string {
	out := []string{}
	for _, f := range findings {
		out = append(out, f.Event.Kind)
	}
	return out
}

// The case the owner named: something that was only reachable from this host
// is now reachable from outside. No protocol knowledge is involved.
func TestAListenerBecomingReachableIsReportedLoudly(t *testing.T) {
	before := map[string]listenerView{"tcp/6379": view(6379, "loopback", "redis-server")}
	after := map[string]listenerView{"tcp/6379": view(6379, "all_interfaces", "redis-server")}
	found := exposureEvents(before, after, time.Now())
	if len(found) != 1 || found[0].Event.Kind != "exposure_widened" {
		t.Fatalf("want one widening, got %v", kinds(found))
	}
	if found[0].Severity != "high" {
		t.Fatalf("widening to the internet must be high, got %q", found[0].Severity)
	}
	if !strings.Contains(found[0].Event.Summary, "仅本机") || !strings.Contains(found[0].Event.Summary, "所有网卡") {
		t.Fatalf("the change must be stated in words: %q", found[0].Event.Summary)
	}
	if !strings.Contains(found[0].Event.Detail, "127.0.0.1") || !strings.Contains(found[0].Event.Detail, "0.0.0.0") {
		t.Fatalf("the addresses must be shown: %q", found[0].Event.Detail)
	}
}

// A program nobody has ever heard of is still covered, because nothing here
// asks what it is.
func TestAnUnknownProgramIsCoveredTheSameWay(t *testing.T) {
	before := map[string]listenerView{"tcp/9000": view(9000, "loopback", "customerdb")}
	after := map[string]listenerView{"tcp/9000": view(9000, "all_interfaces", "customerdb")}
	found := exposureEvents(before, after, time.Now())
	if len(found) != 1 || found[0].Event.Kind != "exposure_widened" || found[0].Severity != "high" {
		t.Fatalf("an unknown program must be treated identically, got %+v", kinds(found))
	}
}

func TestANewPublicListenerIsReportedButNotJudged(t *testing.T) {
	after := map[string]listenerView{"tcp/8080": view(8080, "all_interfaces", "")}
	found := exposureEvents(map[string]listenerView{}, after, time.Now())
	if len(found) != 1 || found[0].Event.Kind != "exposure_new" || found[0].Severity != "medium" {
		t.Fatalf("got %v", kinds(found))
	}
	if !strings.Contains(found[0].Event.Summary, "进程身份未取得") {
		t.Fatalf("an unidentified listener must say so: %q", found[0].Event.Summary)
	}
}

func TestANewLoopbackListenerIsNotAnExposure(t *testing.T) {
	after := map[string]listenerView{"tcp/5432": view(5432, "loopback", "postgres")}
	if found := exposureEvents(nil, after, time.Now()); len(found) != 0 {
		t.Fatalf("a loopback-only listener is not reachable: %v", kinds(found))
	}
}

func TestNarrowingIsRecordedWithoutAnAlert(t *testing.T) {
	before := map[string]listenerView{"tcp/22": view(22, "all_interfaces", "sshd")}
	after := map[string]listenerView{"tcp/22": view(22, "loopback", "sshd")}
	found := exposureEvents(before, after, time.Now())
	if len(found) != 1 || found[0].Event.Kind != "exposure_narrowed" {
		t.Fatalf("got %v", kinds(found))
	}
	if found[0].Severity != "" {
		t.Fatalf("narrowing must not alert, got severity %q", found[0].Severity)
	}
}

func TestAPortChangingHandsIsReported(t *testing.T) {
	before := map[string]listenerView{"tcp/80": view(80, "all_interfaces", "nginx")}
	after := map[string]listenerView{"tcp/80": view(80, "all_interfaces", "miner")}
	found := exposureEvents(before, after, time.Now())
	if len(found) != 1 || found[0].Event.Kind != "exposure_program_changed" || found[0].Severity != "medium" {
		t.Fatalf("got %v", kinds(found))
	}
}

// A scope we could not read must not be assumed safe.
func TestAnUnknownScopeCountsAsReachable(t *testing.T) {
	if reachableFromOff("") != true {
		t.Fatal("an unread bind scope must not be treated as loopback-only")
	}
	after := map[string]listenerView{"tcp/7000": view(7000, "", "mystery")}
	if found := exposureEvents(map[string]listenerView{}, after, time.Now()); len(found) != 1 {
		t.Fatalf("want it reported, got %v", kinds(found))
	}
}

func TestNoChangeProducesNothing(t *testing.T) {
	set := map[string]listenerView{"tcp/80": view(80, "all_interfaces", "nginx"), "tcp/22": view(22, "all_interfaces", "sshd")}
	if found := exposureEvents(set, set, time.Now()); len(found) != 0 {
		t.Fatalf("an unchanged host must stay quiet, got %v", kinds(found))
	}
}

func exposureSnapshot(at time.Time, assets ...inventory.Asset) inventory.Snapshot {
	return inventory.Snapshot{CollectedAt: at, Assets: assets}
}

func listening(port uint16, scope, address, executable string) inventory.Asset {
	asset := inventory.Asset{ID: "asset-" + address + "-" + itoa(int(port)), Protocol: "tcp", Port: port, Address: address, BindScope: scope}
	if executable != "" {
		asset.Processes = []inventory.Process{{Executable: executable}}
	}
	return asset
}

func exposureAlerts(a *Agent) (out []Alert) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, alert := range a.state.Alerts {
		if strings.HasPrefix(alert.Kind, "exposure_") {
			out = append(out, alert)
		}
	}
	return out
}

func exposureTestAgent(t *testing.T) *Agent {
	t.Helper()
	a, _ := newConfiguredAgent(t)
	return a
}

// Every change is evidence of its own. They used to share an empty id, so the
// store took each one after the first for a repeat and dropped it.
func TestEveryExposureChangeIsKept(t *testing.T) {
	a, at := exposureTestAgent(t), time.Now()
	sshd := listening(22, "all_interfaces", "0.0.0.0", "/usr/sbin/sshd")
	a.CheckExposure(context.Background(), exposureSnapshot(at, sshd, listening(6379, "loopback", "127.0.0.1", "/usr/bin/redis-server")))
	a.CheckExposure(context.Background(), exposureSnapshot(at.Add(time.Minute), sshd, listening(6379, "loopback", "127.0.0.1", "/usr/bin/redis-server"), listening(8080, "all_interfaces", "0.0.0.0", "/opt/web")))
	a.CheckExposure(context.Background(), exposureSnapshot(at.Add(2*time.Minute), sshd, listening(6379, "all_interfaces", "0.0.0.0", "/usr/bin/redis-server"), listening(8080, "all_interfaces", "0.0.0.0", "/opt/web"), listening(9000, "all_interfaces", "0.0.0.0", "/opt/other")))
	alerts := exposureAlerts(a)
	ids := map[string]bool{}
	for _, alert := range alerts {
		if alert.ID == "-alert" || len(alert.Evidence) == 0 || alert.Evidence[0] == "" {
			t.Fatalf("an alert must name its evidence: %+v", alert)
		}
		ids[alert.ID] = true
	}
	if len(alerts) != 3 || len(ids) != 3 {
		t.Fatalf("want three separate alerts, got %d with %d ids", len(alerts), len(ids))
	}
}

// Not being able to read who holds a port says nothing about who holds it.
func TestAnUnreadProgramIsNotAChangeOfHands(t *testing.T) {
	a, at := exposureTestAgent(t), time.Now()
	step := func(minute int, executable string) {
		a.CheckExposure(context.Background(), exposureSnapshot(at.Add(time.Duration(minute)*time.Minute), listening(80, "all_interfaces", "0.0.0.0", executable)))
	}
	step(0, "/usr/sbin/nginx")
	step(1, "")
	step(2, "")
	step(3, "/usr/sbin/nginx")
	if alerts := exposureAlerts(a); len(alerts) != 0 {
		t.Fatalf("the program was only unreadable: %+v", alerts)
	}
	step(4, "")
	step(5, "/tmp/miner")
	if alerts := exposureAlerts(a); len(alerts) != 1 || !strings.Contains(alerts[0].Summary, "nginx → miner") {
		t.Fatalf("a real change must survive an unreadable moment: %+v", alerts)
	}
}

func TestAProgramReadLaterIsRecordedNotAlerted(t *testing.T) {
	before := map[string]listenerView{"tcp/36425": view(36425, "all_interfaces", "")}
	after := map[string]listenerView{"tcp/36425": view(36425, "all_interfaces", "python3.7")}
	found := exposureEvents(before, after, time.Now())
	if len(found) != 1 || found[0].Event.Kind != "exposure_identified" || found[0].Severity != "" {
		t.Fatalf("got %+v", found)
	}
}

// A restart that happens while the inventory runs hides the port once.
func TestARestartedServiceIsNotANewListener(t *testing.T) {
	a, at := exposureTestAgent(t), time.Now()
	nginx := listening(80, "all_interfaces", "0.0.0.0", "/usr/sbin/nginx")
	a.CheckExposure(context.Background(), exposureSnapshot(at, nginx))
	a.CheckExposure(context.Background(), exposureSnapshot(at.Add(time.Minute)))
	a.CheckExposure(context.Background(), exposureSnapshot(at.Add(2*time.Minute)))
	a.CheckExposure(context.Background(), exposureSnapshot(at.Add(3*time.Minute), nginx))
	if alerts := exposureAlerts(a); len(alerts) != 0 {
		t.Fatalf("the same service came back: %+v", alerts)
	}
	a.CheckExposure(context.Background(), exposureSnapshot(at.Add(4*time.Minute)))
	a.CheckExposure(context.Background(), exposureSnapshot(at.Add(5*time.Minute), listening(80, "all_interfaces", "0.0.0.0", "/tmp/miner")))
	if alerts := exposureAlerts(a); len(alerts) != 1 || alerts[0].Kind != "exposure_program_changed" {
		t.Fatalf("another program took the port while it was closed: %+v", alerts)
	}
	a.CheckExposure(context.Background(), exposureSnapshot(at.Add(6*time.Minute)))
	a.CheckExposure(context.Background(), exposureSnapshot(at.Add(closedListenerMemory+time.Hour), nginx))
	if alerts := exposureAlerts(a); len(alerts) != 2 || alerts[1].Kind != "exposure_new" {
		t.Fatalf("a port closed for longer than the memory is new again: %+v", alerts)
	}
}

// A service that is switched off for the night is itself in the morning. A port
// that was free for that long and is held by something else, or by something that
// could not be read, is a new one.
func TestAPortFreeForHoursIsRememberedForItsProgramOnly(t *testing.T) {
	python := listening(8000, "all_interfaces", "0.0.0.0", "/usr/bin/python3")
	for exe, want := range map[string]int{"/usr/bin/python3": 0, "/usr/bin/python3 (deleted)": 0, "/tmp/python3": 1, "": 1} {
		a, at := exposureTestAgent(t), time.Now()
		a.CheckExposure(context.Background(), exposureSnapshot(at, python))
		for hour := range 9 {
			a.CheckExposure(context.Background(), exposureSnapshot(at.Add(time.Duration(hour)*time.Hour+time.Minute)))
		}
		a.CheckExposure(context.Background(), exposureSnapshot(at.Add(9*time.Hour), listening(8000, "all_interfaces", "0.0.0.0", exe)))
		if alerts := exposureAlerts(a); len(alerts) != want || want == 1 && alerts[0].Kind != "exposure_new" {
			t.Errorf("%q: %+v", exe, alerts)
		}
	}
}

func TestTheWidestBindOfAPortCounts(t *testing.T) {
	wide, local := listening(3306, "all_interfaces", "0.0.0.0", "/usr/sbin/mysqld"), listening(3306, "loopback", "127.0.0.1", "/usr/sbin/mysqld")
	for _, assets := range [][]inventory.Asset{{wide, local}, {local, wide}} {
		if got := listenerViews(exposureSnapshot(time.Now(), assets...))["tcp/3306"].BindScope; got != "all_interfaces" {
			t.Fatalf("a reachable bind was hidden by a local one: %s", got)
		}
	}
}

func TestBindingToOneAddressIsNarrower(t *testing.T) {
	all, one := view(3306, "all_interfaces", "mysqld"), view(3306, "specific_address", "mysqld")
	if found := exposureEvents(map[string]listenerView{"tcp/3306": all}, map[string]listenerView{"tcp/3306": one}, time.Now()); len(found) != 1 || found[0].Event.Kind != "exposure_narrowed" {
		t.Fatalf("got %v", kinds(found))
	}
	if found := exposureEvents(map[string]listenerView{"tcp/3306": one}, map[string]listenerView{"tcp/3306": all}, time.Now()); len(found) != 1 || found[0].Event.Kind != "exposure_widened" {
		t.Fatalf("got %v", kinds(found))
	}
}

// A change that could not be written has not been reported yet.
func TestAnUnwrittenExposureIsFoundAgain(t *testing.T) {
	a, at := exposureTestAgent(t), time.Now()
	nginx := listening(80, "all_interfaces", "0.0.0.0", "/usr/sbin/nginx")
	redis := listening(6379, "all_interfaces", "0.0.0.0", "/usr/bin/redis-server")
	a.CheckExposure(context.Background(), exposureSnapshot(at, nginx))
	storage := func(ok bool) { a.mu.Lock(); a.status.StorageOK = ok; a.mu.Unlock() }
	storage(false)
	a.CheckExposure(context.Background(), exposureSnapshot(at.Add(time.Minute), nginx, redis))
	if status := a.exposureStatusLocked(); status["exposed"] != 2 {
		t.Fatalf("the console must still show the open port: %+v", status)
	}
	storage(true)
	a.CheckExposure(context.Background(), exposureSnapshot(at.Add(2*time.Minute), nginx, redis))
	if alerts := exposureAlerts(a); len(alerts) != 1 || alerts[0].Kind != "exposure_new" {
		t.Fatalf("got %+v", alerts)
	}
	a.CheckExposure(context.Background(), exposureSnapshot(at.Add(3*time.Minute), nginx, redis))
	if alerts := exposureAlerts(a); len(alerts) != 1 {
		t.Fatalf("reported once is enough: %+v", alerts)
	}
}

// The store must not depend on every caller remembering to name its event.
func TestEventsWithoutAnIDAreNotRepeatsOfEachOther(t *testing.T) {
	a, at := exposureTestAgent(t), time.Now()
	first := Event{Time: at, Category: "network", Kind: "exposure_new", Port: 80, AssetIDs: []string{"web"}, Summary: "one"}
	second := Event{Time: at.Add(time.Second), Category: "network", Kind: "exposure_new", Port: 6379, AssetIDs: []string{"cache"}, Summary: "two"}
	for _, ev := range []Event{first, second, second} {
		if err := a.RecordHostObservation(context.Background(), ev, "medium"); err != nil {
			t.Fatal(err)
		}
	}
	if alerts := exposureAlerts(a); len(alerts) != 2 || alerts[0].Count != 1 || alerts[1].Count != 1 {
		t.Fatalf("got %+v", alerts)
	}
}

// ":::3306" is not an address anybody can read back.
func TestAnIPv6ListenerIsWrittenAsAnAddress(t *testing.T) {
	now := time.Now().UTC()
	got := exposureEvents(nil, map[string]listenerView{"tcp/3306": {Port: 3306, Protocol: "tcp", Address: "::", BindScope: "all_interfaces", Program: "mysqld"}}, now)
	if len(got) != 1 || got[0].Event.Summary != "mysqld 新出现对外监听：[::]:3306" {
		t.Fatalf("got %+v", got)
	}
}

package hostagent

import (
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

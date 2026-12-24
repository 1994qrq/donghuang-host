package hostagent

import (
	"testing"
	"time"
)

func sshChain(leaf ...ProcessEvidence) []ProcessEvidence {
	return append(leaf,
		ProcessEvidence{PID: 30, UID: "1000", Executable: "/usr/bin/bash"},
		ProcessEvidence{PID: 20, UID: "1000", Executable: "/usr/sbin/sshd"},
		ProcessEvidence{PID: 10, UID: "0", Executable: "/usr/sbin/sshd"})
}

func TestSessionActorFindsTheLoginAccount(t *testing.T) {
	uid, sudo, ok := sessionActor(sshChain(ProcessEvidence{UID: "1000", Executable: "/tmp/go-build1/b001/x.test"}, ProcessEvidence{UID: "1000", Executable: "/usr/local/go/bin/go"}))
	if !ok || uid != "1000" || sudo {
		t.Fatal("go test under SSH must name the login account", uid, sudo, ok)
	}
	uid, sudo, ok = sessionActor(sshChain(ProcessEvidence{UID: "0", Executable: "/usr/bin/python3"}, ProcessEvidence{UID: "0", Executable: "/usr/bin/sudo"}))
	if !ok || uid != "1000" || !sudo {
		t.Fatal("sudo under SSH must keep the login account and flag sudo", uid, sudo, ok)
	}
	if _, _, ok := sessionActor([]ProcessEvidence{{UID: "996", Executable: "/usr/bin/dash"}, {UID: "996", Executable: "/usr/bin/node"}}); ok {
		t.Fatal("a web service chain has no login account")
	}
}

func TestGoBuildOutputIsNarrow(t *testing.T) {
	for _, p := range []string{"/tmp/go-build2934267089/b320/defense.test", "/tmp/go-build1/b001/exe/main", "/tmp/go-build1/b001/x.test (deleted)"} {
		if !goBuildOutput(p) {
			t.Fatal("expected Go build output", p)
		}
	}
	for _, p := range []string{"/tmp/go-build1/evil", "/tmp/x/go-build1/b1/a", "/tmp/go-build1/b1/../../payload", "/var/tmp/go-build1/b1/a"} {
		if goBuildOutput(p) {
			t.Fatal("must not treat as Go build output", p)
		}
	}
	if goBuildDir("/tmp/go-build77/b3/a.test") != "/tmp/go-build77" {
		t.Fatal("build dir")
	}
}

func TestInboxTurnsNoiseIntoAFewPlainMatters(t *testing.T) {
	now := time.Now().UTC()
	old := now.Add(-9 * 24 * time.Hour)
	recent := now.Add(-2 * time.Hour)
	ev := func(id, kind, p string, chain []ProcessEvidence) Event {
		return Event{ID: id, Kind: kind, Path: p, Time: recent, ProcessChain: chain}
	}
	build := sshChain(ProcessEvidence{UID: "1000", Executable: "/tmp/go-build9/b320/defense.test"}, ProcessEvidence{UID: "1000", Executable: "/usr/local/go/bin/go"})
	deploy := sshChain(ProcessEvidence{UID: "0", Executable: "/usr/bin/python3"}, ProcessEvidence{UID: "0", Executable: "/usr/bin/sudo"})
	state := State{Reviews: map[string]AlertReview{"closed": {Status: "resolved"}}}
	state.Events = []Event{
		ev("e-build", "suspicious_process", "/tmp/go-build9/b320/defense.test", build),
		ev("e-poll", "suspicious_process", "/tmp/go-build9/b331/hostagent.test (deleted)", nil),
		ev("e-unit-self", "persistence_new", "/etc/systemd/system/soak.service", deploy),
		ev("e-unit", "persistence_new", "/etc/systemd/system/donghuang-lab-vuln.service", nil),
		ev("e-keys", "persistence_changed", "/home/devuser/.ssh/authorized_keys", nil),
		ev("e-probe", "web_probe", "/.env", nil),
		ev("e-shell", "web_shell", "/usr/bin/dash", []ProcessEvidence{{UID: "996", Executable: "/usr/bin/dash"}, {UID: "996", Executable: "/usr/bin/node"}}),
		ev("e-tmp", "suspicious_process", "/tmp/.x/miner", []ProcessEvidence{{UID: "33", Executable: "/tmp/.x/miner"}}),
	}
	alert := func(id, kind, source, severity string, at time.Time, evidence ...string) Alert {
		return Alert{ID: id, Kind: kind, Source: source, Severity: severity, Time: at, Evidence: evidence, Count: 1}
	}
	state.Alerts = []Alert{
		alert("a-build", "suspicious_process", "local", "high", recent, "e-build"),
		alert("a-poll", "suspicious_process", "", "high", recent, "e-poll"),
		alert("a-unit-self", "persistence_new", "", "high", recent, "e-unit-self"),
		alert("a-unit", "persistence_new", "", "high", recent, "e-unit"),
		alert("a-keys", "persistence_changed", "", "high", recent, "e-keys"),
		alert("a-probe", "web_probe", "192.168.188.1", "high", recent, "e-probe"),
		alert("a-shell", "web_shell", "local", "high", recent, "e-shell"),
		alert("a-tmp", "suspicious_process", "local", "high", recent, "e-tmp"),
		alert("a-test", "ssh_bruteforce", "192.0.2.2", "high", old, "gone"),
		alert("a-test6", "web_probe", "2001:db8::5", "high", recent),
		alert("a-stale", "web_egress", "local", "medium", old, "gone"),
		alert("a-maint", "maintenance_change", "local", "info", recent),
		alert("closed", "web_probe", "203.0.113.9", "high", recent),
	}
	a := &Agent{state: state}
	groups := a.inboxLocked(now)
	byID := map[string]InboxGroup{}
	seen := map[string]int{}
	for _, g := range groups {
		byID[g.ID] = g
		for _, id := range g.AlertIDs {
			seen[id]++
		}
	}
	for _, al := range state.Alerts {
		want := 1
		if al.ID == "a-maint" || al.ID == "closed" {
			want = 0
		}
		if seen[al.ID] != want {
			t.Fatalf("alert %s appears %d times, want %d", al.ID, seen[al.ID], want)
		}
	}
	expect := map[string][]string{
		"self:UID 1000":             {"a-build", "a-poll", "a-unit-self"},
		"test":                      {"a-test", "a-test6"},
		"stale":                     {"a-stale"},
		"persistence":               {"a-unit"},
		"ssh_keys":                  {"a-keys"},
		"source:192.168.188.1":      {"a-probe"},
		"danger:web_shell":          {"a-shell"},
		"danger:suspicious_process": {"a-tmp"},
	}
	if len(groups) != len(expect) {
		t.Fatalf("got %d groups, want %d: %+v", len(groups), len(expect), byID)
	}
	for id, members := range expect {
		g, ok := byID[id]
		if !ok || len(g.AlertIDs) != len(members) {
			t.Fatalf("group %s = %+v", id, g.AlertIDs)
		}
		for _, m := range members {
			if !stringIn(g.AlertIDs, m) {
				t.Fatalf("group %s misses %s", id, m)
			}
		}
	}
	if groups[0].Risk != riskDanger || groups[len(groups)-1].Risk != riskStale {
		t.Fatal("danger first, stale last", groups[0].ID, groups[len(groups)-1].ID)
	}
	if !byID["source:192.168.188.1"].Block || byID["test"].Block {
		t.Fatal("only a real external source offers blocking")
	}
	counts := inboxCounts(groups)
	if counts["needs_you"] != 5 || counts["danger"] != 3 || counts["groups"] != 8 {
		t.Fatal("counts", counts)
	}
}

func TestInboxNeverRoutesConfirmedCompromiseToRoutine(t *testing.T) {
	now := time.Now().UTC()
	state := State{Reviews: map[string]AlertReview{}}
	state.Alerts = []Alert{{ID: "c", Kind: "web_probe", Source: "192.0.2.7", Severity: "high", Time: now.Add(-10 * 24 * time.Hour), Compromise: "confirmed"}}
	groups := (&Agent{state: state}).inboxLocked(now)
	if len(groups) != 1 || groups[0].Risk != riskDanger {
		t.Fatal("a confirmed compromise must stay a danger matter", groups)
	}
}

func TestAMatterOpensOnItsLatestSeriousAlert(t *testing.T) {
	now := time.Now().UTC()
	at := func(id, severity string, ago time.Duration) Alert {
		return Alert{ID: id, Kind: "web_script_write", Severity: severity, Time: now.Add(-ago)}
	}
	state := State{Reviews: map[string]AlertReview{}}
	state.Alerts = []Alert{at("old", "high", 4*time.Hour), at("latest", "high", time.Minute), at("between", "high", time.Hour), at("minor", "medium", 0)}
	groups := (&Agent{state: state}).inboxLocked(now)
	if len(groups) != 1 || groups[0].Lead != "latest" || groups[0].Severity != "high" {
		t.Fatalf("the row gives the time of the latest alert and must open on it: %+v", groups)
	}
}

func TestInboxProbeOfVulnerableServiceStaysWithItsSource(t *testing.T) {
	now := time.Now().UTC()
	state := State{Reviews: map[string]AlertReview{}}
	state.Alerts = []Alert{
		{ID: "v", Kind: "web_probe", Source: "203.0.113.50", Severity: "high", Time: now, RiskEvidence: []RiskEvidence{{}}},
		{ID: "w", Kind: "web_probe", Source: "240.0.0.142", Severity: "high", Time: now, RiskEvidence: []RiskEvidence{{}}},
	}
	groups := (&Agent{state: state}).inboxLocked(now)
	if len(groups) != 2 || groups[0].ID != "source:240.0.0.142" || groups[0].Risk != riskAttention || !groups[0].Block || groups[1].ID != "test" {
		t.Fatalf("vulnerability correlation is not compromise; test ranges stay test: %+v", groups)
	}
}

func TestBuildOperationRequiresTrustedToolchainAndLogin(t *testing.T) {
	leaf := ProcessEvidence{UID: "1000", Executable: "/tmp/go-build1/b001/x.test"}
	if buildOperation(t.TempDir(), sshChain(leaf, ProcessEvidence{UID: "1000", Executable: "/home/devuser/go"})) != "" {
		t.Fatal("an untrusted toolchain path must not classify as maintenance")
	}
	if buildOperation(t.TempDir(), []ProcessEvidence{leaf, {UID: "33", Executable: "/usr/local/go/bin/go"}}) != "" {
		t.Fatal("without an SSH login the build is not attributable")
	}
}

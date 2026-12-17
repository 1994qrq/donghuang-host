package hostagent

import (
	"context"
	"donghuang/internal/inventory"
	"fmt"
	"testing"
	"time"
)

func TestRelayBurstFromKernelLogToReceipt(t *testing.T) {
	for _, tc := range []struct {
		name, source    string
		distinct, block bool
	}{
		{"remote burst", "203.0.113.91", true, true},
		{"admin protected", "198.51.100.1", true, false},
		{"retransmissions", "203.0.113.91", false, false},
		{"private relay", "10.0.0.10", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, runner := enforcingAgent(t)
			now := time.Now().UTC()
			identity := inventory.ListenerIdentity{Program: "frps", Service: "frp 服务端", Application: "RDP", ApplicationBasis: "local_protocol_handshake", ApplicationObservedAt: now}
			a.inventory = inventory.Snapshot{CollectedAt: now, Assets: []inventory.Asset{{ID: "frp-listener", Namespace: "host", Protocol: "tcp", Address: "0.0.0.0", Port: 49180, BindScope: "all_interfaces", ListenerEvidence: &identity}}}
			ports := a.sessionPortsLocked()
			a.webSessionPorts.Store(&ports)
			for i := 0; i < 35; i++ {
				sp := 41000
				if tc.distinct {
					sp += i
				}
				at := now.Add(time.Duration(i) * time.Second)
				line := journalLine(i+1, at, fmt.Sprintf("DH-PROBE IN=eth0 OUT= SRC=%s DST=10.0.0.2 PROTO=TCP SPT=%d DPT=49180 SYN", tc.source, sp), map[string]string{"_TRANSPORT": "kernel"})
				if err := a.Process(context.Background(), line, at); err != nil {
					t.Fatal(err)
				}
			}
			if got := automaticTestWrites(runner, tc.source); (got == 1) != tc.block {
				t.Fatalf("writes=%d want block=%v", got, tc.block)
			}
			if tc.block {
				if len(a.state.Actions) != 1 || a.state.Actions[0].Origin != "automatic" || a.state.Actions[0].Status != "applied" {
					t.Fatal(a.state.Actions)
				}
				items := a.hostChanges(now.Add(time.Minute), "rule")
				if len(items) != 1 {
					t.Fatal("duplicate rule history", items)
				}
				if a.state.Events[len(a.state.Events)-1].SourcePort == 0 {
					t.Fatal("source port not preserved")
				}
			}
		})
	}
}

func TestAutomaticFollowupDoesNotRewriteDetection(t *testing.T) {
	now := time.Now()
	original := Alert{ID: "probe", Kind: "web_probe", Source: "203.0.113.10", Time: now, Action: "observe"}
	trigger := Alert{ID: "recon", Kind: "web_recon", Source: original.Source, Time: now.Add(time.Second), Action: "blocked", Expires: now.Add(time.Hour)}
	a := &Agent{state: State{Alerts: []Alert{original, trigger}}}
	if n := len(a.automaticFollowupsLocked(original)); n != 1 {
		t.Fatal(n)
	}
	recordAutomaticBlock(&a.state, trigger, now.Add(2*time.Second))
	if n := len(a.automaticFollowupsLocked(original)); n != 1 {
		t.Fatal("duplicated outcome", n)
	}
	if a.state.Alerts[0].Action != "observe" {
		t.Fatal("history rewritten")
	}
	old := original
	old.Time = now.Add(-2 * time.Hour)
	old.ID = "old"
	if n := len(a.automaticFollowupsLocked(old)); n != 0 {
		t.Fatal("unrelated past linked", n)
	}
}

func TestRemoteManagementBurstDeduplicatesRetransmits(t *testing.T) {
	d := NewDetector(DefaultConfig())
	now := time.Now()
	info := serviceInfo{Label: "FRP → RDP", Auth: true, Relay: true, RemoteManagement: true}
	for i := 0; i < 100; i++ {
		ev := Event{ID: itoa(i), Kind: "network_probe", Source: "203.0.113.80", SourcePort: 40000, Destination: "192.0.2.1", Port: 49180, Protocol: "TCP", Time: now}
		if a := d.SessionGuess(ev, now, info); a != nil {
			t.Fatal("retransmits raised alert", a)
		}
	}
	var heavy *Alert
	for i := 1; i < 30; i++ {
		ev := Event{ID: "new" + itoa(i), Kind: "network_probe", Source: "203.0.113.80", SourcePort: uint16(40000 + i), Destination: "192.0.2.1", Port: 49180, Protocol: "TCP", Time: now.Add(time.Duration(i) * time.Second)}
		if a := d.SessionGuess(ev, ev.Time, info); a != nil && a.Severity == "high" {
			heavy = a
		}
	}
	if heavy == nil || heavy.Pattern != "remote_management_burst" || !credentialGuess(heavy) {
		t.Fatal("verified relay not actionable", heavy)
	}
}

func TestMissingConnectionTupleNeverAuthorizesBurstBlock(t *testing.T) {
	d := NewDetector(DefaultConfig())
	now := time.Now()
	info := serviceInfo{Label: "RDP", Auth: true, RemoteManagement: true}
	for i := 0; i < 100; i++ {
		a := d.SessionGuess(Event{ID: itoa(i), Kind: "network_probe", Source: "203.0.113.80", Port: 49180, Protocol: "TCP", Time: now}, now, info)
		if a != nil && credentialGuess(a) {
			t.Fatal("raw samples authorize block", a)
		}
	}
}

func TestProcessDedupRequiresBootAndStartIdentity(t *testing.T) {
	p := processObservation{PID: 12, Exe: "/usr/lib/systemd/systemd (deleted)", Facts: &ProcessFacts{BootID: "boot-a", StartTicks: "123"}}
	e := Event{Kind: "suspicious_process", PID: p.PID, Path: p.Exe, Process: &ProcessFacts{BootID: "boot-a", StartTicks: "123"}}
	if !processPreviouslyRecorded([]Event{e}, p) {
		t.Fatal("same process duplicated")
	}
	p.Facts.BootID = "boot-b"
	if processPreviouslyRecorded([]Event{e}, p) {
		t.Fatal("different boot hidden")
	}
	p.Facts.BootID = "boot-a"
	p.Facts.StartTicks = "456"
	if processPreviouslyRecorded([]Event{e}, p) {
		t.Fatal("recycled PID hidden")
	}
}

func TestCurrentProtocolEnrichesButDoesNotRewriteOldAlert(t *testing.T) {
	now := time.Now()
	old := inventory.ListenerIdentity{Program: "frps", Application: "unverified"}
	live := inventory.ListenerIdentity{Program: "frps", Application: "RDP", ApplicationBasis: "local_protocol_handshake", ApplicationObservedAt: now}
	a := &Agent{inventory: inventory.Snapshot{CollectedAt: now, Assets: []inventory.Asset{{ID: "socket-a", ListenerEvidence: &live}}}}
	al := Alert{AssetContext: []AssetContext{{ID: "socket-a", Listener: &old, ListenerBasisTime: now.Add(-time.Hour)}}}
	out := a.correlatedAssetsLocked(al)
	if len(out) != 1 || out[0].Listener.Application != "unverified" || out[0].CurrentListener == nil || out[0].CurrentListener.Application != "RDP" {
		t.Fatal(out)
	}
	if al.AssetContext[0].CurrentListener != nil || old.Application != "unverified" {
		t.Fatal("historical observation mutated")
	}
	a.inventory.Assets[0].ID = "socket-b"
	if a.correlatedAssetsLocked(al)[0].CurrentListener != nil {
		t.Fatal("new socket borrowed old attribution")
	}
}

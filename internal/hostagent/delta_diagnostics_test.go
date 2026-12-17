package hostagent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"
)

// Synthetic identities only. Counts and byte scales are from two distinct
// host snapshots; this exercises the real encoder and restart proof.
func TestJournalDeltaMeasuredSubtableSizes(t *testing.T) {
	at := time.Date(2026, 12, 3, 7, 32, 22, 123456000, time.UTC)
	s := State{Version: 1}
	s.Sensors.Audit = map[string]AuditRecord{}
	s.Sensors.Clients = map[string]ClientObservation{}
	s.Sensors.Recon = map[string]reconObservation{}
	s.Sensors.PortSweeps = map[string]sweepObservation{}
	for i := 0; i < 19; i++ {
		id := fmt.Sprintf("%032x", i+10)
		pr := ProcessEvidence{PID: 120 + i, PPID: 1, UID: "33", Executable: "/usr/bin/worker", Unit: "service-fixture.service", StartTicks: "167178"}
		s.Sensors.Audit[id] = AuditRecord{BootID: "00112233445566778899aabbccddeeff", Updated: at, Time: at, Key: "donghuang_service_exec", Type: "exec", PID: pr.PID, PPID: 1, UID: "33", Exe: pr.Executable, CWD: "/srv/fixture", Success: true, Chain: []ProcessEvidence{pr, {PID: 1, PPID: 0, Executable: "/usr/lib/systemd/systemd"}}, Paths: []string{"/srv/fixture/file"}}
	}
	for i := 0; i < 28; i++ {
		id := fmt.Sprintf("192.0.2.%d", i+1)
		s.Sensors.Clients[id] = ClientObservation{Source: id, Port: 443, AssetIDs: []string{"fixture"}, LastSeen: at, Window: at, Requests: 20, Errors: 1, LastStatus: 200}
		s.Sensors.Recon[id] = reconObservation{Source: id, Window: at, FirstSeen: at, LastSeen: at, Requests: 20, Errors: 1, AssetIDs: []string{"fixture"}, CardinalityVersion: 1}
	}
	for i := 0; i < 1527; i++ {
		id := fmt.Sprintf("fixture-%04d", i)
		v := sweepObservation{FirstSeen: at, LastSeen: at}
		v.add(uint16(100 + i%128))
		s.Sensors.PortSweeps[id] = v
	}
	for _, test := range []struct {
		name     string
		oversize bool
	}{{"audit", false}, {"recon", false}, {"clients", false}, {"three_together", false}, {"port_sweeps", false}} {
		t.Run(test.name, func(t *testing.T) {
			b, err := stateJSON(s)
			if err != nil {
				t.Fatal(err)
			}
			var n State
			if err = json.Unmarshal(b, &n); err != nil {
				t.Fatal(err)
			}
			n.Cursor = "fixture-cursor"
			n.Events = append(n.Events, Event{ID: "event-fixture", Kind: "ssh_failure", Time: at})
			n.EventSequence++
			if test.name == "audit" || test.name == "three_together" {
				id := fmt.Sprintf("%032x", 10)
				v := n.Sensors.Audit[id]
				v.Complete = true
				n.Sensors.Audit[id] = v
			}
			if test.name == "recon" || test.name == "three_together" {
				v := n.Sensors.Recon["192.0.2.1"]
				v.Requests++
				n.Sensors.Recon["192.0.2.1"] = v
			}
			if test.name == "clients" || test.name == "three_together" {
				v := n.Sensors.Clients["192.0.2.1"]
				v.Requests++
				n.Sensors.Clients["192.0.2.1"] = v
			}
			if test.name == "port_sweeps" {
				v := n.Sensors.PortSweeps["fixture-0000"]
				v.add(998)
				n.Sensors.PortSweeps["fixture-0000"] = v
			}
			r, reason, err := makeStateDelta(s, n)
			if err != nil || reason != deltaNone {
				t.Fatalf("admission=%v error=%v", reason, err)
			}
			r.Kind = "delta"
			r.Base = stateJSONSHA(b)
			r.Version = stateDeltaVersion(r)
			r.Sequence = 1
			wire, err := sealStateDelta(r)
			if errors.Is(err, errStateDeltaLineLimit) != test.oversize || err != nil && !test.oversize {
				t.Fatalf("unexpected admission: %v", err)
			}
			r.SHA = stateJSONSHA(nil)
			unbounded, _ := json.Marshal(r)
			t.Logf("wire_bytes=%d cap=%d admitted=%t", len(unbounded)+1, maxStateDeltaLine, err == nil)
			if !test.oversize {
				decoded, e := decodeStateDelta(wire[:len(wire)-1])
				if e != nil {
					t.Fatal(e)
				}
				if _, e = applyStateDelta(s, decoded); e != nil {
					t.Fatal(e)
				}
			}
		})
	}
}

// The cursor can be durably in the middle of one multi-record audit event.
// A new Agent only receives the suffix of this event from --after-cursor.
func TestJournalDeltaRestartNeedsPartialAuditAssembly(t *testing.T) {
	a, now := deltaTestAgent(t)
	if err := a.InitSensors(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	boot := "abababababababababababababababab"
	a.sensorBootID = boot
	row := func(i int, kind string, fs map[string]string) []byte {
		m := map[string]string{"_TRANSPORT": "audit", "_AUDIT_TYPE_NAME": kind, "_AUDIT_ID": "987123", "_BOOT_ID": boot}
		for k, v := range fs {
			m[k] = v
		}
		return journalLine(i, now, "", m)
	}
	if err := a.Process(context.Background(), row(1, "PATH", map[string]string{"_AUDIT_FIELD_NAME": "fixture-note.conf"}), now); err != nil {
		t.Fatal(err)
	}
	if err := a.FlushCursor(now, true); err != nil {
		t.Fatal(err)
	}
	b, err := New(a.config, filepath.Dir(a.path), false)
	if err != nil {
		t.Fatal(err)
	}
	cleanupTestReadModels(t, b)
	b.sensorBootID = boot
	if b.Cursor() != "cursor-1" || len(b.state.Sensors.Audit) != 1 {
		t.Fatal("prefix and committed cursor were not restored")
	}
	suffix := [][]byte{row(2, "CWD", map[string]string{"_AUDIT_FIELD_CWD": "/etc"}), row(3, "SYSCALL", map[string]string{"_AUDIT_FIELD_KEY": "donghuang_identity", "_AUDIT_FIELD_ARCH": "c000003e", "_AUDIT_FIELD_SYSCALL": "257", "_AUDIT_FIELD_SUCCESS": "yes", "_PID": "990001", "_PPID": "990002", "_EXE": "/usr/bin/true"})}
	missing := b.stateCopyLocked(b.Cursor())
	missing.Sensors = cloneSensorState(missing.Sensors)
	missing.Sensors.Audit = map[string]AuditRecord{}
	for _, line := range suffix {
		b.observeAuditLocked(line, &missing, now)
	}
	found := func(st State) bool {
		for _, v := range st.Events {
			if v.Kind == "audit_path" && v.Path == "/etc/fixture-note.conf" {
				return true
			}
		}
		return false
	}
	if found(missing) {
		t.Fatal("suffix unexpectedly recreated the missing relative path")
	}
	for _, line := range suffix {
		if err = b.Process(context.Background(), line, now); err != nil {
			t.Fatal(err)
		}
	}
	if err = b.FlushCursor(now, true); err != nil {
		t.Fatal(err)
	}
	if !found(b.state) || b.Cursor() != "cursor-3" {
		t.Fatal("normal recovery lost the path or failed to advance the cursor")
	}
}

func TestJournalDeltaDecisionCountersNotDiskWrites(t *testing.T) {
	a, now := deltaTestAgent(t)
	appendDeltaSSH(t, a, now.Add(time.Second), 1)
	if a.persistence.deltaFallback[deltaLineLimit].Load() != 0 {
		t.Fatal("successful event recorded as fallback")
	}
	before := a.persistence.writes.Load()
	a.stateDelta.bytes = maxStateDeltaBytes
	used, err := a.tryJournalDelta(a.state, a.state)
	if err != nil || used || a.persistence.deltaFallbackStatus()["file_headroom"] != 1 || a.persistence.writes.Load() != before {
		t.Fatal("pre-admission counter changed I/O")
	}
}

// A pending network observation can ride on the next ordinary identified
// journal event. Check the final disk path, count, and recovered cursor.
func TestJournalDeltaPendingSweepEntryReceipt(t *testing.T) {
	a, now := deltaTestAgent(t)
	s := a.stateCopyLocked("")
	s.Sensors.PortSweeps = map[string]sweepObservation{}
	for i := 0; i < 1527; i++ {
		s.Sensors.PortSweeps[fmt.Sprintf("synthetic-%04d", i)] = sweepObservation{FirstSeen: now, LastSeen: now}
	}
	if err := a.commitEvidenceFor(saveSensor, s, now); err != nil {
		t.Fatal(err)
	}
	a.mu.Lock()
	pending := a.stateCopyLocked(a.effectiveCursorLocked())
	pending.Sensors = cloneSensorState(pending.Sensors)
	v := pending.Sensors.PortSweeps["synthetic-0000"]
	v.add(8443)
	pending.Sensors.PortSweeps["synthetic-0000"] = v
	a.pendingState = &pending
	a.mu.Unlock()
	before := a.persistence.perReason[saveJournalNonbulkEvent].writes.Load()
	appendDeltaSSH(t, a, now.Add(time.Second), 1)
	if a.persistence.deltaFallbackStatus()["record_over_32k"] != 0 || a.persistence.perReason[saveJournalNonbulkEvent].writes.Load() != before || a.persistence.deltaFiles.Writes.Load() != 1 {
		t.Fatalf("decisions %v; composition %v", a.persistence.deltaFallbackStatus(), a.persistence.deltaLargeStatus())
	}
	b, err := New(a.config, filepath.Dir(a.path), false)
	if err != nil {
		t.Fatal(err)
	}
	cleanupTestReadModels(t, b)
	if b.Cursor() != "cursor-1" || b.state.Sensors.PortSweeps["synthetic-0000"].count() != 1 || len(b.state.Events) != 1 {
		t.Fatal("entry delta did not recover exactly")
	}
}

func TestJournalDeltaOversizeCompositionCountsOnlySufficientFields(t *testing.T) {
	for _, c := range []struct {
		sizes map[string]int
		want  string
	}{
		{map[string]int{"audit": 9000, "recon": 7500, "clients": 8000}, "combined_or_non_sensor"},
		{map[string]int{"port_sweeps": 275000, "audit": 10000}, "port_sweeps"},
		{map[string]int{"port_sweeps": 275000, "audit": 40000}, "multiple_over_cap"},
		{map[string]int{"path_actors": 50000}, "other_sensor"},
	} {
		fields := map[string]json.RawMessage{}
		for k, n := range c.sizes {
			fields[k] = make([]byte, n)
		}
		if got := deltaLargeFieldNames[largeDeltaField(fields)]; got != c.want {
			t.Fatalf("got %s want %s", got, c.want)
		}
	}
}

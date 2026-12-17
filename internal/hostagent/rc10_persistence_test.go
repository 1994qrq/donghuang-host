package hostagent

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPortSweepDeltaCapacityAndWireCorruption(t *testing.T) {
	at := time.Now().UTC()
	oversized := &portSweepDelta{Upsert: map[string]sweepObservation{}}
	for i := 0; i <= sweepMaxSources; i++ {
		oversized.Upsert[fmt.Sprint(i)] = sweepObservation{FirstSeen: at, LastSeen: at}
	}
	if _, err := applyStateDelta(State{}, stateDeltaRecord{PortSweeps: oversized}); err == nil {
		t.Fatal("oversized source table accepted")
	}
	delete(oversized.Upsert, fmt.Sprint(sweepMaxSources))
	if _, err := sealStateDelta(stateDeltaRecord{Version: 2, PortSweeps: oversized}); !errors.Is(err, errStateDeltaLineLimit) {
		t.Fatalf("large entry patch bypassed 32KiB cap: %v", err)
	}
	r := stateDeltaRecord{Version: 2, Kind: "delta", Base: strings.Repeat("a", 64), Sequence: 1, Cursor: "fixture", StateSHA: strings.Repeat("b", 64), PortSweeps: &portSweepDelta{Upsert: map[string]sweepObservation{"fixture": {FirstSeen: at, LastSeen: at}}}}
	wire, err := sealStateDelta(r)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeStateDelta(wire[:len(wire)-1]); err != nil {
		t.Fatal(err)
	}
	bad := strings.Replace(string(wire), `"cursor":"fixture"`, `"cursor":"changed"`, 1)
	if _, err := decodeStateDelta([]byte(strings.TrimSpace(bad))); err == nil {
		t.Fatal("corrupt complete v2 line accepted")
	}
}

func TestMainSnapshotFailureIsVisibleInFileLedger(t *testing.T) {
	a, _ := deltaTestAgent(t)
	a.path = filepath.Join(t.TempDir(), "directory.json")
	if err := os.Mkdir(a.path, 0700); err != nil {
		t.Fatal(err)
	}
	before := a.persistence.writes.Load()
	if err := a.persist(a.state); err == nil {
		t.Fatal("invalid snapshot destination accepted")
	}
	if a.persistence.hostFailures.Load() != 1 || a.persistence.writes.Load() != before {
		t.Fatal("snapshot failure missing from ledger or counted as success")
	}
}

func TestPortSweepEntryDeltaRecoveryAndRejection(t *testing.T) {
	a, now := deltaTestAgent(t)
	a.state.Sensors.PortSweeps = map[string]sweepObservation{}
	for i := 0; i < 1525; i++ {
		a.state.Sensors.PortSweeps[fmt.Sprint(i)] = sweepObservation{FirstSeen: now, LastSeen: now}
	}
	if err := a.persist(a.state); err != nil {
		t.Fatal(err)
	}
	old := a.stateCopyLocked(a.Cursor())
	next := a.stateCopyLocked("rc10-repeat-port")
	v := next.Sensors.PortSweeps["0"]
	v.LastSeen = now.Add(123456789 * time.Nanosecond)
	next.Sensors.PortSweeps["0"] = v
	delete(next.Sensors.PortSweeps, "1")
	r, reason, err := makeStateDelta(old, next)
	if err != nil || reason != deltaNone || r.PortSweeps == nil {
		t.Fatal(reason, err)
	}
	if len(r.PortSweeps.Upsert) != 1 || len(r.PortSweeps.Delete) != 1 {
		t.Fatal(r.PortSweeps)
	}
	used, err := a.tryJournalDelta(old, next)
	if err != nil || !used {
		t.Fatal(used, err)
	}
	raw, err := os.ReadFile(stateDeltaPath(a.path))
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) >= 4096 {
		t.Fatalf("single source change wrote %d bytes", len(raw))
	}
	restored, err := ExportHostStateJSON(a.path)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := stateJSON(next)
	if string(restored) != string(want) {
		t.Fatal("replay lost exact state")
	}
	for _, bad := range []func(*stateDeltaRecord){
		func(r *stateDeltaRecord) { r.PortSweeps.Delete = append(r.PortSweeps.Delete, "1") },
		func(r *stateDeltaRecord) { r.PortSweeps.Upsert["1"] = v },
		func(r *stateDeltaRecord) { r.StateSHA = strings.Repeat("0", 64) },
	} {
		b, _ := json.Marshal(r)
		var broken stateDeltaRecord
		_ = json.Unmarshal(b, &broken)
		bad(&broken)
		if _, err := applyStateDelta(old, broken); err == nil {
			t.Fatal("invalid patch accepted")
		}
	}
	if err := CompactHostStateToPlain(a.path); err != nil {
		t.Fatal(err)
	}
	plain, err := os.ReadFile(a.path)
	if err != nil || string(plain) != string(want) {
		t.Fatal("plain rollback export differs", err)
	}
	if _, err := os.Stat(stateDeltaPath(a.path)); !os.IsNotExist(err) {
		t.Fatal("sidecar remains", err)
	}
}

func TestRepairRuntimeViewNeverRevivesStaleLegacy(t *testing.T) {
	root := t.TempDir()
	a := &Agent{sensorRoot: root, path: filepath.Join(root, "state/host-state.json")}
	legacy := filepath.Join(root, "var/lib/donghuang-repair-control")
	runtime := filepath.Join(root, "run/donghuang-repair-control")
	if err := os.MkdirAll(legacy, 0755); err != nil {
		t.Fatal(err)
	}
	ready, _ := json.Marshal(map[string]string{"spool": a.repairSpool()})
	if err := os.WriteFile(filepath.Join(legacy, "ready"), ready, 0644); err != nil {
		t.Fatal(err)
	}
	if !a.repairAvailable() {
		t.Fatal("legacy upgrade path unavailable")
	}
	if err := os.MkdirAll(runtime, 0755); err != nil {
		t.Fatal(err)
	}
	if a.repairAvailable() {
		t.Fatal("missing runtime heartbeat revived legacy")
	}
	path := filepath.Join(runtime, "ready")
	if err := os.WriteFile(path, ready, 0644); err != nil {
		t.Fatal(err)
	}
	if !a.repairAvailable() {
		t.Fatal("runtime heartbeat unavailable")
	}
	stale := time.Now().Add(-21 * time.Second)
	_ = os.Chtimes(path, stale, stale)
	if a.repairAvailable() {
		t.Fatal("stale runtime heartbeat revived legacy")
	}
	_ = os.Remove(path)
	if err := os.Symlink(filepath.Join(legacy, "ready"), path); err == nil && a.repairAvailable() {
		t.Fatal("runtime symlink accepted")
	}
}

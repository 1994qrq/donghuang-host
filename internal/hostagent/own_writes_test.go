package hostagent

import (
	"context"
	"encoding/json"
	"testing"
	"time"
)

type ownWriteRig struct {
	history ownWriteHistory
	now     ownWriteSample
}

func newOwnWriteRig(known bool) *ownWriteRig {
	rig := &ownWriteRig{now: ownWriteSample{at: time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC), known: known, causes: map[string]uint64{}}}
	rig.history.add(rig.now)
	return rig
}

// run writes at a steady hourly rate and samples as the agent does.
func (r *ownWriteRig) run(span time.Duration, hourly map[string]uint64) ownWriteStatus {
	for ; span > 0; span -= ownWriteSampleEvery {
		next := ownWriteSample{at: r.now.at.Add(ownWriteSampleEvery), disk: r.now.disk, known: r.now.known, causes: map[string]uint64{}}
		for name, n := range r.now.causes {
			next.causes[name] = n
		}
		for name, n := range hourly {
			n /= uint64(time.Hour / ownWriteSampleEvery)
			next.causes[name] += n
			next.disk += n + 4096
		}
		r.now = next
		r.history.add(next)
	}
	return r.history.status(r.now)
}

// The figures are those of the host this was written for: 34 MB in a quiet
// hour, 4 GB in an hour of the storm.
func TestOwnWritesTellAStormFromAQuietDay(t *testing.T) {
	quiet := map[string]uint64{"host_state/web_batch_checkpoint": 24 << 20, "vulnerabilities": 10 << 20}
	storm := map[string]uint64{"host_state/web_batch_checkpoint": 24 << 20, "host_state/audit_sensor": 4 << 30}
	rig := newOwnWriteRig(true)
	if got := rig.run(20*time.Minute, quiet); got.State != "collecting" {
		t.Fatalf("twenty minutes is not an hour: %+v", got)
	}
	got := rig.run(23*time.Hour, quiet)
	if got.State != "normal" || got.Hour.Seconds != 3600 {
		t.Fatalf("an ordinary day was called abnormal: %+v", got)
	}
	got = rig.run(20*time.Minute, storm)
	if got.State != "high" || got.Hour.Causes[0].Name != "host_state/audit_sensor" {
		t.Fatalf("a storm must show within minutes and name its cause: %+v", got)
	}
	if !rig.history.turnedHigh(got.State) || rig.history.turnedHigh(got.State) {
		t.Fatal("the change must be logged once")
	}
	rig.run(3*time.Hour, storm)
	got = rig.run(2*time.Hour, quiet)
	if got.State != "high" || got.Hour.Bytes >= got.Hour.Limit || got.Day.Causes[0].Name != "host_state/audit_sensor" {
		t.Fatalf("what was written earlier today must still show: %+v", got)
	}
	if got = rig.run(24*time.Hour, quiet); got.State != "normal" {
		t.Fatalf("a day later it must be over: %+v", got)
	}
	if n := len(rig.history.samples); n != ownWriteSamples {
		t.Fatalf("kept %d samples", n)
	}
	if rig.history.turnedHigh(got.State); !rig.history.turnedHigh("high") {
		t.Fatal("a second storm must be logged again")
	}
}

// A slow leak never fills an hour, but fills a day.
func TestOwnWritesAddUpOverADay(t *testing.T) {
	rig := newOwnWriteRig(true)
	leak := map[string]uint64{"inventory": 700 << 20}
	if got := rig.run(6*time.Hour, leak); got.State != "normal" {
		t.Fatalf("%+v", got)
	}
	if got := rig.run(12*time.Hour, leak); got.State != "high" || got.Hour.Bytes >= got.Hour.Limit {
		t.Fatalf("%+v", got)
	}
}

func TestOwnWritesWithoutTheKernelCounter(t *testing.T) {
	rig := newOwnWriteRig(false)
	got := rig.run(time.Hour, map[string]uint64{"host_state/triage": 2 << 30})
	if got.State != "high" || got.Basis != "file_payload" || got.Hour.Bytes == 0 {
		t.Fatalf("%+v", got)
	}
	// The two counters differ in what they leave out, so they are never mixed.
	rig.now.known = true
	if got = rig.history.status(rig.now); got.State != "collecting" || got.Hour.Bytes != 0 {
		t.Fatalf("%+v", got)
	}
}

func TestOwnWritesAfterAClockCorrection(t *testing.T) {
	rig := newOwnWriteRig(true)
	rig.run(2*time.Hour, map[string]uint64{"inventory": 10 << 20})
	rig.now.at = rig.now.at.Add(-24 * time.Hour)
	if got := rig.history.status(rig.now); got.State != "collecting" || got.Hour.Seconds != 0 {
		t.Fatalf("samples from the future were counted: %+v", got)
	}
	rig.history.add(rig.now)
	if got := rig.run(time.Hour, map[string]uint64{"inventory": 10 << 20}); got.State != "normal" || got.Day.Seconds != 3600 {
		t.Fatalf("%+v", got)
	}
}

func TestOwnWritesInResourceStatus(t *testing.T) {
	a := &Agent{path: t.TempDir() + "/host-state.json"}
	a.persistence.perReason[saveAuditSensor].persisted.Store(3)
	a.persistence.inventory.Record(5)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	a.watchOwnWrites(ctx)
	a.persistence.perReason[saveAuditSensor].persisted.Add(2 << 30)
	raw, err := json.Marshal(a.ownWriteStatus())
	if err != nil {
		t.Fatal(err)
	}
	var got ownWriteStatus
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Hour.Causes) != 1 || got.Hour.Causes[0] != (ownWriteCause{Name: "host_state/audit_sensor", Bytes: 2 << 30}) {
		t.Fatalf("%s", raw)
	}
	files := a.persistenceFiles()
	if files["inventory"]["persisted_bytes"] != 5 || files["host_state"] == nil {
		t.Fatalf("%+v", files)
	}
}

package hostagent

import (
	"bytes"
	"compress/gzip"
	"context"
	"donghuang/internal/storage"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSensorDeltaPreservesOversizeAuditAndPortEntries(t *testing.T) {
	a, at := deltaTestAgent(t)
	old := a.state
	next := a.stateCopyLocked("audit-checkpoint")
	next.Sensors = cloneSensorState(next.Sensors)
	for i := 0; i < 120; i++ {
		id := fmt.Sprintf("event-%d", i)
		next.Sensors.Audit[id] = AuditRecord{Time: at, Updated: at, PID: 100 + i, Exe: "/usr/bin/fixture", CWD: "/srv/test", Paths: []string{strings.Repeat("path-component/", 15) + id}}
	}
	next.Sensors.PortSweeps = map[string]sweepObservation{"source-a": {FirstSeen: at, LastSeen: at}}
	extra, _ := json.Marshal(next.Sensors.Audit)
	if len(extra) < maxStateDeltaLine {
		t.Fatal("fixture is not large enough")
	}
	used, err := a.tryJournalDelta(old, next)
	if !used || err != nil || a.persistence.deltaSensorPacked.Load() != 1 {
		t.Fatalf("append failed: %v %v %v", used, err, a.persistence.deltaFallbackStatus())
	}
	line, err := os.ReadFile(stateDeltaPath(a.path))
	if err != nil {
		t.Fatal(err)
	}
	if len(line) > maxStateDeltaLine || bytes.Count(line, []byte{'\n'}) != 1 {
		t.Fatalf("invalid line size %d", len(line))
	}
	record, err := decodeStateDelta(bytes.TrimSpace(line))
	if err != nil || record.Version != 3 || record.PortSweeps == nil {
		t.Fatalf("not a packed joint delta: %v", err)
	}
	got, err := ExportHostStateJSON(a.path)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := stateJSON(next)
	if !bytes.Equal(got, want) {
		t.Fatal("export differs from complete target")
	}
	t.Logf("audit_bytes=%d durable_line_bytes=%d restored=%d", len(extra), len(line), len(next.Sensors.Audit))
	b, err := New(a.config, filepath.Dir(a.path), false)
	if err != nil {
		t.Fatal(err)
	}
	cleanupTestReadModels(t, b)
	if b.Cursor() != next.Cursor || len(b.state.Sensors.Audit) != 120 || len(b.state.Sensors.PortSweeps) != 1 {
		t.Fatal("restart lost committed state")
	}
}

func TestSensorDeltaLargeEventBatchRetainsOrderAndAccounting(t *testing.T) {
	a, now := deltaTestAgent(t)
	appendDeltaSSH(t, a, now, 1)
	before := a.persistence.deltaEvents.Load()
	next := a.stateCopyLocked("batch-end")
	next.Sensors = cloneSensorState(next.Sensors)
	next.Sensors.Incomplete++
	next.Events = nil
	for i := 0; i < 160; i++ {
		next.Events = append(next.Events, Event{ID: fmt.Sprintf("fixture-%d", i), Kind: "file_change", Time: now, Path: "/srv/samples/" + strings.Repeat("segment/", 27) + fmt.Sprint(i)})
	}
	numberEvents(&next)
	size, _ := json.Marshal(next.Events)
	if len(size) <= maxStateDeltaLine {
		t.Fatal("small fixture")
	}
	used, err := a.tryJournalDelta(a.state, next)
	if !used || err != nil || a.persistence.deltaEvents.Load()-before != 160 {
		t.Fatalf("batch was not committed: %v %v", used, err)
	}
	raw, err := os.ReadFile(stateDeltaPath(a.path))
	if err != nil {
		t.Fatal(err)
	}
	lines := bytes.Split(bytes.TrimSpace(raw), []byte{'\n'})
	if len(lines) != 2 || len(lines[1])+1 > maxStateDeltaLine {
		t.Fatal("unexpected batch framing")
	}
	packed, err := decodeStateDelta(lines[1])
	if err != nil || packed.Version != 4 || packed.BatchGzip == nil {
		t.Fatal("invalid compressed batch", err)
	}
	got, err := ExportHostStateJSON(a.path)
	want, _ := stateJSON(next)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatal("event order, deletion, sequence or sensor content lost", err)
	}
	t.Logf("events_bytes=%d line_bytes=%d events=%d", len(size), len(lines[1])+1, len(next.Events))
	packed.Events = next.Events[:1]
	if _, err = applyStateDelta(a.state, packed); err == nil {
		t.Fatal("plain and compressed events accepted together")
	}
	packed.Events = nil
	packed.BatchGzip[len(packed.BatchGzip)-8] ^= 1
	bad, err := sealStateDelta(packed)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(stateDeltaPath(a.path), append(append(bytes.Clone(lines[0]), '\n'), bad...), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = ExportHostStateJSON(a.path); err == nil {
		t.Fatal("damaged complete batch was skipped")
	}
}

func TestSensorDeltaRejectsDamageExtraMembersAndExpandingInput(t *testing.T) {
	encode := func(body []byte) []byte {
		var b bytes.Buffer
		g := gzip.NewWriter(&b)
		if _, err := g.Write(body); err != nil {
			t.Fatal(err)
		}
		if err := g.Close(); err != nil {
			t.Fatal(err)
		}
		return b.Bytes()
	}
	plain := []byte(`{"audit":null}`)
	valid := encode(plain)
	corrupt := bytes.Clone(valid)
	corrupt[len(corrupt)-8] ^= 1
	for name, data := range map[string][]byte{"truncated": valid[:len(valid)-1], "bad_crc": corrupt, "trailing_bytes": append(bytes.Clone(valid), 1), "concatenated": append(bytes.Clone(valid), valid...), "oversized": encode(append(bytes.Repeat([]byte{' '}, maxDeltaSensorJSON), plain...)), "empty": encode([]byte(`{}`))} {
		t.Run(name, func(t *testing.T) {
			if _, err := unpackDeltaSensors(data); err == nil {
				t.Fatal("bad compressed sensors accepted")
			}
		})
	}
	r := stateDeltaRecord{Kind: "delta", Version: 3, Base: stateJSONSHA(nil), SensorGzip: valid, Cursor: "cursor", StateSHA: stateJSONSHA(nil)}
	if _, err := applyStateDelta(State{}, r); err == nil {
		t.Fatal("wrong target hash accepted")
	}
	for _, bad := range []stateDeltaRecord{
		{Kind: "checkpoint", Version: 3, Base: r.Base, SensorGzip: valid, SnapshotSHA: r.Base},
		{Kind: "delta", Version: 2, Base: r.Base, SensorGzip: valid, StateSHA: r.StateSHA, Cursor: "cursor"},
		{Kind: "delta", Version: 3, Base: r.Base, SensorGzip: valid, StateSHA: r.StateSHA, Cursor: "cursor", Sensors: map[string]json.RawMessage{"audit": json.RawMessage("null")}},
	} {
		line, err := sealStateDelta(bad)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = decodeStateDelta(bytes.TrimSpace(line)); err == nil {
			t.Fatal("ambiguous envelope accepted")
		}
	}
}

func TestSensorDeltaTooLargeKeepsFullCheckpointFallback(t *testing.T) {
	a, at := deltaTestAgent(t)
	next := a.stateCopyLocked("large-audit")
	next.Sensors = cloneSensorState(next.Sensors)
	next.Sensors.Audit["entry"] = AuditRecord{Time: at, Updated: at, Paths: []string{strings.Repeat("a", maxDeltaSensorJSON)}}
	used, err := a.tryJournalDelta(a.state, next)
	if err != nil || used || a.persistence.deltaSensorPacked.Load() != 0 || a.persistence.deltaFallback[deltaLineLimit].Load() != 1 {
		t.Fatalf("wrong large record decision: %v %v", used, err)
	}
	if _, err := os.Stat(stateDeltaPath(a.path)); !os.IsNotExist(err) {
		t.Fatal("oversize append wrote sidecar")
	}
}

func deltaTestAgent(t *testing.T) (*Agent, time.Time) {
	t.Helper()
	a, _ := newConfiguredAgent(t)
	now := time.Now()
	a.mu.Lock()
	a.lastCursorPersist = now
	a.mu.Unlock()
	a.persistence.lastBytes.Store(8 << 20)
	return a, now
}

func appendDeltaSSH(t *testing.T, a *Agent, now time.Time, index int) {
	t.Helper()
	if err := a.Process(context.Background(), journalLine(index, now, "Failed password for admin from 203.0.113.4 port 5555 ssh2", nil), now); err != nil {
		t.Fatal(err)
	}
}

func TestStateDeltaDurableWithoutSnapshotRewriteAndRestart(t *testing.T) {
	a, now := deltaTestAgent(t)
	before := a.persistence.writes.Load()
	for i := 1; i <= 3; i++ {
		appendDeltaSSH(t, a, now.Add(time.Duration(i)*time.Second), i)
	}
	if a.persistence.deltaFiles.Writes.Load() != 3 || a.persistence.writes.Load() != before {
		t.Fatalf("delta=%d full=%d before=%d", a.persistence.deltaFiles.Writes.Load(), a.persistence.writes.Load(), before)
	}
	raw, err := storage.ReadStateJSON(a.path, maxHostStateBytes)
	if err != nil {
		t.Fatal(err)
	}
	var base State
	if err = json.Unmarshal(raw, &base); err != nil {
		t.Fatal(err)
	}
	if len(base.Events) != 0 || base.Cursor != "" {
		t.Fatal("base was rewritten")
	}
	merged, err := ExportHostStateJSON(a.path)
	if err != nil {
		t.Fatal(err)
	}
	var state State
	if err = json.Unmarshal(merged, &state); err != nil {
		t.Fatal(err)
	}
	if len(state.Events) != 3 || state.Cursor != "cursor-3" {
		t.Fatal("unmerged durable events lost")
	}
	b, err := New(a.config, filepath.Dir(a.path), false)
	if err != nil {
		t.Fatal(err)
	}
	cleanupTestReadModels(t, b)
	if len(b.state.Events) != 3 || b.Cursor() != "cursor-3" {
		t.Fatal("restart lost pre-alert evidence")
	}
	if _, err = os.Stat(stateDeltaPath(a.path)); !os.IsNotExist(err) {
		t.Fatal("startup did not compact", err)
	}
}

func TestStateDeltaIdleCheckpointDoesNotDependOnPendingCursor(t *testing.T) {
	a, now := deltaTestAgent(t)
	appendDeltaSSH(t, a, now, 1)
	if a.pendingState != nil || a.pendingCursor != "" {
		t.Fatal("delta publication left a pending root")
	}
	before := a.persistence.writes.Load()
	if err := a.FlushCursor(now.Add(181*time.Second), false); err != nil {
		t.Fatal(err)
	}
	if a.persistence.writes.Load() != before+1 || a.persistence.deltaRecords.Load() != 0 {
		t.Fatal("idle delta did not compact at the full checkpoint")
	}
}

func TestStateDeltaReservesCheckpointWitnessSpaceAtByteLimit(t *testing.T) {
	a, _ := deltaTestAgent(t)
	a.stateDelta.bytes = maxStateDeltaBytes - 2*maxStateDeltaLine + 1
	used, err := a.tryJournalDelta(a.state, a.state)
	if used || err != nil {
		t.Fatal("delta admission consumed its checkpoint-witness byte reserve", err)
	}
}

func TestStateDeltaTailAndCompleteCorruptionRecovery(t *testing.T) {
	for _, corrupt := range []bool{false, true} {
		t.Run(map[bool]string{false: "partial-tail", true: "corrupt-complete-line"}[corrupt], func(t *testing.T) {
			a, now := deltaTestAgent(t)
			appendDeltaSSH(t, a, now, 1)
			path := stateDeltaPath(a.path)
			f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0600)
			if err != nil {
				t.Fatal(err)
			}
			tail := []byte(`{"kind":"delta","broken":`)
			if corrupt {
				tail = append(tail, '\n')
			}
			if _, err = f.Write(tail); err != nil {
				t.Fatal(err)
			}
			f.Close()
			baseBefore, _ := os.ReadFile(a.path)
			logBefore, _ := os.ReadFile(path)
			b, err := New(a.config, filepath.Dir(a.path), false)
			if corrupt {
				if err == nil {
					t.Fatal("complete corrupt line was ignored")
				}
				baseAfter, _ := os.ReadFile(a.path)
				logAfter, _ := os.ReadFile(path)
				if string(baseBefore) != string(baseAfter) || string(logBefore) != string(logAfter) {
					t.Fatal("corrupt evidence was overwritten")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			cleanupTestReadModels(t, b)
			if b.Cursor() != "cursor-1" || len(b.state.Events) != 1 || b.persistence.deltaTailIgnored.Load() != uint64(len(tail)) {
				t.Fatal("partial tail lost committed evidence or advanced cursor")
			}
		})
	}
}

func TestStateDeltaBaseAndChecksumMismatchNeverDropsEvidence(t *testing.T) {
	for _, kind := range []string{"checksum", "foreign-base"} {
		t.Run(kind, func(t *testing.T) {
			a, now := deltaTestAgent(t)
			appendDeltaSSH(t, a, now, 1)
			path := stateDeltaPath(a.path)
			data, _ := os.ReadFile(path)
			var r stateDeltaRecord
			if err := json.Unmarshal(data, &r); err != nil {
				t.Fatal(err)
			}
			if kind == "checksum" {
				r.Cursor = "tampered"
				data, _ = json.Marshal(r)
				data = append(data, '\n')
			} else {
				r.Base = strings.Repeat("0", 64)
				data, _ = sealStateDelta(r)
			}
			if err := os.WriteFile(path, data, 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := New(a.config, filepath.Dir(a.path), false); err == nil {
				t.Fatal("invalid delta accepted")
			}
			after, _ := os.ReadFile(path)
			if string(after) != string(data) {
				t.Fatal("invalid evidence was deleted")
			}
		})
	}
}

func TestStateDeltaCompactionCrashWindows(t *testing.T) {
	for _, phase := range []string{"before-rename", "after-rename"} {
		t.Run(phase, func(t *testing.T) {
			a, now := deltaTestAgent(t)
			for i := 1; i <= 3; i++ {
				appendDeltaSSH(t, a, now, i)
			}
			ops := defaultStatePersistOps()
			ops.prepareReplace = func(hash string) error { return a.stateDelta.prepareReplace(hash, nil) }
			if phase == "before-rename" {
				ops.rename = func(string, string) error { return errors.New("injected rename failure") }
			} else {
				ops.finishReplace = func(string) error { return errors.New("injected crash before log cleanup") }
			}
			if err := persistHostStateFor(saveJournalCheckpoint, a.path, a.state, &persistenceMetrics{}, ops); err == nil {
				t.Fatal("fault did not occur")
			}
			if _, err := os.Stat(stateDeltaPath(a.path)); err != nil {
				t.Fatal("crash fixture lacks old delta", err)
			}
			merged, err := ExportHostStateJSON(a.path)
			if err != nil {
				t.Fatal(err)
			}
			var state State
			if err = json.Unmarshal(merged, &state); err != nil {
				t.Fatal(err)
			}
			if len(state.Events) != 3 || state.Cursor != "cursor-3" {
				t.Fatal("compaction crash doubled or lost events")
			}
			b, err := New(a.config, filepath.Dir(a.path), false)
			if err != nil {
				t.Fatal(err)
			}
			cleanupTestReadModels(t, b)
			if len(b.state.Events) != 3 || b.Cursor() != "cursor-3" {
				t.Fatal("restart after compaction crash failed")
			}
		})
	}
}

type deltaFaultFile struct {
	*os.File
	partial, syncFailure bool
}

func (f *deltaFaultFile) Write(b []byte) (int, error) {
	if f.partial {
		n, err := f.File.Write(b[:len(b)/2])
		if err != nil {
			return n, err
		}
		return n, io.ErrShortWrite
	}
	return f.File.Write(b)
}
func (f *deltaFaultFile) Sync() error {
	if f.syncFailure {
		return errors.New("injected delta fsync failure")
	}
	return f.File.Sync()
}

func TestStateDeltaWriteAndSyncFailuresFuseAllSensors(t *testing.T) {
	for _, phase := range []string{"partial-write", "fsync"} {
		t.Run(phase, func(t *testing.T) {
			a, now := deltaTestAgent(t)
			a.stateDelta.open = func(path string) (stateDeltaFile, error) {
				f, err := openStateDeltaFile(path, os.O_CREATE|os.O_RDWR|os.O_APPEND)
				if err != nil {
					return nil, err
				}
				return &deltaFaultFile{File: f, partial: phase == "partial-write", syncFailure: phase == "fsync"}, nil
			}
			line := journalLine(1, now, "Failed password for admin from 203.0.113.4 port 5555 ssh2", nil)
			if err := a.Process(context.Background(), line, now); err == nil {
				t.Fatal("delta failure ignored")
			}
			if a.Cursor() != "" || a.status.StorageOK {
				t.Fatal("cursor/storage advanced past failed sync")
			}
			if err := a.FlushCursor(now, true); !errors.Is(err, ErrStorageUnavailable) {
				t.Fatal("flush crossed storage fuse")
			}
			if err := a.ScanBehavior(t.TempDir(), now); !errors.Is(err, ErrStorageUnavailable) {
				t.Fatal("sensor crossed storage fuse")
			}
			if phase == "partial-write" {
				b, err := New(a.config, filepath.Dir(a.path), false)
				if err != nil {
					t.Fatal(err)
				}
				cleanupTestReadModels(t, b)
				if b.Cursor() != "" || len(b.state.Events) != 0 {
					t.Fatal("uncommitted half line advanced cursor")
				}
			}
		})
	}
}

func TestStateDeltaPlainExportCompactsBeforeOldReader(t *testing.T) {
	a, now := deltaTestAgent(t)
	for i := 1; i <= 3; i++ {
		appendDeltaSSH(t, a, now, i)
	}
	if err := CompactHostStateToPlain(a.path); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(a.path)
	if err != nil {
		t.Fatal(err)
	}
	var s State
	if len(b) == 0 || b[0] != '{' || json.Unmarshal(b, &s) != nil {
		t.Fatal("old reader cannot parse plain materialized snapshot")
	}
	if len(s.Events) != 3 || s.Cursor != "cursor-3" {
		t.Fatal("plain downgrade lost unmerged evidence")
	}
	if _, err = os.Stat(stateDeltaPath(a.path)); !os.IsNotExist(err) {
		t.Fatal("old reader left a delta")
	}
}

func TestStateDeltaRecordLimitFallsBackToFullCheckpoint(t *testing.T) {
	a, now := deltaTestAgent(t)
	for i := 1; i <= maxStateDeltaRecords; i++ {
		a.mu.Lock()
		s := a.stateCopyLocked("fixture-cursor-" + itoa(i))
		a.mu.Unlock()
		s.Events = append(s.Events, Event{ID: "fixture-" + itoa(i), Kind: "ssh_failure", Time: now, Summary: "isolated storage record-limit fixture"})
		used, err := a.commitJournalDelta(s, now)
		if !used || err != nil {
			t.Fatalf("record %d: used=%t err=%v", i, used, err)
		}
	}
	a.mu.Lock()
	s := a.stateCopyLocked("fixture-limit-cursor")
	a.mu.Unlock()
	s.Events = append(s.Events, Event{ID: "fixture-limit", Kind: "ssh_failure", Time: now})
	if used, err := a.commitJournalDelta(s, now); used || err != nil {
		t.Fatal("record limit did not request full save", used, err)
	}
	if err := a.commitEvidenceFor(saveJournalNonbulkEvent, s, now); err != nil {
		t.Fatal(err)
	}
	if a.persistence.deltaRecords.Load() != 0 || a.persistence.deltaCompactions.Load() != 1 {
		t.Fatal("bounded journal did not compact")
	}
	if b, err := ExportHostStateJSON(a.path); err != nil || !json.Valid(b) {
		t.Fatal("full checkpoint lost bounded log", err)
	}
}

func TestStateDeltaIncludesPendingEventsAndSmallSensorChanges(t *testing.T) {
	a, now := deltaTestAgent(t)
	a.mu.Lock()
	pending := a.stateCopyLocked("ordinary-cursor")
	pending.Events = append(pending.Events, Event{ID: "ordinary", Kind: "network_probe", Time: now})
	pending.Sensors.LearningUntil = now.Add(time.Hour)
	a.pendingState = &pending
	a.pendingCursor = "ordinary-cursor"
	a.mu.Unlock()
	appendDeltaSSH(t, a, now, 1)
	if a.persistence.deltaFiles.Writes.Load() != 1 {
		t.Fatal("small pending batch forced a full rewrite")
	}
	b, err := ExportHostStateJSON(a.path)
	if err != nil {
		t.Fatal(err)
	}
	var s State
	if err = json.Unmarshal(b, &s); err != nil {
		t.Fatal(err)
	}
	if len(s.Events) != 2 || s.Cursor != "cursor-1" || !s.Sensors.LearningUntil.Equal(pending.Sensors.LearningUntil) {
		t.Fatal("pending evidence or sensor watermark lost")
	}
}

func TestStateDeltaNeverEncodesAlertOrAdministrativeChanges(t *testing.T) {
	a, now := deltaTestAgent(t)
	a.mu.Lock()
	s := a.stateCopyLocked("new-cursor")
	a.mu.Unlock()
	s.Events = append(s.Events, Event{ID: "new", Kind: "ssh_failure", Time: now})
	s.Alerts = append(s.Alerts, Alert{ID: "urgent", Severity: "high", Evidence: []string{"new"}})
	if used, err := a.commitJournalDelta(s, now); used || err != nil {
		t.Fatal("alert entered delta path", used, err)
	}
	s.Alerts = a.state.Alerts
	s.ConfigRevision++
	if used, err := a.commitJournalDelta(s, now); used || err != nil {
		t.Fatal("configuration change entered delta path", used, err)
	}
}

package hostagent

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

func autonomyDeltaTestAgent(t *testing.T) *Agent {
	t.Helper()
	a, _, _ := hostAllInTestAgent(t)
	for i := 0; i < 30; i++ {
		a.autonomy.Cases = append(a.autonomy.Cases, autonomyCase{ID: strings.Repeat("a", 31) + string(rune('A'+i)), State: "sampled", Detail: strings.Repeat("synthetic retained history ", 200)})
	}
	if err := a.saveAutonomyLocked(); err != nil {
		t.Fatal(err)
	}
	return a
}

func TestAutonomyDeltaDurableIntentAndExactArrayOrderBeforeRestart(t *testing.T) {
	a := autonomyDeltaTestAgent(t)
	path := a.autonomyFile("state")
	base, _ := os.ReadFile(path)
	for i := 0; i < 3; i++ {
		a.autonomy.Cases[0].State = "submitting"
		a.autonomy.Cases[0].Detail += " intent"
		a.autonomy.TaskHistory = map[string]autonomyTaskHistory{"synthetic": {State: "investigating", LastSeen: time.Unix(int64(i), 0).UTC()}}
		a.autonomy.Cases = append(a.autonomy.Cases[1:], a.autonomy.Cases[0])
		if err := a.saveAutonomyLocked(); err != nil {
			t.Fatal(err)
		}
		b := &Agent{path: a.path}
		b.loadAutonomy()
		if b.autonomyLoadFailed || !reflect.DeepEqual(a.autonomy, b.autonomy) {
			t.Fatal("durable intent/order not reconstructed", b.autonomyError)
		}
	}
	after, _ := os.ReadFile(path)
	if !bytes.Equal(base, after) || a.persistence.autonomyDeltaFiles.Writes.Load() != 3 {
		t.Fatal("small mutations rewrote full history")
	}
	a.autonomy.UnknownWatchCursor = strings.Repeat("b", 32)
	if err := a.saveAutonomyLocked(); err != nil {
		t.Fatal(err)
	}
	b := &Agent{path: a.path}
	b.loadAutonomy()
	if b.autonomyLoadFailed || b.autonomy.UnknownWatchCursor != a.autonomy.UnknownWatchCursor {
		t.Fatal("delta and newer watch cursor lost", b.autonomyError)
	}
	a.autonomy.Status = "real state migration after watch cursor"
	if err := a.saveAutonomyLocked(); err != nil {
		t.Fatal(err)
	}
	b = &Agent{path: a.path}
	b.loadAutonomy()
	if b.autonomyLoadFailed || !reflect.DeepEqual(b.autonomy, a.autonomy) {
		t.Fatal("delta did not incorporate prior watch", b.autonomyError)
	}
}

func TestAutonomyDeltaTailCorruptionAndForeignRoot(t *testing.T) {
	for _, fault := range []string{"tail", "corrupt", "foreign"} {
		t.Run(fault, func(t *testing.T) {
			a := autonomyDeltaTestAgent(t)
			a.autonomy.Status = "durable changed state"
			if err := a.saveAutonomyLocked(); err != nil {
				t.Fatal(err)
			}
			path := a.autonomyFile("state")
			log := stateDeltaPath(path)
			raw, _ := os.ReadFile(log)
			switch fault {
			case "tail":
				raw = append(raw, []byte(`{"half":`)...)
			case "corrupt":
				raw[bytes.Index(raw, []byte("state_sha256"))+18] ^= 1
			case "foreign":
				if err := os.WriteFile(path, []byte(`{"cases":[],"status":"foreign"}`), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(log, raw, 0600); err != nil {
				t.Fatal(err)
			}
			b := &Agent{path: a.path}
			b.loadAutonomy()
			if fault == "tail" {
				if b.autonomyLoadFailed || b.autonomy.Status != a.autonomy.Status {
					t.Fatal("valid committed prefix lost", b.autonomyError)
				}
				if err := b.saveAutonomyLocked(); err != nil {
					t.Fatal(err)
				}
			} else if !b.autonomyLoadFailed {
				t.Fatal("complete corruption/foreign generation accepted")
			}
		})
	}
}

func TestAutonomyDeltaCompactionWitnessBeforeAndAfterRename(t *testing.T) {
	for _, renamed := range []bool{false, true} {
		t.Run(map[bool]string{false: "before", true: "after"}[renamed], func(t *testing.T) {
			a := autonomyDeltaTestAgent(t)
			a.autonomy.Status = "before compaction"
			if err := a.saveAutonomyLocked(); err != nil {
				t.Fatal(err)
			}
			old := a.autonomy.Status
			a.autonomy.Status = "complete replacement"
			a.autonomy.CursorPredecessorSHA = a.autonomyCursorBase()
			target, _ := json.Marshal(a.autonomy)
			if err := a.autonomyDelta.appendRecord(autonomyDeltaRecord{Kind: "checkpoint", SnapshotSHA: stateJSONSHA(target)}, nil); err != nil {
				t.Fatal(err)
			}
			if renamed {
				if err := os.WriteFile(a.autonomyFile("state"), target, 0600); err != nil {
					t.Fatal(err)
				}
			}
			b := &Agent{path: a.path}
			b.loadAutonomy()
			expected := old
			if renamed {
				expected = a.autonomy.Status
			}
			if b.autonomyLoadFailed || b.autonomy.Status != expected {
				t.Fatal("compaction crash lost authoritative generation", b.autonomyError)
			}
			if err := b.saveAutonomyLocked(); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(stateDeltaPath(a.autonomyFile("state"))); !os.IsNotExist(err) {
				t.Fatal("incorporated delta not removed", err)
			}
		})
	}
}

func TestAutonomyDeltaWriteSyncFailureStopsFurtherAutonomySaves(t *testing.T) {
	for _, fault := range []string{"partial", "sync"} {
		t.Run(fault, func(t *testing.T) {
			a := autonomyDeltaTestAgent(t)
			a.autonomyDelta.open = func(path string) (stateDeltaFile, error) {
				f, err := openStateDeltaFile(path, os.O_CREATE|os.O_RDWR|os.O_APPEND)
				if err != nil {
					return nil, err
				}
				return &deltaFaultFile{File: f, partial: fault == "partial", syncFailure: fault == "sync"}, nil
			}
			a.autonomy.Status = "unconfirmed mutation"
			if err := a.saveAutonomyLocked(); err == nil || a.autonomyError == "" || !a.autonomyLoadFailed {
				t.Fatal("unconfirmed durable boundary did not stop new jobs")
			}
			if err := a.saveAutonomyLocked(); err == nil {
				t.Fatal("later save crossed uncertain journal boundary")
			}
		})
	}
}

func TestAutonomyDeltaCountAndElapsedTimeCompact(t *testing.T) {
	for _, mode := range []string{"count", "time"} {
		t.Run(mode, func(t *testing.T) {
			a := autonomyDeltaTestAgent(t)
			full := a.persistence.autonomyFiles.Writes.Load()
			for i := 0; i < 64; i++ {
				a.autonomy.Status += " x"
				if err := a.saveAutonomyLocked(); err != nil {
					t.Fatal(err)
				}
			}
			if a.autonomyDelta.sequence != 64 || a.persistence.autonomyFiles.Writes.Load() != full {
				t.Fatal("unexpected pre-cap compaction")
			}
			if mode == "time" {
				a.autonomyDelta.lastFull = time.Now().Add(-16 * time.Minute)
			} else {
				a.autonomy.Status += " count bound"
			}
			if err := a.saveAutonomyLocked(); err != nil {
				t.Fatal(err)
			}
			if a.autonomyDelta.sequence != 0 || a.persistence.autonomyFiles.Writes.Load() != full+1 {
				t.Fatal("compaction bound not honored")
			}
		})
	}
}

func TestAutonomyDeltaPlainCompactorMergesCursorAndPreservesFields(t *testing.T) {
	a := autonomyDeltaTestAgent(t)
	a.autonomy.Status = "last durable case transition"
	if err := a.saveAutonomyLocked(); err != nil {
		t.Fatal(err)
	}
	a.autonomy.UnknownWatchCursor = strings.Repeat("c", 32)
	if err := a.saveAutonomyLocked(); err != nil {
		t.Fatal(err)
	}
	path := a.autonomyFile("state")
	exported, err := ExportAutonomyStateJSON(path)
	if err != nil {
		t.Fatal(err)
	}
	if err = CompactAutonomyStateToPlain(path); err != nil {
		t.Fatal(err)
	}
	plain, _ := os.ReadFile(path)
	if !bytes.Equal(plain, exported) {
		t.Fatal("native compactor differs from staged export")
	}
	for _, sidecar := range []string{stateDeltaPath(path), autonomyCursorPath(path)} {
		if _, err = os.Stat(sidecar); !os.IsNotExist(err) {
			t.Fatal("sidecar remains", err)
		}
	}
	var s autonomyStore
	if err = json.Unmarshal(plain, &s); err != nil || s.UnknownWatchCursor != a.autonomy.UnknownWatchCursor || s.Status != a.autonomy.Status || len(s.Cases) != len(a.autonomy.Cases) {
		t.Fatal("legacy plain export lost logical evidence", err)
	}
}

func TestAutonomyDeltaOversizedPatchFallsBackToCompleteSnapshot(t *testing.T) {
	a := autonomyDeltaTestAgent(t)
	full := a.persistence.autonomyFiles.Writes.Load()
	noise := make([]byte, 100000)
	if _, err := rand.Read(noise); err != nil {
		t.Fatal(err)
	}
	a.autonomy.Cases[0].Detail = base64.StdEncoding.EncodeToString(noise)
	if err := a.saveAutonomyLocked(); err != nil {
		t.Fatal(err)
	}
	if a.persistence.autonomyFiles.Writes.Load() != full+1 || a.autonomyDelta.sequence != 0 {
		t.Fatal("oversized patch did not use complete atomic save")
	}
	b := &Agent{path: a.path}
	b.loadAutonomy()
	if b.autonomyLoadFailed || b.autonomy.Cases[0].Detail != a.autonomy.Cases[0].Detail {
		t.Fatal("fallback lost complete evidence", b.autonomyError)
	}
}

func TestAutonomyPatchRetainsNullEmptyOrderAndLargeNumberTokens(t *testing.T) {
	for _, pair := range [][2]string{
		{`{"a":[],"b":null}`, `{"a":null,"b":{},"n":9007199254740993}`},
		{`{"a":[{"id":"1","x":1},{"id":"2","x":2}]}`, `{"a":[{"id":"2","x":3},{"id":"3","x":null}]}`},
		{`{"a":[{"id":"1"}]}`, `{"a":[]}`},
		{`{"a":[1,2]}`, `{"a":[2,1,3]}`},
	} {
		left, err := decodeAutonomyJSON([]byte(pair[0]))
		if err != nil {
			t.Fatal(err)
		}
		right, err := decodeAutonomyJSON([]byte(pair[1]))
		if err != nil {
			t.Fatal(err)
		}
		next, err := applyAutonomyPatch(left, diffAutonomyJSON(left, right), 0)
		if err != nil || !reflect.DeepEqual(next, right) {
			t.Fatal("patch changed logical JSON", err)
		}
	}
}

func TestAutonomyDeltaReservesCompactionWitnessBeforeByteLimit(t *testing.T) {
	a := autonomyDeltaTestAgent(t)
	old := append([]byte(nil), a.autonomyDelta.logical...)
	a.autonomyDelta.bytes = maxAutonomyDeltaBytes - 2*maxAutonomyDeltaLine + 1
	a.autonomy.Status = "next state at journal admission boundary"
	next, _ := json.Marshal(a.autonomy)
	used, err := a.tryAutonomyDeltaLocked(next)
	if used || err != nil || !bytes.Equal(old, a.autonomyDelta.logical) {
		t.Fatal("journal checkpoint-witness reserve was not retained", err)
	}
}

func TestAutonomyDeltaRepeatedFailedRenamesKeepRecoverableBoundedLog(t *testing.T) {
	a := autonomyDeltaTestAgent(t)
	a.autonomy.Status = "last confirmed intent"
	if err := a.saveAutonomyLocked(); err != nil {
		t.Fatal(err)
	}
	path := a.autonomyFile("state")
	base, _ := os.ReadFile(path)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2*maxAutonomyDeltaRecords+5; i++ {
		a.autonomy.Status = "cannot publish replacement"
		if err := a.saveAutonomyLocked(); err == nil {
			t.Fatal("invalid replacement succeeded")
		}
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, base, 0600); err != nil {
		t.Fatal(err)
	}
	b := &Agent{path: a.path}
	b.loadAutonomy()
	if b.autonomyLoadFailed || b.autonomy.Status != "last confirmed intent" {
		t.Fatal("failed compactions grew log beyond its recoverable limit", b.autonomyError)
	}
}

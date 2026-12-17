package hostagent

import (
	"bytes"
	"donghuang/internal/storage"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
)

func TestAutonomyCursorOnlyWritesTinyFileAndRestarts(t *testing.T) {
	a, _, _ := hostAllInTestAgent(t)
	a.autonomy.Status = strings.Repeat("synthetic retained evidence ", 1000)
	if err := a.saveAutonomyLocked(); err != nil {
		t.Fatal(err)
	}
	path := a.autonomyFile("state")
	before, _ := os.ReadFile(path)
	writes := a.persistence.autonomyWrites.Load()
	for i := 1; i <= 3; i++ {
		a.autonomy.UnknownWatchCursor = fmt.Sprintf("%032x", i)
		if err := a.saveAutonomyLocked(); err != nil {
			t.Fatal(err)
		}
	}
	after, _ := os.ReadFile(path)
	if !bytes.Equal(before, after) || a.persistence.autonomyWrites.Load() != writes || a.persistence.autonomyCursor.Writes.Load() != 3 {
		t.Fatal("cursor-only progress rewrote full store or escaped its own accounting")
	}
	tiny, err := os.ReadFile(autonomyCursorPath(path))
	if err != nil || len(tiny) > 512 {
		t.Fatal("tiny bound", err, len(tiny))
	}
	b := &Agent{path: a.path}
	b.loadAutonomy()
	if b.autonomyLoadFailed || b.autonomy.UnknownWatchCursor != a.autonomy.UnknownWatchCursor || b.autonomy.Status != a.autonomy.Status {
		t.Fatal("restart lost durable cursor or full store", b.autonomyError)
	}
	if err := b.saveAutonomyLocked(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(autonomyCursorPath(path)); !os.IsNotExist(err) {
		t.Fatal("first post-restart full validation did not compact cursor", err)
	}
}

func TestAutonomyCursorFullSaveAndDowngradeCrashWindows(t *testing.T) {
	for _, mode := range []string{"full-save", "plain-downgrade"} {
		t.Run(mode, func(t *testing.T) {
			a, _, _ := hostAllInTestAgent(t)
			if err := a.saveAutonomyLocked(); err != nil {
				t.Fatal(err)
			}
			a.autonomy.UnknownWatchCursor = strings.Repeat("a", 32)
			if err := a.saveAutonomyLocked(); err != nil {
				t.Fatal(err)
			}
			path := a.autonomyFile("state")
			cursorPath := autonomyCursorPath(path)
			oldCursor, _ := os.ReadFile(cursorPath)
			if mode == "full-save" {
				a.autonomyDelta.lastFull = a.autonomyDelta.lastFull.Add(-autonomyCompactInterval)
				a.autonomy.Status = "new complete semantic evidence"
				if err := a.saveAutonomyLocked(); err != nil {
					t.Fatal(err)
				}
			} else {
				plain, err := ExportAutonomyStateJSON(path)
				if err != nil {
					t.Fatal(err)
				}
				if err = writeConfigBytes(path, plain); err != nil {
					t.Fatal(err)
				}
			}
			// Simulate rename complete, directory synced, cursor unlink not yet done.
			if err := os.WriteFile(cursorPath, oldCursor, 0600); err != nil {
				t.Fatal(err)
			}
			b := &Agent{path: a.path}
			b.loadAutonomy()
			if b.autonomyLoadFailed || b.autonomy.UnknownWatchCursor != a.autonomy.UnknownWatchCursor {
				t.Fatal("safe predecessor was not recognized", b.autonomyError)
			}
			// A second export must retain an already-superseded binding too.
			plain, err := ExportAutonomyStateJSON(path)
			if err != nil {
				t.Fatal(err)
			}
			if err = writeConfigBytes(path, plain); err != nil {
				t.Fatal(err)
			}
			if _, _, err = readMergedAutonomy(path); err != nil {
				t.Fatal("repeated export lost predecessor witness", err)
			}
			b.loadAutonomy()
			if err = b.saveAutonomyLocked(); err != nil {
				t.Fatal("next full save did not clean incorporated predecessor", err)
			}
		})
	}
}

func TestAutonomyCursorCorruptionForeignBaseAndWriteFailureAreVisible(t *testing.T) {
	for _, fault := range []string{"corrupt", "foreign", "directory", "orphan"} {
		t.Run(fault, func(t *testing.T) {
			a, _, _ := hostAllInTestAgent(t)
			if err := a.saveAutonomyLocked(); err != nil {
				t.Fatal(err)
			}
			path := a.autonomyFile("state")
			cursorPath := autonomyCursorPath(path)
			switch fault {
			case "directory":
				if err := os.Mkdir(cursorPath, 0700); err != nil {
					t.Fatal(err)
				}
			case "foreign", "orphan":
				raw, err := encodeAutonomyCursor(autonomyCursorRecord{Version: 1, Base: strings.Repeat("b", 64), Cursor: strings.Repeat("a", 32)})
				if err != nil {
					t.Fatal(err)
				}
				if err = os.WriteFile(cursorPath, raw, 0600); err != nil {
					t.Fatal(err)
				}
				if fault == "orphan" {
					if err = os.Remove(path); err != nil {
						t.Fatal(err)
					}
				}
			default:
				if err := os.WriteFile(cursorPath, []byte("{broken"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			b := &Agent{path: a.path}
			b.loadAutonomy()
			if !b.autonomyLoadFailed || b.autonomyError == "" {
				t.Fatal("invalid cursor was silently discarded")
			}
			a.autonomy.UnknownWatchCursor = strings.Repeat("c", 32)
			if err := a.saveAutonomyLocked(); err == nil || a.autonomyError == "" {
				t.Fatal("failed durable cursor was accepted")
			}
		})
	}
}

func TestAutonomyCursorExportPreservesAllLogicalBindings(t *testing.T) {
	a, _, _ := hostAllInTestAgent(t)
	a.autonomy.UnknownWatches = map[string]string{strings.Repeat("a", 32): strings.Repeat("b", 32)}
	a.autonomy.UnknownClosures = map[string]string{strings.Repeat("a", 32): "synthetic immutable case binding"}
	if err := a.saveAutonomyLocked(); err != nil {
		t.Fatal(err)
	}
	a.autonomy.UnknownWatchCursor = strings.Repeat("a", 32)
	if err := a.saveAutonomyLocked(); err != nil {
		t.Fatal(err)
	}
	plain, err := ExportAutonomyStateJSON(a.autonomyFile("state"))
	var restored autonomyStore
	if err != nil || json.Unmarshal(plain, &restored) != nil || restored.UnknownWatchCursor != a.autonomy.UnknownWatchCursor || restored.UnknownClosures[strings.Repeat("a", 32)] != "synthetic immutable case binding" {
		t.Fatal("legacy export lost cursor or immutable closure binding", err)
	}
	base, err := storage.ReadStateJSON(a.autonomyFile("state"), 4<<20)
	if err != nil || restored.CursorPredecessorSHA != stateJSONSHA(base) {
		t.Fatal("export lacks exact predecessor binding", err)
	}
}

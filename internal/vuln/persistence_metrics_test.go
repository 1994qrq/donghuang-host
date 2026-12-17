package vuln

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSnapshotPersistenceMetricsMatchActualPlainFile(t *testing.T) {
	e := New(t.TempDir())
	defer e.Close()
	s := Snapshot{Version: 1, State: "ready", Findings: []Finding{{ID: "fixture", Status: "unknown"}}}
	if err := e.Save(s); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(e.Dir, "snapshot.json"))
	if err != nil {
		t.Fatal(err)
	}
	m := e.PersistenceStatus()
	if raw[0] != '{' || m["writes"] != 1 || m["persisted_bytes"] != uint64(len(raw)) {
		t.Fatal("snapshot ledger differs", m)
	}
	if err := e.Save(s); err != nil {
		t.Fatal(err)
	}
	if e.PersistenceStatus()["writes"] != 2 {
		t.Fatal("metrics changed snapshot save/retry contract")
	}
}

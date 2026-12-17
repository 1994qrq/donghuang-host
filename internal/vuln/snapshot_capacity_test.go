package vuln

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"
	"time"

	"donghuang/internal/storage"
)

func TestSnapshotCapacityAdmission(t *testing.T) {
	for _, tc := range []struct {
		name              string
		heap, avail, want int64
		fail              bool
	}{
		{"large", 768 << 20, 300 << 20, 128 << 20, false}, {"disk-margin", 768 << 20, 150 << 20, 48 << 20, false},
		{"small-machine", 160 << 20, 500 << 20, 48 << 20, false}, {"disk-exhausted", 384 << 20, 50 << 20, 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			held := int64(0)
			limit, release, err := reserveSnapshot("", maxSnapshotBytes, tc.heap, func(_ string, need int64) (func(), error) {
				if need+storage.SafetyMargin > tc.avail {
					return nil, storage.ErrSpace
				}
				held += need
				return func() { held -= need }, nil
			})
			if tc.fail {
				if !errors.Is(err, storage.ErrSpace) || held != 0 {
					t.Fatal(err, held)
				}
				return
			}
			if err != nil || limit != tc.want || held < limit {
				t.Fatal(limit, held, err)
			}
			release()
			if held != 0 {
				t.Fatal("leaked reservation")
			}
		})
	}
}

func TestSnapshotLegacyOversizedIndividualRecord(t *testing.T) {
	e := New(t.TempDir())
	defer e.Close()
	s := Empty()
	s.Findings = []Finding{{ID: "large-legacy-row", Summary: strings.Repeat("x", snapshotRowBytes+10)}}
	want, err := e.SaveContextWithDigest(context.Background(), s)
	if err != nil {
		t.Fatal(err)
	}
	read, got, err := e.LoadWithDigest()
	if err != nil || want != got || len(read.Findings) != 1 || read.Findings[0].Summary != s.Findings[0].Summary {
		t.Fatal("legacy row or byte digest changed", err)
	}
	path := filepath.Join(e.Dir, "snapshot.json")
	bytes, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, sum, err := e.LoadWithDigest(); err == nil || sum != "" {
		t.Fatal("invalid history was signed")
	}
	if err = os.WriteFile(path, bytes, 0600); err != nil {
		t.Fatal(err)
	}
	if _, sum, err := e.LoadWithDigest(); err != nil || sum != want {
		t.Fatal("recovered history was not signed", err)
	}
}

// The scale test runs explicitly in Linux release acceptance, without putting
// a real customer's inventory or any copies of large snapshots in the repo.
func TestLargeSnapshotInteroperability(t *testing.T) {
	dir := os.Getenv("DONGHUANG_CAPACITY_FIXTURE")
	if dir == "" {
		t.Skip("isolated capacity acceptance")
	}
	if _, err := os.Stat(filepath.Join(dir, "large", "snapshot.json")); !os.IsNotExist(err) {
		t.Fatal("fresh fixture directory required")
	}
	before := debug.SetMemoryLimit(768 << 20)
	t.Setenv("DONGHUANG_VULN_SNAPSHOT_MIB", "")
	defer debug.SetMemoryLimit(before)
	ctx := context.Background()
	now := time.Date(2026, 11, 19, 10, 15, 0, 0, time.UTC)
	s := Empty()
	s.State = "partial"
	s.Completed = now
	s.Packages = 940
	for i := 0; i < 48; i++ {
		s.Coverage = append(s.Coverage, Coverage{ID: fmt.Sprintf("scope-%02d", i), State: "checked", Detail: "observed in synthetic fixture"})
	}
	s.Sources = []Source{{ID: "fixture", State: "ready", SHA256: strings.Repeat("a", 64)}}
	var shared [44][]RuntimeObservation
	for i := range shared {
		for j := 0; j < 38; j++ {
			shared[i] = append(shared[i], RuntimeObservation{Process: fmt.Sprintf("service-%d-p%d", i, j), TargetKey: fmt.Sprintf("fixture-runtime-%d", j), Version: "1.2.3", BootID: "synthetic-boot", LivenessKey: fmt.Sprintf("observation-%d-%d", i, j), BinarySHA256: strings.Repeat("b", 64), Method: "fixture"})
		}
	}
	// Distinct IDs and values, with evidence shared by several packages as in
	// the on-host measurement. Count the actual wire bytes, not an item guess.
	for _, mib := range []int{47, 56, 94} {
		row := Finding{ID: "row-000000", Status: "affected", Component: "fixture", RuntimeObservations: shared[0], FirstSeen: now, LastSeen: now}
		b, _ := json.Marshal(row)
		n := (mib << 20) / (len(b) + 1)
		s.Findings = nil
		for i := 0; i < n; i++ {
			r := row
			r.ID = fmt.Sprintf("row-%06d", i)
			r.RuntimeObservations = shared[i%len(shared)]
			s.Findings = append(s.Findings, r)
		}
		label := map[int]string{47: "small", 56: "large", 94: "near"}[mib]
		e := New(filepath.Join(dir, label))
		want, err := e.SaveContextWithDigest(ctx, s)
		if err != nil {
			t.Fatal(err)
		}
		e.Close()
		path := filepath.Join(dir, label, "snapshot.json")
		info, err := os.Stat(path)
		if err != nil || (info.Size() > legacySnapshotBytes) != (mib > 48) {
			t.Fatal("size boundary", info, err)
		}
		restarted := New(filepath.Join(dir, label))
		loaded, digest, err := restarted.LoadWithDigest()
		restarted.Close()
		if err != nil || digest != want || len(loaded.Findings) != n || loaded.Packages != 940 || !loaded.Completed.Equal(now) {
			t.Fatal("restart", label, err)
		}
		h := sha256.New()
		if er := WriteSnapshot(h, loaded); er != nil || hex.EncodeToString(h.Sum(nil)) != want {
			t.Fatal("evidence changed on restart", er)
		}
		t.Logf("fixture=%s bytes=%d findings=%d SHA/last-completion verified", label, info.Size(), n)
		if mib == 56 {
			// A real save crossing an admitted budget must never replace the previous file.
			lowMem := debug.SetMemoryLimit(160 << 20)
			if er := e.Save(s); er == nil {
				t.Fatal("low-memory writer silently discarded part of batch")
			}
			if _, er := e.Load(); er != nil {
				t.Fatal("old history rejected by write budget", er)
			}
			debug.SetMemoryLimit(lowMem)
			actual, err := fileHash(path)
			if err != nil || actual != want {
				t.Fatal("failed attempt replaced old evidence", err)
			}
			db := filepath.Join(dir, "shadow.sqlite")
			m, err := MigrateSnapshotFile(ctx, path, db)
			if err != nil || m.OriginalSHA256 != want || m.Counts["findings"] != int64(n) || !m.ReverseChecked {
				t.Fatal("large SQLite migration", m, err)
			}
			to := filepath.Join(dir, "exported", "snapshot.json")
			if er := os.MkdirAll(filepath.Dir(to), 0700); er != nil {
				t.Fatal(er)
			}
			if err = ExportSnapshotFile(ctx, db, to); err != nil {
				t.Fatal(err)
			}
			rr := New(filepath.Dir(to))
			back, err := rr.Load()
			rr.Close()
			if err != nil {
				t.Fatal(err)
			}
			h.Reset()
			if err = WriteSnapshot(h, back); err != nil || hex.EncodeToString(h.Sum(nil)) != want {
				t.Fatal("reverse export changed evidence", err)
			}
			t.Log("SQLite import, reverse verification, export and semantic byte re-encoding passed")
		}
	}
	// Deliberately exceeds even the high-resource ceiling and keeps the near-limit prior commit.
	e := New(filepath.Join(dir, "near"))
	defer e.Close()
	path := filepath.Join(e.Dir, "snapshot.json")
	old, err := fileHash(path)
	if err != nil {
		t.Fatal(err)
	}
	s.Findings = append(s.Findings, s.Findings[:len(s.Findings)/2]...)
	if e.Save(s) == nil {
		t.Fatal("missing hard size bound")
	}
	hash, err := fileHash(path)
	if err != nil || hash != old {
		t.Fatal("hard-cap failure overwrote previous snapshot", err)
	}
}

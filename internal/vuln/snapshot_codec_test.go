package vuln

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"
	"time"
)

func repeatedEvidence(count int) Snapshot {
	s := Empty()
	s.State = "partial"
	s.Completed = time.Date(2026, 12, 14, 5, 48, 6, 0, time.UTC)
	for i := 0; i < count; i++ {
		key := fmt.Sprintf("fixture-%05d", i)
		s.Findings = append(s.Findings, Finding{ID: key, Component: fmt.Sprintf("lib-%d", i%250), Status: "unknown", FirstSeen: s.Completed, LastSeen: s.Completed,
			References:          []Reference{{URL: "https://example.invalid/advisories", Retrieved: s.Completed, SHA256: strings.Repeat("c", 64), RecordKey: key, Excerpt: "保留公告修复依据 " + key}},
			RuntimeObservations: []RuntimeObservation{{Process: "fixture", LivenessKey: "process-1", BinarySHA256: strings.Repeat("d", 64)}}})
	}
	return s
}

func TestCompressedScanRestartSkipAndColdStore(t *testing.T) {
	ctx := context.Background()
	e := New(t.TempDir())
	defer e.Close()
	s := repeatedEvidence(compressAtFindings)
	sum, skip, err := e.PublishScan(ctx, s, true, true)
	if err != nil || skip {
		t.Fatal(skip, err)
	}
	p := filepath.Join(e.Dir, "snapshot.json")
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	var raw bytes.Buffer
	if err := WriteSnapshot(&raw, s); err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256(raw.Bytes())
	c := e.SnapshotCapacity()
	if c.State != "available" || c.Encoding != "gzip" || c.StoredBytes != int64(len(b)) || c.LogicalBytes != int64(raw.Len()) || c.StoredBytes >= c.LogicalBytes || sum != hex.EncodeToString(want[:]) {
		t.Fatalf("inconsistent digest/capacity: %+v", c)
	}
	if err = CheckHistory(ctx, bytes.NewReader(b), int64(len(b)), int64(len(s.Findings))); err != nil {
		t.Fatal(err)
	}
	if err = CheckHistory(ctx, bytes.NewReader(b), int64(len(b)), int64(len(s.Findings)-1)); err == nil {
		t.Fatal("compressed count bypassed")
	}
	published := s.Completed
	s.Completed = s.Completed.Add(time.Hour)
	if _, skip, err = e.PublishScan(ctx, s, true, false); !skip || err != nil {
		t.Fatal(skip, err)
	}
	c = e.SnapshotCapacity()
	if !c.LastPublished.Equal(published) || !c.LastCheck.Equal(s.Completed) || e.PersistenceStatus()["writes"] != 1 {
		t.Fatal(c)
	}
	restarted := New(e.Dir)
	defer restarted.Close()
	loaded, got, err := restarted.LoadWithDigest()
	if err != nil || got != sum || len(loaded.Findings) != len(s.Findings) || !loaded.Completed.Equal(published) || restarted.SnapshotCapacity().Encoding != "gzip" {
		t.Fatal(got, err)
	}
	var replay bytes.Buffer
	if er := WriteSnapshot(&replay, loaded); er != nil || !bytes.Equal(replay.Bytes(), raw.Bytes()) {
		t.Fatal("re-encoding changed published evidence", er)
	}
	db := filepath.Join(e.Dir, "cold.sqlite")
	receipt, err := MigrateSnapshotFile(ctx, p, db)
	fileDigest := sha256.Sum256(b)
	if err != nil || !receipt.ReverseChecked || receipt.OriginalSHA256 != hex.EncodeToString(fileDigest[:]) || receipt.EvidenceSHA256 != sum || receipt.OriginalBytes != int64(len(b)) || receipt.Counts["findings"] != int64(len(s.Findings)) {
		t.Fatal(receipt, err)
	}
	out := filepath.Join(e.Dir, "export.json")
	if err = ExportSnapshotFile(ctx, db, out); err != nil {
		t.Fatal(err)
	}
	// SQLite sorts top-level keys; compare the exact canonical v1 encoding
	// after reading the exported JSON, including every item and null vs [].
	f, err := os.Open(out)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	stream, err := openSnapshotInput(f, SnapshotReadLimit())
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	if stream.gz != nil {
		t.Fatal("export must be readable by JSON consumers")
	}
	back, _, err := loadSnapshotFile(f, stream, info.Size(), false)
	if err != nil {
		t.Fatal(err)
	}
	var canonical bytes.Buffer
	if err := WriteSnapshot(&canonical, back); err != nil || !bytes.Equal(canonical.Bytes(), raw.Bytes()) {
		t.Fatal("cold export changed evidence after re-encoding", err)
	}
}

func TestCorruptCompressedSnapshotCannotAdvanceOrOverwrite(t *testing.T) {
	ctx := context.Background()
	e := New(t.TempDir())
	defer e.Close()
	s := repeatedEvidence(compressAtFindings)
	if _, _, err := e.PublishScan(ctx, s, false, true); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(e.Dir, "snapshot.json")
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	crc := bytes.Clone(b)
	crc[len(crc)-8] ^= 1
	for name, bad := range map[string][]byte{"crc": crc, "truncated": b[:len(b)-1], "second stream": append(bytes.Clone(b), b...), "tail": append(bytes.Clone(b), 0)} {
		t.Run(name, func(t *testing.T) {
			if err := CheckHistory(ctx, bytes.NewReader(bad), int64(len(bad)), SnapshotItemLimit); err == nil {
				t.Fatal("invalid history passed preflight")
			}
			if err := os.WriteFile(p, bad, 0600); err != nil {
				t.Fatal(err)
			}
			if _, hash, err := e.LoadWithDigest(); err == nil || hash != "" || e.SnapshotCapacity().State != "unreadable" {
				t.Fatal(hash, err)
			}
			if err := e.Save(Empty()); err == nil {
				t.Fatal("overwrote broken history")
			}
			if after, err := os.ReadFile(p); err != nil || !bytes.Equal(after, bad) {
				t.Fatal(err)
			}
		})
	}
	r, err := openSnapshotInput(bytes.NewReader(b), 8192)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	var limit *snapshotCapacityError
	if _, err = io.Copy(io.Discard, r); !errors.As(err, &limit) {
		t.Fatal("expansion limit", err)
	}
}

func TestExpansionRequiresExplicitPolicyAndMemory(t *testing.T) {
	old := debug.SetMemoryLimit(768 << 20)
	defer debug.SetMemoryLimit(old)
	t.Setenv("DONGHUANG_VULN_SNAPSHOT_MIB", "")
	e := New(t.TempDir())
	defer e.Close()
	if got := e.SnapshotCapacity(); got.State != "not_scanned" || got.WriteLimit != 128<<20 {
		t.Fatal(got)
	}
	e.publication(Empty(), 19<<20, 127132046, true)
	if c := e.SnapshotCapacity(); !c.NearLimit || c.RequiresExtendedReader {
		t.Fatal(c)
	}
	t.Setenv("DONGHUANG_VULN_SNAPSHOT_MIB", "192")
	if c := e.SnapshotCapacity(); c.WriteLimit != 192<<20 || c.NearLimit {
		t.Fatal(c)
	}
	e.publication(Empty(), 21<<20, 130<<20, true)
	if c := e.SnapshotCapacity(); !c.RequiresExtendedReader {
		t.Fatal(c)
	}
	debug.SetMemoryLimit(600 << 20)
	if c := e.SnapshotCapacity(); c.WriteLimit != 128<<20 || !c.NearLimit {
		t.Fatal(c)
	}
	debug.SetMemoryLimit(180 << 20)
	if c := e.SnapshotCapacity(); c.WriteLimit != 48<<20 || !c.NearLimit {
		t.Fatal(c)
	}
}

func TestPublicationRejectsTooManyItemsAndPreservesPriorEvidence(t *testing.T) {
	e := New(t.TempDir())
	defer e.Close()
	previous := repeatedEvidence(3)
	if err := e.Save(previous); err != nil {
		t.Fatal(err)
	}
	tooMany := Empty()
	tooMany.Sources = make([]Source, SnapshotItemLimit+1)
	if _, _, err := e.PublishScan(context.Background(), tooMany, true, true); err == nil {
		t.Fatal("oversized array accepted")
	}
	if c := e.SnapshotCapacity(); c.State != "write_failed" || c.Problem != "items" || c.Findings != 3 || e.PersistenceStatus()["failures"] != 1 {
		t.Fatal(c)
	}
	if got, err := e.Load(); err != nil || len(got.Findings) != 3 || !got.Completed.Equal(previous.Completed) {
		t.Fatal(err)
	}
}

// Opt-in scale run. Sizes describe the expanded evidence, not the envelope.
func TestSnapshotPublicationAtCapacity(t *testing.T) {
	if os.Getenv("DONGHUANG_CAPACITY_FIXTURE") == "" {
		t.Skip("large isolated fixture")
	}
	t.Setenv("DONGHUANG_VULN_SNAPSHOT_MIB", "")
	old := debug.SetMemoryLimit(768 << 20)
	defer debug.SetMemoryLimit(old)
	ctx := context.Background()
	s := repeatedEvidence(41270)
	e := New(t.TempDir())
	defer e.Close()
	path := filepath.Join(e.Dir, "snapshot.json")
	var total snapshotSize
	if err := WriteSnapshot(&total, s); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		bytes            int64
		expanded, accept bool
	}{
		{127132046, false, true}, {128 << 20, false, true}, {(128 << 20) + 1, false, false}, {(128 << 20) + 1, true, true}, {192 << 20, true, true}, {(192 << 20) + 1, true, false},
	} {
		if tc.expanded {
			t.Setenv("DONGHUANG_VULN_SNAPSHOT_MIB", "192")
		}
		extra := int(tc.bytes - total.logical)
		width := extra / len(s.Findings)
		for i := range s.Findings {
			s.Findings[i].Summary = strings.Repeat("v", width)
			if i < extra%len(s.Findings) {
				s.Findings[i].Summary += "!"
			}
		}
		before, _ := fileHash(path)
		metrics := e.PersistenceStatus()
		identity, skip, err := e.PublishScan(ctx, s, false, true)
		info, statErr := os.Stat(path)
		if statErr != nil || skip {
			t.Fatal(statErr, skip)
		}
		c := e.SnapshotCapacity()
		if !tc.accept {
			var over *snapshotCapacityError
			after, er := fileHash(path)
			if er != nil || before != after || !errors.As(err, &over) || c.State != "write_failed" || c.Problem != "capacity" || e.PersistenceStatus()["failures"] != metrics["failures"]+1 {
				t.Fatalf("capacity rejection %+v %v", c, err)
			}
			t.Logf("expanded %d rejected: retained previous SHA and counted failure", tc.bytes)
			continue
		}
		if err != nil || c.LogicalBytes != tc.bytes || c.StoredBytes != info.Size() || c.Encoding != "gzip" || c.RequiresExtendedReader != (tc.bytes > 128<<20) || c.NearLimit != (tc.bytes*10 >= 9*c.WriteLimit) {
			t.Fatalf("capacity %+v %v", c, err)
		}
		read := New(e.Dir)
		loaded, hash, err := read.LoadWithDigest()
		read.Close()
		if err != nil || hash != identity || len(loaded.Findings) != len(s.Findings) {
			t.Fatalf("reload %v %d", err, len(loaded.Findings))
		}
		h := sha256.New()
		if err := WriteSnapshot(h, loaded); err != nil || hex.EncodeToString(h.Sum(nil)) != hash {
			t.Fatal("re-export mismatch", err)
		}
		t.Logf("rows=%d expanded=%d stored=%d near=%t extended=%t reload+export verified", len(s.Findings), tc.bytes, info.Size(), c.NearLimit, c.RequiresExtendedReader)
	}
}

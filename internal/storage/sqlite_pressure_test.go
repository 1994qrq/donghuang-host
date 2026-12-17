package storage

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestDatabaseOwnerRejectsSecondInstanceAndExternalDatabaseStaysUnchanged(t *testing.T) {
	ctx := context.Background()
	s := testRecords(t)
	if other, err := OpenRecords(ctx, s.db.path, false, DefaultDatabaseLimits()); err == nil {
		other.Close()
		t.Fatal("second writer owner was admitted")
	}
	path := filepath.Join(t.TempDir(), "other-application.sqlite")
	u := databaseURL(path)
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec("PRAGMA journal_mode=DELETE;CREATE TABLE important(body TEXT);INSERT INTO important VALUES('preserve exactly')")
	if err != nil {
		t.Fatal(err)
	}
	db.Close()
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if opened, err := OpenRecords(ctx, path, true, DefaultDatabaseLimits()); err == nil {
		opened.Close()
		t.Fatal("external application DB accepted")
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("foreign SQLite file changed before identity rejection")
	}
	for _, suffix := range []string{"-wal", "-shm"} {
		if _, err := os.Stat(path + suffix); !os.IsNotExist(err) {
			t.Fatal("foreign database journal mode changed")
		}
	}
}

func TestDatabaseSmallerBudgetPreservesReadAndReclamation(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "records.sqlite")
	s, err := OpenRecords(ctx, path, true, DatabaseLimits{DatabaseBytes: 4 << 20, WALBytes: 8 << 20})
	if err != nil {
		t.Fatal(err)
	}
	rows := []ColdRecord{}
	for i := int64(0); i < 24; i++ {
		rows = append(rows, ColdRecord{Ordinal: i, ID: "large", Body: bytes.Repeat([]byte("z"), 64<<10)})
	}
	id := seedRecords(t, s, 0, rows)
	if err = s.Publish(ctx, id); err != nil {
		t.Fatal(err)
	}
	next := seedRecords(t, s, id, nil)
	if err = s.Publish(ctx, next); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s, err = OpenRecords(ctx, path, false, DatabaseLimits{DatabaseBytes: 1 << 20, WALBytes: 8 << 20})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err = s.Get(ctx, id, "finding", "large"); err != nil {
		t.Fatalf("lowered budget hid existing evidence: %v", err)
	}
	if _, err = s.Stage(ctx, "vulnerabilities", next, nil); !errors.Is(err, ErrSpace) {
		t.Fatalf("over-budget write admitted: %v", err)
	}
	if _, err = s.DropBatch(ctx, id, 1); err != nil {
		t.Fatalf("over-budget reclamation rejected: %v", err)
	}
	h, err := s.db.Health(ctx)
	if err != nil || !h.OverBudget || h.FreePages < 1 {
		t.Fatalf("incorrect budget/freelist health: %+v %v", h, err)
	}
	for {
		more, err := s.DropBatch(ctx, id, 1)
		if err != nil {
			t.Fatal(err)
		}
		if !more {
			break
		}
	}
	if _, err = s.Stage(ctx, "vulnerabilities", next, []byte("reused free pages")); err != nil {
		t.Fatalf("free-page reclamation did not restore writes: %v", err)
	}
	h, err = s.db.Health(ctx)
	if err != nil || h.OverBudget || !h.FileOverBudget || h.LiveBytes > h.DatabaseLimit {
		t.Fatalf("live/file budgets conflated: %+v %v", h, err)
	}
	beforeBytes := h.DatabaseBytes
	if err = s.db.ReclaimPages(ctx, 16); err != nil {
		t.Fatal(err)
	}
	if err = s.db.checkpoint(ctx, true); err != nil {
		t.Fatal(err)
	}
	h, err = s.db.Health(ctx)
	if err != nil || h.DatabaseBytes >= beforeBytes {
		t.Fatalf("bounded incremental vacuum did not return space: %+v %v", h, err)
	}
}

func TestDatabaseFullIsVisibleAndInactiveEvidenceCanBePruned(t *testing.T) {
	ctx := context.Background()
	s, err := OpenRecords(ctx, filepath.Join(t.TempDir(), "full.sqlite"), true, DatabaseLimits{DatabaseBytes: 1 << 20, WALBytes: 8 << 20})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	id, err := s.StageToken(ctx, "vulnerabilities", 0, "known-build-token-for-recovery", nil)
	if err != nil {
		t.Fatal(err)
	}
	full := false
	for i := int64(0); i < 64; i++ {
		err = s.PutBatch(ctx, id, "finding", []ColdRecord{{Ordinal: i, ID: "large", Body: bytes.Repeat([]byte("x"), 64<<10)}})
		if errors.Is(err, ErrSpace) {
			full = true
			break
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if !full {
		t.Fatal("database page limit not enforced")
	}
	build, found, err := s.FindBuild(ctx, "vulnerabilities", "known-build-token-for-recovery")
	if err != nil || !found || build != id {
		t.Fatal("cannot reconcile build token")
	}
	count, last, err := s.StageProgress(ctx, id, "finding")
	if err != nil || count < 1 || last != count-1 {
		t.Fatalf("cannot reconcile committed batch: %d %d %v", count, last, err)
	}
	orphans, err := s.Inactive(ctx, "vulnerabilities", 0, 10)
	if err != nil || len(orphans) != 1 || orphans[0].ID != id || len(orphans[0].Header) != 0 {
		t.Fatalf("unrecoverable orphan: %+v %v", orphans, err)
	}
	if _, err = s.DropBatch(ctx, id, 1); err != nil {
		t.Fatalf("full database cannot prune: %v", err)
	}
}

func TestDatabasePinnedReaderStopsWALAdmissionAndRecovers(t *testing.T) {
	ctx := context.Background()
	s, err := OpenRecords(ctx, filepath.Join(t.TempDir(), "wal.sqlite"), true, DatabaseLimits{DatabaseBytes: 8 << 20, WALBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err = s.WorkingBatch(ctx, "journal", []WorkingRecord{{Key: "cursor", Body: []byte("known")}}); err != nil {
		t.Fatal(err)
	}
	tx, err := s.db.readers.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	var count int
	if err = tx.QueryRow("SELECT count(*) FROM working_records").Scan(&count); err != nil {
		t.Fatal(err)
	}
	pressure := false
	for i := 0; i < 100; i++ {
		err = s.WorkingBatch(ctx, "journal", []WorkingRecord{{Key: "cursor", Version: int64(i + 1), Body: bytes.Repeat([]byte{byte(i % 251)}, 16<<10)}})
		if errors.Is(err, ErrWALPressure) {
			pressure = true
			break
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if !pressure {
		t.Fatal("pinned WAL did not stop admission")
	}
	size, err := databaseFileSize(s.db.path + "-wal")
	if err != nil || size > s.db.limits.WALBytes {
		t.Fatalf("WAL exceeded independent budget: %d %v", size, err)
	}
	r, found, err := s.Working(ctx, "journal", "cursor")
	if err != nil || !found {
		t.Fatalf("WAL pressure hid records: %v", err)
	}
	tx.Rollback()
	if err = s.WorkingBatch(ctx, "journal", []WorkingRecord{{Key: "cursor", Version: r.Version, Body: []byte("resumed")}}); err != nil {
		t.Fatalf("write did not recover after reader released: %v", err)
	}
	if err = s.WorkingBatch(ctx, "journal", []WorkingRecord{{Key: "cursor", Version: r.Version + 1, Delete: true}}); err != nil {
		t.Fatalf("bounded CAS delete failed: %v", err)
	}
}

func TestDatabaseFailedCommitCannotPoisonNextWriter(t *testing.T) {
	s := testRecords(t)
	err := s.db.Update(context.Background(), 128, func(ctx context.Context, tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "PRAGMA defer_foreign_keys=ON"); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, "INSERT INTO cold_records VALUES(987654321,'finding',0,'id','','',0,X'',X'00')")
		return err
	})
	var uncertain *CommitUncertain
	if !errors.As(err, &uncertain) {
		t.Fatalf("expected failed deferred-FK commit: %v", err)
	}
	if err = s.WorkingBatch(context.Background(), "journal", []WorkingRecord{{Key: "after-failure", Body: []byte("durable")}}); err != nil {
		t.Fatalf("failed commit poisoned writer: %v", err)
	}
}

func TestDatabaseInitializationPublishesOnlyCompleteSchema(t *testing.T) {
	path := filepath.Join(t.TempDir(), "atomic.sqlite")
	failure := errors.New("initial schema failed")
	_, err := openDatabase(context.Background(), path, true, DefaultDatabaseLimits(), func(ctx context.Context, tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "CREATE TABLE partial(id INTEGER)"); err != nil {
			return err
		}
		return failure
	})
	if !errors.Is(err, failure) {
		t.Fatalf("initialization failure lost: %v", err)
	}
	if _, err = os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("failed schema occupied official DB path")
	}
	s, err := OpenRecords(context.Background(), path, true, DefaultDatabaseLimits())
	if err != nil {
		t.Fatalf("failed initialization not recoverable: %v", err)
	}
	s.Close()
	files, err := filepath.Glob(path + ".init-*")
	if err != nil || len(files) != 0 {
		t.Fatalf("temporary initialization files leaked: %v %v", files, err)
	}
}

func TestDatabaseOversizedTransactionIsPermanentBudgetError(t *testing.T) {
	s, err := OpenRecords(context.Background(), filepath.Join(t.TempDir(), "budget.sqlite"), true, DatabaseLimits{DatabaseBytes: 8 << 20, WALBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	err = s.WorkingBatch(context.Background(), "journal", []WorkingRecord{{Key: "too-large", Body: bytes.Repeat([]byte("x"), 256<<10)}})
	if !errors.Is(err, ErrTransactionBudget) || errors.Is(err, ErrWALPressure) {
		t.Fatalf("oversized transaction masqueraded as temporary pressure: %v", err)
	}
}

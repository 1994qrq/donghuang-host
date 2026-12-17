package storage

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func testRecords(t *testing.T) *RecordStore {
	t.Helper()
	s, err := OpenRecords(context.Background(), filepath.Join(t.TempDir(), "records.sqlite"), true, DefaultDatabaseLimits())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func seedRecords(t *testing.T, s *RecordStore, base int64, records []ColdRecord) int64 {
	t.Helper()
	ctx := context.Background()
	id, err := s.Stage(ctx, "vulnerabilities", base, []byte(`{"state":"completed"}`))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < len(records); i += 32 {
		end := i + 32
		if end > len(records) {
			end = len(records)
		}
		if err = s.PutBatch(ctx, id, "finding", records[i:end]); err != nil {
			t.Fatal(err)
		}
	}
	if err = s.Seal(ctx, id, map[string]int64{"finding": int64(len(records))}); err != nil {
		t.Fatal(err)
	}
	return id
}

func TestRecordsGenerationAtomicPublicationAndStablePages(t *testing.T) {
	s := testRecords(t)
	ctx := context.Background()
	rows := []ColdRecord{}
	for i := 0; i < 70; i++ {
		rows = append(rows, ColdRecord{Ordinal: int64(i), ID: "duplicate", Head: []byte(strconv.Itoa(i)), Body: []byte(strings.Repeat(strconv.Itoa(i), 20))})
	}
	id := seedRecords(t, s, 0, rows)
	if _, found, err := s.Active(ctx, "vulnerabilities"); err != nil || found {
		t.Fatalf("unpublished active: %v %v", found, err)
	}
	if _, err := s.Get(ctx, id, "finding", "duplicate"); !errors.Is(err, ErrGeneration) {
		t.Fatalf("sealed record leaked: %v", err)
	}
	if err := s.Publish(ctx, id); err != nil {
		t.Fatal(err)
	}
	first, err := s.Get(ctx, id, "finding", "duplicate")
	if err != nil || first.Ordinal != 0 {
		t.Fatalf("duplicate IDs lost ordinal semantics: %+v %v", first, err)
	}
	if err = s.PutBatch(ctx, id, "finding", []ColdRecord{{Ordinal: 70}}); !errors.Is(err, ErrGeneration) {
		t.Fatalf("published generation is mutable: %v", err)
	}
	next := seedRecords(t, s, id, nil)
	if err = s.Publish(ctx, next); err != nil {
		t.Fatal(err)
	}
	// Pagination stays on the original generation across the active switch.
	after, seen := int64(-1), 0
	for {
		page, err := s.Page(ctx, id, "finding", after, 13, false)
		if err != nil {
			t.Fatal(err)
		}
		for _, record := range page.Records {
			if record.Ordinal != int64(seen) || len(record.Body) != 0 {
				t.Fatalf("wrong ordinal/body on head page: %+v", record)
			}
			seen++
		}
		after = page.After
		if !page.More {
			break
		}
	}
	if seen != 70 {
		t.Fatalf("lost records: %d", seen)
	}
	if _, err = s.DropBatch(ctx, next, 32); err == nil {
		t.Fatal("active generation was retired")
	}
	if more, err := s.DropBatch(ctx, id, 32); err != nil || !more {
		t.Fatalf("bounded prune: %v %v", more, err)
	}
	if _, err = s.Page(ctx, id, "finding", -1, 10, false); !errors.Is(err, ErrGeneration) {
		t.Fatalf("retired generation became partial successful page: %v", err)
	}
}

func TestRecordsSealAndCASRejectIncompleteOrStalePublication(t *testing.T) {
	s := testRecords(t)
	ctx := context.Background()
	id, err := s.Stage(ctx, "vulnerabilities", 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.PutBatch(ctx, id, "finding", []ColdRecord{{Ordinal: 1, ID: "hole"}}); err != nil {
		t.Fatal(err)
	}
	if err = s.Seal(ctx, id, map[string]int64{"finding": 1}); err == nil {
		t.Fatal("non-contiguous generation sealed")
	}
	if err = s.Publish(ctx, id); !errors.Is(err, ErrGeneration) {
		t.Fatalf("incomplete generation published: %v", err)
	}
	a, b := seedRecords(t, s, 0, nil), seedRecords(t, s, 0, nil)
	if err = s.Publish(ctx, a); err != nil {
		t.Fatal(err)
	}
	if err = s.Publish(ctx, b); !errors.Is(err, ErrGeneration) {
		t.Fatalf("stale generation published: %v", err)
	}
}

func TestWorkingBatchRollsBackEventsAndCursorTogether(t *testing.T) {
	s := testRecords(t)
	ctx := context.Background()
	if err := s.WorkingBatch(ctx, "journal", []WorkingRecord{{Key: "cursor", Body: []byte("old")}}); err != nil {
		t.Fatal(err)
	}
	err := s.WorkingBatch(ctx, "journal", []WorkingRecord{{Key: "event-1", Body: []byte("evidence")}, {Key: "cursor", Version: 99, Body: []byte("new")}})
	if !errors.Is(err, ErrGeneration) {
		t.Fatal(err)
	}
	if _, found, err := s.Working(ctx, "journal", "event-1"); err != nil || found {
		t.Fatalf("partial event committed: %v %v", found, err)
	}
	if err = s.WorkingBatch(ctx, "journal", []WorkingRecord{{Key: "event-1", Body: []byte("evidence")}, {Key: "cursor", Version: 1, Body: []byte("new")}}); err != nil {
		t.Fatal(err)
	}
	r, found, err := s.Working(ctx, "journal", "cursor")
	if err != nil || !found || r.Version != 2 || string(r.Body) != "new" {
		t.Fatalf("wrong cursor: %+v %v %v", r, found, err)
	}
}

func TestDatabaseConnectionReplacementRetainsLimitsAndCancellation(t *testing.T) {
	s := testRecords(t)
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		cancelCtx, cancel := context.WithTimeout(ctx, 20*time.Millisecond)
		started := time.Now()
		err := s.db.Read(cancelCtx, func(ctx context.Context, tx *sql.Tx) error {
			var n int
			return tx.QueryRowContext(ctx, `WITH RECURSIVE c(x) AS (VALUES(0) UNION ALL SELECT x+1 FROM c WHERE x<1000000000) SELECT sum(x) FROM c`).Scan(&n)
		})
		cancel()
		if err == nil || time.Since(started) > time.Second {
			t.Fatalf("cancellation not bounded: %v %v", err, time.Since(started))
		}
		// Explicitly replace physical pool connections as well as cancellation.
		s.db.readers.SetMaxIdleConns(0)
		s.db.writer.SetMaxIdleConns(0)
		err = s.db.Read(ctx, func(ctx context.Context, tx *sql.Tx) error {
			pages, err := queryDatabaseInteger(ctx, tx, "max_page_count")
			if err != nil || pages != s.db.limits.DatabaseBytes/4096 {
				return errors.New("replacement lost max_page_count")
			}
			only, err := queryDatabaseInteger(ctx, tx, "query_only")
			if err != nil || only != 1 {
				return errors.New("replacement lost read-only enforcement")
			}
			if _, err = tx.ExecContext(ctx, "DELETE FROM working_records"); err == nil {
				return errors.New("read connection permitted mutation")
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		if err = s.db.Update(ctx, 0, func(ctx context.Context, tx *sql.Tx) error {
			pages, err := queryDatabaseInteger(ctx, tx, "max_page_count")
			if pages != s.db.limits.DatabaseBytes/4096 && err == nil {
				return errors.New("writer replacement lost limit")
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
}

func TestDatabaseDoesNotReplaceDamagedOrFutureHistory(t *testing.T) {
	ctx := context.Background()
	for _, content := range [][]byte{{}, bytes.Repeat([]byte("not a database"), 32)} {
		path := filepath.Join(t.TempDir(), "broken.sqlite")
		if err := os.WriteFile(path, content, 0600); err != nil {
			t.Fatal(err)
		}
		if db, err := OpenRecords(ctx, path, true, DefaultDatabaseLimits()); err == nil {
			db.Close()
			t.Fatal("damaged file accepted as fresh")
		}
		after, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(content, after) {
			t.Fatal("damaged original changed")
		}
	}
	path := filepath.Join(t.TempDir(), "missing.sqlite")
	if err := os.WriteFile(path+"-wal", []byte("preserve"), 0600); err != nil {
		t.Fatal(err)
	}
	if db, err := OpenRecords(ctx, path, true, DefaultDatabaseLimits()); err == nil {
		db.Close()
		t.Fatal("orphaned WAL erased by new database")
	}
	s := testRecords(t)
	if err := s.db.Update(ctx, 0, func(ctx context.Context, tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, "UPDATE record_schema SET version=999")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	name := s.db.path
	s.Close()
	if db, err := OpenRecords(ctx, name, true, DefaultDatabaseLimits()); err == nil {
		db.Close()
		t.Fatal("future schema accepted")
	}
}

func TestRecordsRecoverAbruptExitWithoutPartialPublication(t *testing.T) {
	if mode := os.Getenv("DONGHUANG_STORAGE_CRASH_CHILD"); mode != "" {
		ctx := context.Background()
		if mode == "initializing" {
			_, _ = openDatabase(ctx, os.Getenv("DONGHUANG_STORAGE_CRASH_PATH"), true, DefaultDatabaseLimits(), func(ctx context.Context, tx *sql.Tx) error {
				_, err := tx.ExecContext(ctx, "CREATE TABLE unfinished(id INTEGER)")
				if err != nil {
					t.Fatal(err)
				}
				os.Exit(0)
				return nil
			})
			os.Exit(2)
		}
		s, err := OpenRecords(ctx, os.Getenv("DONGHUANG_STORAGE_CRASH_PATH"), false, DefaultDatabaseLimits())
		if err != nil {
			t.Fatal(err)
		}
		g, found, err := s.Active(ctx, "vulnerabilities")
		if err != nil || !found {
			t.Fatal("missing original")
		}
		next := seedRecords(t, s, g.ID, []ColdRecord{{Ordinal: 0, ID: "new", Body: []byte("new evidence")}})
		if mode == "after" {
			if err := s.Publish(ctx, next); err != nil {
				t.Fatal(err)
			}
		}
		_ = s.db.Update(ctx, 128, func(ctx context.Context, tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, "INSERT INTO working_records VALUES('journal','uncommitted',1,X'00')"); err != nil {
				t.Fatal(err)
			}
			os.Exit(0) // no deferred rollback/DB close/checkpoint runs
			return nil
		})
		os.Exit(2)
	}
	t.Run("initialization", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "new.sqlite")
		cmd := exec.Command(os.Args[0], "-test.run=^TestRecordsRecoverAbruptExitWithoutPartialPublication$")
		cmd.Env = append(os.Environ(), "DONGHUANG_STORAGE_CRASH_CHILD=initializing", "DONGHUANG_STORAGE_CRASH_PATH="+path)
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("init crash child: %v %s", err, output)
		}
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatal("interrupted initialization published an official DB")
		}
		recovered, err := OpenRecords(context.Background(), path, true, DefaultDatabaseLimits())
		if err != nil {
			t.Fatal(err)
		}
		defer recovered.Close()
		left, err := filepath.Glob(path + ".init-*")
		if err != nil || len(left) != 0 {
			t.Fatalf("interrupted initialization leftovers not reclaimed: %v %v", left, err)
		}
	})
	for _, mode := range []string{"before", "after"} {
		t.Run(mode, func(t *testing.T) {
			s := testRecords(t)
			ctx := context.Background()
			old := seedRecords(t, s, 0, []ColdRecord{{Ordinal: 0, ID: "old", Body: []byte("old evidence")}})
			if err := s.Publish(ctx, old); err != nil {
				t.Fatal(err)
			}
			path := s.db.path
			s.Close()
			cmd := exec.Command(os.Args[0], "-test.run=^TestRecordsRecoverAbruptExitWithoutPartialPublication$")
			cmd.Env = append(os.Environ(), "DONGHUANG_STORAGE_CRASH_CHILD="+mode, "DONGHUANG_STORAGE_CRASH_PATH="+path)
			if output, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("crash child: %v %s", err, output)
			}
			recovered, err := OpenRecords(ctx, path, false, DefaultDatabaseLimits())
			if err != nil {
				t.Fatal(err)
			}
			defer recovered.Close()
			g, found, err := recovered.Active(ctx, "vulnerabilities")
			if err != nil || !found || mode == "before" && g.ID != old || mode == "after" && g.ID == old {
				t.Fatalf("torn generation: %+v %v %v", g, found, err)
			}
			if _, found, err := recovered.Working(ctx, "journal", "uncommitted"); err != nil || found {
				t.Fatalf("uncommitted write survived: %v %v", found, err)
			}
		})
	}
}

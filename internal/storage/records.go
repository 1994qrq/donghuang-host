package storage

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

const recordSchemaVersion = 1
const maxRecordBody = 2 << 20
const maxRecordHead = 32 << 10
const maxRecordBatch = 32
const maxRecordPageBytes = 4 << 20

var ErrGeneration = errors.New("证据代际已变化或尚未发布，请重新读取；不能据此确认问题消失")
var ErrRecordAbsent = errors.New("此代证据中没有该记录")

// RecordStore is a shared cold-record format. Generation ids are immutable and
// readers address one explicit generation. Domain adapters own semantics, e.g.
// vulnerability status, runtime proofs and event/cursor transaction boundaries.
type RecordStore struct{ db *Database }

// OpenRecords initializes schema only for an explicitly created empty store.
// An existing database missing meta/tables or with a newer version is an error.
func OpenRecords(ctx context.Context, path string, create bool, limits DatabaseLimits) (*RecordStore, error) {
	db, err := openDatabase(ctx, path, create, limits, func(ctx context.Context, tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `
CREATE TABLE record_schema(singleton INTEGER PRIMARY KEY CHECK(singleton=1),version INTEGER NOT NULL);
INSERT INTO record_schema VALUES(1,1);
CREATE TABLE generations(
 id INTEGER PRIMARY KEY AUTOINCREMENT, domain TEXT NOT NULL, base INTEGER NOT NULL, build_token TEXT NOT NULL UNIQUE,
 state TEXT NOT NULL CHECK(state IN ('staging','sealed','ready','retired')),
 header BLOB NOT NULL, counts BLOB NOT NULL DEFAULT '{}');
CREATE TABLE active_domains(domain TEXT PRIMARY KEY, generation INTEGER NOT NULL REFERENCES generations(id));
CREATE TABLE cold_records(
 generation INTEGER NOT NULL REFERENCES generations(id), kind TEXT NOT NULL,
 ordinal INTEGER NOT NULL CHECK(ordinal>=0), record_id TEXT NOT NULL,
 group_key TEXT NOT NULL, status TEXT NOT NULL, priority INTEGER NOT NULL,
 head BLOB NOT NULL, body BLOB NOT NULL,
 PRIMARY KEY(generation,kind,ordinal));
CREATE INDEX cold_id ON cold_records(generation,kind,record_id,ordinal);
CREATE INDEX cold_group ON cold_records(generation,kind,group_key,ordinal);
CREATE INDEX cold_status ON cold_records(generation,kind,status,priority DESC,ordinal);
CREATE TABLE working_records(domain TEXT NOT NULL,record_key TEXT NOT NULL,version INTEGER NOT NULL,body BLOB NOT NULL,PRIMARY KEY(domain,record_key));
`)
		return err
	})
	if err != nil {
		return nil, err
	}
	s := &RecordStore{db: db}
	if err == nil {
		err = db.Read(ctx, func(ctx context.Context, conn *sql.Tx) error {
			var version int
			if err := conn.QueryRowContext(ctx, "SELECT version FROM record_schema WHERE singleton=1").Scan(&version); err != nil {
				return fmt.Errorf("证据库元数据不可读：%w", err)
			}
			if version != recordSchemaVersion {
				return fmt.Errorf("证据库版本%d不受支持，当前支持%d", version, recordSchemaVersion)
			}
			// Referential/header checks are bounded by number of domains, not bodies.
			var invalid int
			if err := conn.QueryRowContext(ctx, `SELECT count(*) FROM active_domains a LEFT JOIN generations g ON a.generation=g.id WHERE g.id IS NULL OR g.domain<>a.domain OR g.state<>'ready'`).Scan(&invalid); err != nil {
				return err
			}
			if invalid != 0 {
				return errors.New("证据库当前代指针不完整，未将历史视为空数据")
			}
			return nil
		})
	}
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

func (s *RecordStore) Close() error { return s.db.Close() }

type Generation struct {
	ID     int64  `json:"id"`
	Base   int64  `json:"base"`
	Domain string `json:"domain"`
	State  string `json:"state"`
	Header []byte `json:"-"`
	Counts []byte `json:"-"`
}

type ColdRecord struct {
	Ordinal  int64
	ID       string
	Group    string
	Status   string
	Priority int
	Head     []byte
	Body     []byte
}

func validRecordName(s string) bool {
	if len(s) < 1 || len(s) > 64 {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_' || r == '-') {
			return false
		}
	}
	return true
}

// Active returns absent only for a domain which never had a published generation.
func (s *RecordStore) Active(ctx context.Context, domain string) (Generation, bool, error) {
	var g Generation
	if !validRecordName(domain) {
		return g, false, errors.New("证据域无效")
	}
	err := s.db.Read(ctx, func(ctx context.Context, c *sql.Tx) error {
		err := c.QueryRowContext(ctx, `SELECT g.id,g.base,g.domain,g.state,g.header,g.counts FROM active_domains a LEFT JOIN generations g ON a.generation=g.id WHERE a.domain=?`, domain).Scan(&g.ID, &g.Base, &g.Domain, &g.State, &g.Header, &g.Counts)
		if err == nil && (g.State != "ready" || g.Domain != domain) {
			return errors.New("证据库当前代指针无效")
		}
		return err
	})
	if errors.Is(err, sql.ErrNoRows) {
		return g, false, nil
	}
	return g, err == nil, err
}

func (s *RecordStore) Stage(ctx context.Context, domain string, base int64, header []byte) (int64, error) {
	return s.StageToken(ctx, domain, base, fmt.Sprintf("%x", randomBuildToken()), header)
}

func randomBuildToken() [16]byte {
	var token [16]byte
	if _, err := rand.Read(token[:]); err != nil {
		panic(err) // crypto/rand.Read is documented to always fill or crash
	}
	return token
}

// StageToken permits reconciliation after an unacknowledged commit. A task
// persists its token before admission, then can find the exact generation.
func (s *RecordStore) StageToken(ctx context.Context, domain string, base int64, token string, header []byte) (int64, error) {
	if !validRecordName(domain) || base < 0 || len(header) > maxRecordBody || len(token) < 16 || len(token) > 128 {
		return 0, errors.New("暂存证据头无效或超过预算")
	}
	var id int64
	err := s.db.Update(ctx, int64(len(header)), func(ctx context.Context, tx *sql.Tx) error {
		if err := requireActive(ctx, tx, domain, base); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, "INSERT INTO generations(domain,base,build_token,state,header) VALUES(?,?,?,'staging',?)", domain, base, token, nonNilBytes(header))
		if err != nil {
			return err
		}
		id, err = res.LastInsertId()
		return err
	})
	return id, err
}

func (s *RecordStore) SetStageHeader(ctx context.Context, generation int64, header []byte) error {
	if len(header) > maxRecordBody {
		return errors.New("暂存证据头超过预算")
	}
	return s.db.Update(ctx, int64(len(header)), func(ctx context.Context, tx *sql.Tx) error {
		if err := requireGeneration(ctx, tx, generation, "staging"); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, "UPDATE generations SET header=? WHERE id=?", nonNilBytes(header), generation)
		return err
	})
}

func (s *RecordStore) Generation(ctx context.Context, id int64) (Generation, error) {
	var g Generation
	err := s.db.Read(ctx, func(ctx context.Context, tx *sql.Tx) error {
		err := tx.QueryRowContext(ctx, "SELECT id,base,domain,state,header,counts FROM generations WHERE id=?", id).Scan(&g.ID, &g.Base, &g.Domain, &g.State, &g.Header, &g.Counts)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrGeneration
		}
		return err
	})
	return g, err
}

func (s *RecordStore) FindBuild(ctx context.Context, domain, token string) (int64, bool, error) {
	var id int64
	err := s.db.Read(ctx, func(ctx context.Context, tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, "SELECT id FROM generations WHERE domain=? AND build_token=?", domain, token).Scan(&id)
	})
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	return id, err == nil, err
}

// Inactive lists bounded lightweight candidates, including interrupted staging
// and retirement. A task's pinned base/build ids must be excluded by its owner
// before reclamation. This list alone is not permission to delete live tasks.
func (s *RecordStore) Inactive(ctx context.Context, domain string, after int64, limit int) ([]Generation, error) {
	if !validRecordName(domain) || after < 0 || limit < 1 || limit > 128 {
		return nil, errors.New("证据代枚举参数无效")
	}
	result := []Generation{}
	err := s.db.Read(ctx, func(ctx context.Context, tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT id,base,domain,state FROM generations WHERE domain=? AND id>? AND id NOT IN (SELECT generation FROM active_domains) ORDER BY id LIMIT ?`, domain, after, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var g Generation
			if err = rows.Scan(&g.ID, &g.Base, &g.Domain, &g.State); err != nil {
				return err
			}
			result = append(result, g)
		}
		return rows.Err()
	})
	return result, err
}

func (s *RecordStore) StageProgress(ctx context.Context, id int64, kind string) (int64, int64, error) {
	if !validRecordName(kind) {
		return 0, 0, errors.New("证据类型无效")
	}
	var count, last int64
	err := s.db.Read(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if err := requireGeneration(ctx, tx, id, "staging", "sealed", "ready"); err != nil {
			return err
		}
		return tx.QueryRowContext(ctx, "SELECT count(*),coalesce(max(ordinal),-1) FROM cold_records WHERE generation=? AND kind=?", id, kind).Scan(&count, &last)
	})
	return count, last, err
}

func requireActive(ctx context.Context, tx *sql.Tx, domain string, expected int64) error {
	var id int64
	err := tx.QueryRowContext(ctx, "SELECT generation FROM active_domains WHERE domain=?", domain).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) && expected == 0 {
		return nil
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if err != nil || id != expected {
		return ErrGeneration
	}
	return nil
}

func requireGeneration(ctx context.Context, conn interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, id int64, states ...string) error {
	var state string
	err := conn.QueryRowContext(ctx, "SELECT state FROM generations WHERE id=?", id).Scan(&state)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrGeneration
	}
	if err != nil {
		return err
	}
	for _, allowed := range states {
		if state == allowed {
			return nil
		}
	}
	return ErrGeneration
}

// PutBatch is bounded by both row count and encoded bytes. Ordinal is the unique
// row identity: source Finding.ID is deliberately NOT unique. Duplicate ordinal
// is an error instead of silently replacing evidence during resume/replay.
func (s *RecordStore) PutBatch(ctx context.Context, generation int64, kind string, records []ColdRecord) error {
	if generation < 1 || !validRecordName(kind) || len(records) < 1 || len(records) > maxRecordBatch {
		return errors.New("证据批次无效")
	}
	size := int64(0)
	for _, r := range records {
		if r.Ordinal < 0 || len(r.ID) > 512 || len(r.Group) > 1024 || len(r.Status) > 128 || len(r.Head) > maxRecordHead || len(r.Body) > maxRecordBody {
			return errors.New("证据记录无效或超过预算")
		}
		size += int64(len(r.ID) + len(r.Group) + len(r.Status) + len(r.Head) + len(r.Body) + 128)
	}
	return s.db.Update(ctx, size, func(ctx context.Context, tx *sql.Tx) error {
		if err := requireGeneration(ctx, tx, generation, "staging"); err != nil {
			return err
		}
		stmt, err := tx.PrepareContext(ctx, `INSERT INTO cold_records(generation,kind,ordinal,record_id,group_key,status,priority,head,body) VALUES(?,?,?,?,?,?,?,?,?)`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		for _, r := range records {
			if _, err = stmt.ExecContext(ctx, generation, kind, r.Ordinal, r.ID, r.Group, r.Status, r.Priority, nonNilBytes(r.Head), nonNilBytes(r.Body)); err != nil {
				return err
			}
		}
		return nil
	})
}

func nonNilBytes(b []byte) []byte {
	if b == nil {
		return []byte{}
	}
	return b
}

// Seal verifies row counts and contiguous ordinals for every kind before making
// a generation immutable. Counts are supplied by the domain's validated writer.
func (s *RecordStore) Seal(ctx context.Context, generation int64, expected map[string]int64) error {
	if len(expected) > 64 {
		return errors.New("证据校验头超过预算")
	}
	for kind, count := range expected {
		if !validRecordName(kind) || count < 0 {
			return errors.New("证据校验计数无效")
		}
	}
	counts, err := json.Marshal(expected)
	if err != nil {
		return err
	}
	return s.db.Update(ctx, int64(len(counts)), func(ctx context.Context, tx *sql.Tx) error {
		if err := requireGeneration(ctx, tx, generation, "staging"); err != nil {
			return err
		}
		rows, err := tx.QueryContext(ctx, "SELECT kind,count(*),min(ordinal),max(ordinal) FROM cold_records WHERE generation=? GROUP BY kind", generation)
		if err != nil {
			return err
		}
		seen := map[string]bool{}
		for rows.Next() {
			var kind string
			var count, first, last int64
			if err = rows.Scan(&kind, &count, &first, &last); err != nil {
				break
			}
			want, ok := expected[kind]
			if !ok || count != want || first != 0 || last != count-1 {
				err = errors.New("证据暂存记录不完整或顺序不连续")
				break
			}
			seen[kind] = true
		}
		rowErr := rows.Err()
		_ = rows.Close()
		if err != nil || rowErr != nil {
			return errors.Join(err, rowErr)
		}
		for kind, count := range expected {
			if count > 0 && !seen[kind] {
				return errors.New("证据暂存记录缺失")
			}
		}
		_, err = tx.ExecContext(ctx, "UPDATE generations SET state='sealed',counts=? WHERE id=? AND state='staging'", nonNilBytes(counts), generation)
		return err
	})
}

// Publish makes completion and active-pointer CAS one durable transaction.
// Old immutable generations stay readable until explicitly retired and pruned.
func (s *RecordStore) Publish(ctx context.Context, generation int64) error {
	return s.PublishBound(ctx, generation, "", 0)
}

func (s *RecordStore) PublishBound(ctx context.Context, generation int64, inputDomain string, inputGeneration int64) error {
	if inputDomain == "" {
		return s.PublishWithInputs(ctx, generation)
	}
	return s.PublishWithInputs(ctx, generation, DomainGeneration{Domain: inputDomain, ID: inputGeneration})
}

type DomainGeneration struct {
	Domain string
	ID     int64
}

func (s *RecordStore) PublishWithInputs(ctx context.Context, generation int64, inputs ...DomainGeneration) error {
	for _, input := range inputs {
		if !validRecordName(input.Domain) || input.ID < 1 {
			return ErrGeneration
		}
	}
	return s.db.Update(ctx, 0, func(ctx context.Context, tx *sql.Tx) error {
		if err := requireGeneration(ctx, tx, generation, "sealed"); err != nil {
			return err
		}
		var domain string
		var base int64
		if err := tx.QueryRowContext(ctx, "SELECT domain,base FROM generations WHERE id=?", generation).Scan(&domain, &base); err != nil {
			return err
		}
		if err := requireActive(ctx, tx, domain, base); err != nil {
			return err
		}
		for _, input := range inputs {
			if err := requireActive(ctx, tx, input.Domain, input.ID); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, "UPDATE generations SET state='ready' WHERE id=?", generation); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, "INSERT INTO active_domains(domain,generation) VALUES(?,?) ON CONFLICT(domain) DO UPDATE SET generation=excluded.generation", domain, generation)
		return err
	})
}

// Readable defaults to published generations. A domain building a derived view
// may explicitly read its sealed staging generation before publication.
func (s *RecordStore) Get(ctx context.Context, generation int64, kind, id string) (ColdRecord, error) {
	var r ColdRecord
	if !validRecordName(kind) || len(id) > 512 || generation < 1 {
		return r, errors.New("证据查询参数无效")
	}
	err := s.db.Read(ctx, func(ctx context.Context, c *sql.Tx) error {
		if err := requireGeneration(ctx, c, generation, "ready"); err != nil {
			return err
		}
		err := c.QueryRowContext(ctx, "SELECT ordinal,record_id,group_key,status,priority,head,body FROM cold_records WHERE generation=? AND kind=? AND record_id=? ORDER BY ordinal LIMIT 1", generation, kind, id).Scan(&r.Ordinal, &r.ID, &r.Group, &r.Status, &r.Priority, &r.Head, &r.Body)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrRecordAbsent
		}
		return err
	})
	return r, err
}

type RecordPage struct {
	Records []ColdRecord
	After   int64
	More    bool
}

// Page uses keyset ordinal cursors. Each page is bound to an explicit generation
// and has both a record limit and an encoded-byte limit, including cold bodies.
// Pass bodies=false for headers/indices; bodies are then never fetched from DB.
func (s *RecordStore) Page(ctx context.Context, generation int64, kind string, after int64, limit int, bodies bool) (RecordPage, error) {
	return s.page(ctx, generation, kind, after, limit, bodies, false, "", "", "")
}

// StagedPage is explicit background-job access to a sealed generation. Normal
// readers cannot observe it through Page/Get before Publish succeeds.
func (s *RecordStore) StagedPage(ctx context.Context, generation int64, kind string, after int64, limit int, bodies bool) (RecordPage, error) {
	return s.page(ctx, generation, kind, after, limit, bodies, true, "", "", "")
}

// PageByHeadMember selects by a string in a top-level header array, without
// fetching bodies for nonmatching records. Each page requires the active input.
func (s *RecordStore) PageByHeadMember(ctx context.Context, input DomainGeneration, kind, array, member string, after int64, limit int) (RecordPage, error) {
	if !validRecordName(input.Domain) || !validRecordName(array) || member == "" || len(member) > 512 || strings.ContainsRune(member, 0) {
		return RecordPage{}, ErrProjectionQuery
	}
	return s.page(ctx, input.ID, kind, after, limit, true, false, input.Domain, array, member)
}

func (s *RecordStore) page(ctx context.Context, generation int64, kind string, after int64, limit int, bodies, sealed bool, domain, array, member string) (RecordPage, error) {
	p := RecordPage{Records: []ColdRecord{}, After: after}
	if generation < 1 || !validRecordName(kind) || after < -1 || limit < 1 || limit > 256 {
		return p, errors.New("证据分页参数无效")
	}
	err := s.db.Read(ctx, func(ctx context.Context, c *sql.Tx) error {
		p = RecordPage{Records: []ColdRecord{}, After: after}
		if domain != "" {
			if err := requireActive(ctx, c, domain, generation); err != nil {
				return err
			}
		}
		states := []string{"ready"}
		if sealed {
			states = append(states, "sealed")
		}
		if err := requireGeneration(ctx, c, generation, states...); err != nil {
			return err
		}
		body := "X''"
		if bodies {
			body = "body"
		}
		where := " WHERE generation=? AND kind=? AND ordinal>?"
		args := []any{generation, kind, after}
		if array != "" {
			where += " AND EXISTS(SELECT 1 FROM json_each(CAST(cold_records.head AS TEXT),?) WHERE type='text' AND value=?)"
			args = append(args, "$."+array, member)
		}
		rows, err := c.QueryContext(ctx, "SELECT ordinal,record_id,group_key,status,priority,head,"+body+" FROM cold_records"+where+" ORDER BY ordinal LIMIT ?", append(args, limit+1)...)
		if err != nil {
			return err
		}
		defer rows.Close()
		bytes := 0
		for rows.Next() {
			var r ColdRecord
			if err = rows.Scan(&r.Ordinal, &r.ID, &r.Group, &r.Status, &r.Priority, &r.Head, &r.Body); err != nil {
				return err
			}
			if len(p.Records) == limit || bytes+len(r.Head)+len(r.Body)+len(r.ID)+len(r.Group)+len(r.Status) > maxRecordPageBytes {
				p.More = true
				break
			}
			bytes += len(r.Head) + len(r.Body) + len(r.ID) + len(r.Group) + len(r.Status)
			p.Records = append(p.Records, r)
			p.After = r.Ordinal
		}
		return rows.Err()
	})
	if err != nil {
		return RecordPage{}, err // never return a partial-success page on I/O failure
	}
	return p, nil
}

// DropBatch invalidates the generation before deleting at most one bounded
// batch. Existing cursors then return ErrGeneration instead of truncated pages.
// Space is reused by future inserts; no implicit whole-database VACUUM occurs.
func (s *RecordStore) DropBatch(ctx context.Context, generation int64, limit int) (bool, error) {
	if generation < 1 || limit < 1 || limit > 32 {
		return false, errors.New("证据回收批次无效")
	}
	more := false
	// secure_delete=OFF avoids rewriting deleted cold payload pages. Recovery
	// mutates only a small bounded number of index/freelist pages per batch.
	err := s.db.update(ctx, 64<<10, true, func(ctx context.Context, tx *sql.Tx) error {
		var active int
		if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM active_domains WHERE generation=?", generation).Scan(&active); err != nil {
			return err
		}
		if active != 0 {
			return errors.New("不能回收当前证据代")
		}
		if _, err := tx.ExecContext(ctx, "UPDATE generations SET state='retired' WHERE id=?", generation); err != nil {
			return err
		}
		// Deletion has an encoded-byte budget too. A row may be larger than the
		// usual batch target, in which case it is deleted on its own.
		rows, err := tx.QueryContext(ctx, "SELECT rowid,length(body)+length(head)+length(record_id)+length(group_key)+length(status)+128 FROM cold_records WHERE generation=? LIMIT ?", generation, limit)
		if err != nil {
			return err
		}
		ids := []int64{}
		bytes := int64(0)
		for rows.Next() {
			var id, size int64
			if err = rows.Scan(&id, &size); err != nil {
				break
			}
			if bytes+size > 1<<20 && len(ids) > 0 {
				break
			}
			ids = append(ids, id)
			bytes += size
		}
		rowErr := rows.Err()
		_ = rows.Close()
		if err != nil || rowErr != nil {
			return errors.Join(err, rowErr)
		}
		for _, id := range ids {
			if _, err := tx.ExecContext(ctx, "DELETE FROM cold_records WHERE rowid=?", id); err != nil {
				return err
			}
		}
		if bytes > maxDatabaseTransaction {
			return errors.New("证据回收记录超过事务预算")
		}
		var remains int
		if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM cold_records WHERE generation=?)", generation).Scan(&remains); err != nil {
			return err
		}
		more = remains != 0
		if !more {
			_, err := tx.ExecContext(ctx, "DELETE FROM generations WHERE id=?", generation)
			return err
		}
		return nil
	})
	return more, err
}

type WorkingRecord struct {
	Key     string
	Version int64
	Body    []byte
	Delete  bool
}

// WorkingBatch is for small runtime receipts/control heads. B3 domain adapters
// commit events and their cursor through ONE call, never separate transactions.
// Versions are compare-and-swap tokens; 0 means absent, successful writes add 1.
func (s *RecordStore) WorkingBatch(ctx context.Context, domain string, records []WorkingRecord) error {
	if !validRecordName(domain) || len(records) < 1 || len(records) > maxRecordBatch {
		return errors.New("工作记录批次无效")
	}
	size := int64(0)
	keys := map[string]bool{}
	for _, r := range records {
		if len(r.Key) < 1 || len(r.Key) > 512 || strings.ContainsRune(r.Key, 0) || r.Version < 0 || len(r.Body) > maxRecordBody || keys[r.Key] || r.Delete && (r.Version == 0 || len(r.Body) != 0) {
			return errors.New("工作记录无效或批次键重复")
		}
		keys[r.Key] = true
		size += int64(len(r.Key) + len(r.Body) + 128)
	}
	return s.db.Update(ctx, size, func(ctx context.Context, tx *sql.Tx) error {
		for _, r := range records {
			var err error
			var res sql.Result
			if r.Delete {
				res, err = tx.ExecContext(ctx, "DELETE FROM working_records WHERE domain=? AND record_key=? AND version=?", domain, r.Key, r.Version)
			} else if r.Version == 0 {
				res, err = tx.ExecContext(ctx, "INSERT INTO working_records(domain,record_key,version,body) VALUES(?,?,1,?) ON CONFLICT(domain,record_key) DO NOTHING", domain, r.Key, nonNilBytes(r.Body))
			} else {
				res, err = tx.ExecContext(ctx, "UPDATE working_records SET version=version+1,body=? WHERE domain=? AND record_key=? AND version=?", nonNilBytes(r.Body), domain, r.Key, r.Version)
			}
			if err == nil {
				n, countErr := res.RowsAffected()
				if countErr != nil {
					err = countErr
				} else if n != 1 {
					err = ErrGeneration
				}
			}
			if err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *RecordStore) Working(ctx context.Context, domain, key string) (WorkingRecord, bool, error) {
	r := WorkingRecord{Key: key}
	err := s.db.Read(ctx, func(ctx context.Context, c *sql.Tx) error {
		return c.QueryRowContext(ctx, "SELECT version,body FROM working_records WHERE domain=? AND record_key=?", domain, key).Scan(&r.Version, &r.Body)
	})
	if errors.Is(err, sql.ErrNoRows) {
		return r, false, nil
	}
	return r, err == nil, err
}

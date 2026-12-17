package storage

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"modernc.org/sqlite"
)

// Database owns one serialized writer and two short-lived read connections.
// Callers store cold records here; this type never materializes an entire domain.
// Database and WAL budgets are separate. cache_size is advisory, not a hard cap.
type Database struct {
	writer, readers *sql.DB
	writeToken      chan struct{}
	path            string
	limits          DatabaseLimits
	owner           *os.File
}

type DatabaseLimits struct {
	DatabaseBytes int64
	WALBytes      int64
}

func DefaultDatabaseLimits() DatabaseLimits {
	return DatabaseLimits{DatabaseBytes: 512 << 20, WALBytes: 64 << 20}
}

const databaseApplicationID = 0x44485a31 // DHZ1
const maxDatabaseTransaction = int64(4 << 20)

var ErrWALPressure = errors.New("证据库日志未完成检查点，暂停新增写入；现有记录仍可查询")
var ErrTransactionBudget = errors.New("单次事务超过证据库日志容量，请缩小批次或增加日志容量")

type reservedDatabaseKey struct{}
type reservedDatabase struct {
	path   string
	limits DatabaseLimits
	active atomic.Bool
}

// ReserveDatabase accounts a whole bounded migration once. Its transactions
// reuse that admission instead of double-counting the held cap and each batch.
// The reservation is process-local/advisory; actual SQLITE_FULL/I/O errors and
// database/WAL caps remain enforced while writing.
func ReserveDatabase(ctx context.Context, path string, limits DatabaseLimits, extra int64) (context.Context, func(), error) {
	path, err := filepath.Abs(path)
	if err != nil || extra < 0 || extra > 64<<20 || limits.DatabaseBytes < 0 || limits.WALBytes < 0 {
		return ctx, nil, errors.New("数据库迁移空间预算无效")
	}
	release, err := Reserve(filepath.Dir(path), limits.DatabaseBytes+limits.WALBytes+extra)
	if err != nil {
		return ctx, nil, err
	}
	r := &reservedDatabase{path: path, limits: limits}
	r.active.Store(true)
	return context.WithValue(ctx, reservedDatabaseKey{}, r), func() { r.active.Store(false); release() }, nil
}

// CommitUncertain means a commit was sent but was not acknowledged. The
// caller must reconcile its durable id/generation before publishing or retrying.
type CommitUncertain struct{ Err error }

func (e *CommitUncertain) Error() string {
	return "事务提交未获确认，需重新核对实际记录：" + e.Err.Error()
}
func (e *CommitUncertain) Unwrap() error { return e.Err }

// OpenDatabase never creates a replacement for an existing damaged database.
// create must be explicit and only applies when neither main nor sidecar exists.
// A failed first initialization leaves an error for recovery, not a new empty DB.
func OpenDatabase(ctx context.Context, path string, create bool, limits DatabaseLimits) (_ *Database, err error) {
	return openDatabase(ctx, path, create, limits, nil)
}

func openDatabase(ctx context.Context, path string, create bool, limits DatabaseLimits, initialize func(context.Context, *sql.Tx) error) (_ *Database, err error) {
	if limits.DatabaseBytes < 1<<20 || limits.DatabaseBytes > 4<<30 || limits.DatabaseBytes%4096 != 0 || limits.WALBytes < 1<<20 || limits.WALBytes > 256<<20 {
		return nil, errors.New("证据库容量配置无效")
	}
	path, err = filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	if create {
		if err = os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			return nil, err
		}
	}
	owner, err := lockDatabaseOwner(path + ".owner")
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			_ = owner.Close()
		}
	}()
	newFile := false
	openPath := path
	info, err := os.Lstat(path)
	if os.IsNotExist(err) && create {
		for _, suffix := range []string{"-wal", "-shm"} {
			if _, sideErr := os.Lstat(path + suffix); !os.IsNotExist(sideErr) {
				return nil, errors.New("证据库主文件缺失但恢复日志仍存在，需恢复原库")
			}
		}
		if err = cleanUnpublishedInitializations(ctx, path); err != nil {
			return nil, err
		}
		if err = os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			return nil, err
		}
		f, openErr := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".init-*")
		if openErr != nil {
			return nil, openErr
		}
		openPath = f.Name()
		defer func() {
			_ = os.Remove(openPath)
			_ = os.Remove(openPath + "-wal")
			_ = os.Remove(openPath + "-shm")
		}()
		err = f.Sync()
		closed := f.Close()
		if err == nil {
			err = closed
		}
		if err == nil {
			err = syncDatabaseDirectory(filepath.Dir(path))
		}
		if err != nil {
			return nil, err
		}
		newFile = true
	} else if err != nil {
		return nil, err
	} else if !info.Mode().IsRegular() || info.Size() < 100 {
		return nil, errors.New("证据库不是完整普通文件，未覆盖原件")
	} else {
		// Reject another application's SQLite file BEFORE journal_mode=WAL
		// can persistently change its header or create recovery sidecars.
		f, openErr := os.Open(path)
		if openErr != nil {
			return nil, openErr
		}
		header := make([]byte, 100)
		_, readErr := f.ReadAt(header, 0)
		_ = f.Close()
		if readErr != nil || string(header[:16]) != "SQLite format 3\x00" {
			return nil, errors.New("证据库文件身份无效，未打开或改变原件")
		}
		// Read-only inspection also sees a durable application_id still in WAL
		// after abrupt exit. Reading only byte 68 in the main file would reject
		// valid WAL recovery. No journal-changing pragma is used for inspection.
		probeURL := databaseURL(path)
		probeURL.RawQuery = "mode=ro"
		probe, probeErr := sql.Open("sqlite", probeURL.String())
		if probeErr != nil {
			return nil, probeErr
		}
		probe.SetMaxOpenConns(1)
		var application int
		probeErr = probe.QueryRowContext(ctx, "PRAGMA application_id").Scan(&application)
		_ = probe.Close()
		if probeErr != nil || application != databaseApplicationID {
			return nil, errors.Join(errors.New("证据库文件身份无效，未改变原件"), probeErr)
		}
	}
	d := &Database{path: path, limits: limits, writeToken: make(chan struct{}, 1), owner: owner}
	defer func() {
		if err != nil {
			d.Close()
		}
	}()
	d.writer, err = databasePool(openPath, false, limits)
	if err != nil {
		return nil, err
	}
	if err = d.writer.PingContext(ctx); err != nil {
		return nil, fmt.Errorf("证据库无法打开：%w", err)
	}
	if newFile {
		tx, beginErr := d.writer.BeginTx(ctx, nil)
		if beginErr != nil {
			return nil, beginErr
		}
		defer tx.Rollback()
		if _, err = tx.ExecContext(ctx, fmt.Sprintf("PRAGMA application_id=%d", databaseApplicationID)); err == nil && initialize != nil {
			err = initialize(ctx, tx)
		}
		if err == nil {
			err = tx.Commit()
		}
		if err != nil {
			return nil, err
		}
		if err = d.checkpoint(ctx, true); err != nil {
			return nil, err
		}
		if err = d.writer.Close(); err != nil {
			return nil, err
		}
		f, openErr := os.OpenFile(openPath, os.O_RDWR, 0600)
		if openErr != nil {
			return nil, openErr
		}
		err = f.Sync()
		_ = f.Close()
		if err != nil {
			return nil, err
		}
		// Publication refuses a target created by another actor. Only a complete
		// initialized file can ever occupy the official database pathname.
		if err = os.Link(openPath, path); err != nil {
			return nil, err
		}
		if err = syncDatabaseDirectory(filepath.Dir(path)); err != nil {
			return nil, err
		}
		d.writer, err = databasePool(path, false, limits)
		if err != nil {
			return nil, err
		}
	}
	var application int
	if err = d.writer.QueryRowContext(ctx, "PRAGMA application_id").Scan(&application); err != nil || application != databaseApplicationID {
		return nil, fmt.Errorf("证据库身份校验失败（%d）：%w", application, errors.Join(err, errors.New("不接受未知或未初始化的库")))
	}
	d.readers, err = databasePool(path, true, limits)
	if err != nil {
		return nil, err
	}
	if err = d.readers.PingContext(ctx); err != nil {
		return nil, err
	}
	return d, nil
}

func databasePool(path string, readOnly bool, limits DatabaseLimits) (*sql.DB, error) {
	u := databaseURL(path)
	q := url.Values{"mode": {"rw"}, "_txlock": {"immediate"}}
	values := []struct {
		name string
		want driver.Value
	}{
		{"auto_vacuum", int64(2)}, {"journal_mode", "wal"}, {"busy_timeout", int64(200)},
		{"cache_size", int64(-1024)}, {"mmap_size", int64(0)},
		{"temp_store", int64(1)}, {"synchronous", int64(2)},
		{"wal_autocheckpoint", int64(256)}, {"journal_size_limit", int64(4 << 20)},
		{"max_page_count", limits.DatabaseBytes / 4096}, {"foreign_keys", int64(1)},
		{"secure_delete", int64(0)},
	}
	for _, p := range values {
		q.Add("_pragma", p.name+"("+fmt.Sprint(p.want)+")")
	}
	if readOnly {
		q.Set("_txlock", "deferred")
		q.Add("_pragma", "query_only(1)")
		values = append(values, struct {
			name string
			want driver.Value
		}{"query_only", int64(1)})
	}
	u.RawQuery = q.Encode()
	base, err := sqlite.NewConnector(u.String())
	if err != nil {
		return nil, err
	}
	want := map[string]driver.Value{"page_size": int64(4096)}
	for _, p := range values {
		want[p.name] = p.want
	}
	db := sql.OpenDB(verifiedDatabaseConnector{Connector: base, want: want})
	n := 1
	if readOnly {
		n = 2
	}
	db.SetMaxOpenConns(n)
	db.SetMaxIdleConns(n)
	return db, nil
}

func databaseURL(path string) url.URL {
	u := url.URL{Scheme: "file", Path: filepath.ToSlash(path)}
	if !strings.HasPrefix(u.Path, "/") {
		u.Path = "/" + u.Path
	}
	return u
}

func cleanUnpublishedInitializations(ctx context.Context, path string) error {
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		return err
	}
	prefix := filepath.Base(path) + ".init-"
	count := 0
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, prefix) {
			continue
		}
		suffix := strings.TrimPrefix(name, prefix)
		suffix = strings.TrimSuffix(strings.TrimSuffix(suffix, "-wal"), "-shm")
		if suffix == "" || len(suffix) > 32 || strings.Trim(suffix, "0123456789") != "" {
			continue
		}
		count++
		if count > 128 {
			return errors.New("未发布初始化残留过多，需核对磁盘后恢复")
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return errors.New("初始化残留不是普通文件，未清理")
		}
		// Only the reserved numeric init names under this locked database path
		// are removed, and only when no official main/recovery file exists.
		if err = os.Remove(filepath.Join(filepath.Dir(path), name)); err != nil {
			return err
		}
	}
	return nil
}

// Verify every physical connection, including those replaced after cancellation.
// No process-global registration hooks or model-config mutations are involved.
type verifiedDatabaseConnector struct {
	driver.Connector
	want map[string]driver.Value
}

func (c verifiedDatabaseConnector) Connect(ctx context.Context) (driver.Conn, error) {
	conn, err := c.Connector.Connect(ctx)
	if err != nil {
		return nil, err
	}
	fail := func(err error) (driver.Conn, error) { _ = conn.Close(); return nil, err }
	query, ok := conn.(driver.QueryerContext)
	if !ok {
		return fail(errors.New("证据库驱动不支持可取消查询"))
	}
	for name, want := range c.want {
		rows, err := query.QueryContext(ctx, "PRAGMA "+name, nil)
		if err != nil {
			return fail(err)
		}
		value := make([]driver.Value, 1)
		err = rows.Next(value)
		closeErr := rows.Close()
		if err != nil || closeErr != nil {
			return fail(errors.Join(err, closeErr))
		}
		if value[0] != want {
			// SQLite cannot lower max_page_count below the current page count.
			// A smaller budget pauses writes but must not hide readable history.
			if name == "max_page_count" {
				pages, pageErr := query.QueryContext(ctx, "PRAGMA page_count", nil)
				if pageErr == nil {
					actual := make([]driver.Value, 1)
					pageErr = pages.Next(actual)
					_ = pages.Close()
					if pageErr == nil && actual[0] == value[0] {
						continue
					}
				}
			}
			return fail(fmt.Errorf("证据库连接参数未生效：%s=%v，要求%v", name, value[0], want))
		}
	}
	return conn, nil
}

func (d *Database) Close() error {
	if d == nil {
		return nil
	}
	var a, b, c error
	if d.readers != nil {
		a = d.readers.Close()
	}
	if d.writer != nil {
		b = d.writer.Close()
	}
	if d.owner != nil {
		c = d.owner.Close()
	}
	return errors.Join(a, b, c)
}

// Read must consume and close all rows within fn. A page never pins a read
// transaction between HTTP requests. Deep jobs use multiple bounded pages.
func (d *Database) Read(ctx context.Context, fn func(context.Context, *sql.Tx) error) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	tx, err := d.readers.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	return fn(ctx, tx)
}

// Update takes an upper bound on encoded input, not the entire history size.
// WAL growth is also checked independently; a blocked checkpoint stops admission.
// tx uses BEGIN IMMEDIATE through the connection DSN. No caller holds it during
// log I/O, model calls or external system actions.
func (d *Database) Update(ctx context.Context, inputBytes int64, fn func(context.Context, *sql.Tx) error) error {
	return d.update(ctx, inputBytes, false, fn)
}

func (d *Database) update(ctx context.Context, inputBytes int64, maintenance bool, fn func(context.Context, *sql.Tx) error) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if inputBytes < 0 || inputBytes > maxDatabaseTransaction {
		return errors.New("单次证据事务超过预算")
	}
	select {
	case d.writeToken <- struct{}{}:
		defer func() { <-d.writeToken }()
	case <-ctx.Done():
		return ctx.Err()
	}
	if !maintenance {
		live, _, err := databasePages(ctx, d.writer)
		if err != nil {
			return err
		}
		if live > d.limits.DatabaseBytes/4096 {
			return errors.Join(ErrSpace, errors.New("现有证据库超过当前容量预算，保留只读与回收能力"))
		}
	}
	// Account conservative page/index/WAL frame overhead. Domain adapters still
	// bound record counts and body bytes before entering this transaction.
	allowance := inputBytes*4 + 256<<10
	if allowance > d.limits.WALBytes {
		return ErrTransactionBudget
	}
	size, err := databaseFileSize(d.path + "-wal")
	if err != nil {
		return err
	}
	if size+allowance > d.limits.WALBytes {
		if err = d.checkpoint(ctx, true); err != nil {
			return errors.Join(ErrWALPressure, err)
		}
		size, err = databaseFileSize(d.path + "-wal")
		if err != nil {
			return err
		}
		if size+allowance > d.limits.WALBytes {
			return ErrWALPressure
		}
	}
	release := func() {}
	r, reserved := ctx.Value(reservedDatabaseKey{}).(*reservedDatabase)
	if !reserved || !r.active.Load() || r.path != d.path || r.limits.DatabaseBytes < d.limits.DatabaseBytes || r.limits.WALBytes < d.limits.WALBytes {
		release, err = Reserve(filepath.Dir(d.path), allowance)
		if err != nil {
			return err
		}
	}
	defer release()
	conn, err := d.writer.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	discard := func() { _ = conn.Raw(func(any) error { return driver.ErrBadConn }) }
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return databaseWriteError(err)
	}
	defer func() {
		if rollbackErr := tx.Rollback(); rollbackErr != nil && !errors.Is(rollbackErr, sql.ErrTxDone) {
			discard()
		}
	}()
	if err = fn(ctx, tx); err != nil {
		return databaseWriteError(err)
	}
	if !maintenance {
		live, _, err := databasePages(ctx, tx)
		if err != nil {
			return err
		}
		if live > d.limits.DatabaseBytes/4096 {
			return ErrSpace
		}
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		discard()
		return &CommitUncertain{databaseWriteError(err)}
	}
	return nil
}

func databaseWriteError(err error) error {
	var se *sqlite.Error
	if errors.As(err, &se) && se.Code()&0xff == 13 { // SQLITE_FULL
		return errors.Join(ErrSpace, err)
	}
	return err
}

func databaseFileSize(path string) (int64, error) {
	info, err := os.Stat(path)
	if os.IsNotExist(err) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	if !info.Mode().IsRegular() {
		return 0, errors.New("证据库日志不是普通文件")
	}
	return info.Size(), nil
}

func (d *Database) checkpoint(ctx context.Context, truncate bool) error {
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	mode := "PASSIVE"
	if truncate {
		mode = "TRUNCATE"
	}
	var busy, frames, done int
	if err := d.writer.QueryRowContext(ctx, "PRAGMA wal_checkpoint("+mode+")").Scan(&busy, &frames, &done); err != nil {
		return err
	}
	if truncate && busy != 0 {
		return ErrWALPressure
	}
	return nil
}

// ReclaimPages returns already-free pages to the filesystem in small batches.
// It does not delete records or run an unbounded whole-database VACUUM.
func (d *Database) ReclaimPages(ctx context.Context, pages int) error {
	if pages < 1 || pages > 32 {
		return errors.New("数据库空间回收批次无效")
	}
	return d.update(ctx, int64(pages)*4096, true, func(ctx context.Context, tx *sql.Tx) error {
		var mode int
		if err := tx.QueryRowContext(ctx, "PRAGMA auto_vacuum").Scan(&mode); err != nil {
			return err
		}
		if mode != 2 {
			return errors.New("此证据库需要离线压缩，未执行全库VACUUM")
		}
		_, err := tx.ExecContext(ctx, fmt.Sprintf("PRAGMA incremental_vacuum(%d)", pages))
		return err
	})
}

func syncDatabaseDirectory(path string) error {
	if filepath.Separator == '\\' {
		return nil // Windows does not expose POSIX directory fsync.
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

// DatabaseHealth contains bounded operational metadata, never record bodies.
type DatabaseHealth struct {
	SQLite         string `json:"sqlite"`
	DatabaseBytes  int64  `json:"database_bytes"`
	WALBytes       int64  `json:"wal_bytes"`
	DatabaseLimit  int64  `json:"database_limit_bytes"`
	WALLimit       int64  `json:"wal_limit_bytes"`
	FreePages      int64  `json:"free_pages"`
	OverBudget     bool   `json:"over_budget"`
	LiveBytes      int64  `json:"live_bytes"`
	FileOverBudget bool   `json:"file_over_budget"`
}

func (d *Database) Health(ctx context.Context) (DatabaseHealth, error) {
	h := DatabaseHealth{DatabaseLimit: d.limits.DatabaseBytes, WALLimit: d.limits.WALBytes}
	err := d.Read(ctx, func(ctx context.Context, c *sql.Tx) error {
		if err := c.QueryRowContext(ctx, "SELECT sqlite_version()").Scan(&h.SQLite); err != nil {
			return err
		}
		live, free, err := databasePages(ctx, c)
		h.LiveBytes, h.FreePages = live*4096, free
		return err
	})
	if err == nil {
		h.DatabaseBytes, err = databaseFileSize(d.path)
	}
	if err == nil {
		h.WALBytes, err = databaseFileSize(d.path + "-wal")
	}
	if err == nil {
		h.OverBudget = h.LiveBytes > h.DatabaseLimit || h.WALBytes > h.WALLimit
		h.FileOverBudget = h.DatabaseBytes > h.DatabaseLimit
	}
	return h, err
}

func databasePages(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}) (int64, int64, error) {
	var pages, free int64
	if err := q.QueryRowContext(ctx, "PRAGMA page_count").Scan(&pages); err != nil {
		return 0, 0, err
	}
	if err := q.QueryRowContext(ctx, "PRAGMA freelist_count").Scan(&free); err != nil {
		return 0, 0, err
	}
	return pages - free, free, nil
}

// QueryPragma is kept internal to storage's connection verification tests.
func queryDatabaseInteger(ctx context.Context, conn *sql.Tx, name string) (int64, error) {
	if name != "max_page_count" && name != "query_only" {
		return 0, errors.New("unsupported diagnostic pragma")
	}
	var n int64
	err := conn.QueryRowContext(ctx, "PRAGMA "+name).Scan(&n)
	return n, err
}

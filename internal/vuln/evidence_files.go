package vuln

import (
	"context"
	"crypto/sha256"
	"donghuang/internal/storage"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
)

type MigrationReceipt struct {
	Generation     int64            `json:"generation"`
	OriginalBytes  int64            `json:"original_bytes"`
	OriginalSHA256 string           `json:"original_sha256"`
	EvidenceSHA256 string           `json:"evidence_sha256"`
	Counts         map[string]int64 `json:"counts"`
	ReverseChecked bool             `json:"reverse_checked"`
	SourceKept     bool             `json:"source_kept"`
}

// MigrateSnapshotFile creates a distinct output database and never renames,
// removes or edits the source. The service's domain cutover is a separate step.
// A failed output is kept for diagnosis; re-running cannot overwrite it.
func MigrateSnapshotFile(ctx context.Context, source, destination string) (MigrationReceipt, error) {
	return migrateSnapshotFile(ctx, source, destination, storage.DefaultDatabaseLimits())
}

func migrateSnapshotFile(ctx context.Context, source, destination string, limits storage.DatabaseLimits) (MigrationReceipt, error) {
	var receipt MigrationReceipt
	input, err := os.Open(source)
	if err != nil {
		return receipt, err
	}
	defer input.Close()
	info, err := input.Stat()
	if err != nil {
		return receipt, err
	}
	if !info.Mode().IsRegular() || info.Size() < 2 || info.Size() > SnapshotReadLimit() {
		return receipt, errors.New("待迁移漏洞快照不是预算内的完整普通文件")
	}
	for _, suffix := range []string{"", "-wal", "-shm", ".owner"} {
		if _, err := os.Lstat(destination + suffix); !os.IsNotExist(err) {
			return receipt, errors.New("迁移输出或恢复日志已经存在，未覆盖")
		}
	}
	if err = os.MkdirAll(filepath.Dir(destination), 0700); err != nil {
		return receipt, err
	}
	// Existing source/backup bytes are already reflected in free space. Admit
	// the bounded main-file cap plus WAL and safety, not "JSON size times two".
	// Reverse verification is streamed over a pipe and has no temporary file.
	ctx, release, err := storage.ReserveDatabase(ctx, destination, limits, 8<<20)
	if err != nil {
		return receipt, err
	}
	defer release()
	e, err := openEvidenceStore(ctx, destination, true, limits)
	if err != nil {
		return receipt, err
	}
	defer e.Close()
	// The original hash can be checked directly against the operator's file.
	// The evidence hash follows the expanded stream across storage formats.
	storedHash := sha256.New()
	id, err := e.ImportSnapshot(ctx, io.TeeReader(input, storedHash), 0)
	receipt.Generation, receipt.OriginalBytes, receipt.SourceKept = id, info.Size(), true
	if err != nil {
		return receipt, err
	}
	if err = e.VerifyAndPublish(ctx, id, input); err != nil {
		return receipt, err
	}
	head, found, err := e.Head(ctx)
	if err != nil || !found {
		return receipt, errors.Join(err, errors.New("迁移发布结果未能读回"))
	}
	receipt.OriginalSHA256 = hex.EncodeToString(storedHash.Sum(nil))
	receipt.EvidenceSHA256, receipt.Counts = head.SourceHash, head.Counts
	receipt.ReverseChecked = true
	return receipt, nil
}

// ExportSnapshotFile is the reverse data-conversion path for compatible older
// versions. Its output is a new file, fully synced before return. It never
// replaces live state. The caller must check the target version's size/count
// compatibility before switching a service to the exported file.
func ExportSnapshotFile(ctx context.Context, database, destination string) error {
	e, err := OpenEvidenceStore(ctx, database, false)
	if err != nil {
		return err
	}
	defer e.Close()
	head, found, err := e.Head(ctx)
	if err != nil {
		return err
	}
	if !found {
		return errors.New("漏洞域没有已发布结果，未导出空白历史")
	}
	if _, err = os.Lstat(destination); !os.IsNotExist(err) {
		return errors.New("导出目标已存在，未覆盖")
	}
	f, err := os.CreateTemp(filepath.Dir(destination), "vulnerability-export-*")
	if err != nil {
		return err
	}
	defer f.Close()
	defer os.Remove(f.Name())
	if err = e.ExportSnapshot(ctx, head.Generation, &snapshotWriter{dst: f, left: SnapshotReadLimit(), limit: SnapshotReadLimit()}); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil && !errors.Is(err, os.ErrClosed) {
		return err
	}
	// Hard-link publication is atomic and refuses an existing destination.
	// Unlike Rename it cannot replace a file created after the existence check.
	if err = os.Link(f.Name(), destination); err != nil {
		return err
	}
	return syncSnapshotDirectory(filepath.Dir(destination))
}

package vuln

import (
	"context"
	"donghuang/internal/storage"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"time"
)

const scanReceiptLimit = 4096
const scanReceiptFile = "scan-receipt.json"

type ScanReceiptDurabilityError struct{ Err error }

func (e *ScanReceiptDurabilityError) Error() string {
	return "扫描回执落盘未确认：" + e.Err.Error()
}
func (e *ScanReceiptDurabilityError) Unwrap() error { return e.Err }

type scanReceipt struct {
	Version         int       `json:"version"`
	Started         time.Time `json:"started_at"`
	BaseCompleted   time.Time `json:"base_completed_at"`
	BaseFingerprint string    `json:"base_fingerprint"`
}

func (e *Engine) BeginScan(ctx context.Context, base Snapshot, started time.Time) error {
	e.stateMu.Lock()
	defer e.stateMu.Unlock()
	if e.historyReadErr != nil {
		return errors.Join(errors.New("历史漏洞状态不可读，拒绝开始新扫描"), e.historyReadErr)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if started.IsZero() || len(base.Fingerprint) > 512 {
		return errors.New("扫描起始回执绑定无效")
	}
	if err := os.MkdirAll(e.Dir, 0700); err != nil {
		return err
	}
	release, err := storage.Reserve(e.Dir, scanReceiptLimit)
	if err != nil {
		return err
	}
	defer release()
	if e.proof.file != nil {
		base.Completed, base.Fingerprint = e.proof.completed, e.proof.identity
	}
	data, err := json.Marshal(scanReceipt{Version: 1, Started: started, BaseCompleted: base.Completed, BaseFingerprint: base.Fingerprint})
	if err != nil {
		return err
	}
	if len(data) > scanReceiptLimit {
		return errors.New("扫描起始回执超过预算")
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if err = writeJSONBytes(filepath.Join(e.Dir, scanReceiptFile), data); err != nil {
		return err
	}
	if err = syncSnapshotDirectory(e.Dir); err != nil {
		return &ScanReceiptDurabilityError{Err: err}
	}
	return nil
}

func (e *Engine) clearScanReceipt() error {
	err := os.Remove(filepath.Join(e.Dir, scanReceiptFile))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	return syncSnapshotDirectory(e.Dir)
}

func (e *Engine) restoreScanReceipt(snapshot Snapshot) Snapshot {
	receipt, err := readScanReceipt(filepath.Join(e.Dir, scanReceiptFile))
	if os.IsNotExist(err) {
		return snapshot
	}
	if err != nil {
		snapshot.State, snapshot.Detail = "interrupted", "上轮扫描回执不可读，保留已有证据，等待重新核验"
		return snapshot
	}
	if snapshot.Started.Equal(receipt.Started) && snapshot.State != "running" && snapshot.State != "interrupted" && !snapshot.Completed.IsZero() {
		return snapshot
	}
	if !snapshot.Completed.Equal(receipt.BaseCompleted) || snapshot.Fingerprint != receipt.BaseFingerprint {
		if snapshot.Completed.After(receipt.Started) {
			return snapshot
		}
		snapshot.State, snapshot.Detail = "interrupted", "有未确认的扫描回执，保留已有证据，等待重新核验"
		return snapshot
	}
	snapshot.Started = receipt.Started
	snapshot.State, snapshot.Detail = "interrupted", "上轮扫描未发布新证据，等待重新核验"
	return snapshot
}

func readScanReceipt(path string) (scanReceipt, error) {
	var receipt scanReceipt
	info, err := os.Lstat(path)
	if err != nil {
		return receipt, err
	}
	if !info.Mode().IsRegular() || info.Size() > scanReceiptLimit {
		return receipt, errors.New("扫描起始回执超过预算或文件类型无效")
	}
	file, err := os.Open(path)
	if err != nil {
		return receipt, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, scanReceiptLimit+1))
	if err != nil {
		return receipt, err
	}
	if len(data) > scanReceiptLimit || json.Unmarshal(data, &receipt) != nil || receipt.Version != 1 || receipt.Started.IsZero() || len(receipt.BaseFingerprint) > 512 {
		return scanReceipt{}, errors.New("扫描起始回执无法验证")
	}
	return receipt, nil
}

//go:build linux

package vuln

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
)

const snapshotPendingName = ".donghuang-snapshot.pending"

// A killed writer releases its directory flock even if it never ran a defer.
// Only this reserved filename is recoverable, never all files matching a glob.
func lockSnapshotStage(dir string) (func(), error) {
	d, err := os.Open(dir)
	if err != nil {
		return nil, err
	}
	if err = syscall.Flock(int(d.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		d.Close()
		return nil, err
	}
	return func() { d.Close() }, nil
}

func discardOwnStage(name string) error {
	i, err := os.Lstat(name)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	s, ok := i.Sys().(*syscall.Stat_t)
	if !ok || !i.Mode().IsRegular() || i.Mode().Perm() != 0600 || s.Nlink != 1 || s.Uid != uint32(os.Geteuid()) {
		return errors.New("漏洞快照临时文件归属异常，未删除")
	}
	return os.Remove(name)
}

func recoverSnapshotStage(dir string) error {
	name := filepath.Join(dir, snapshotPendingName)
	if _, err := os.Lstat(name); os.IsNotExist(err) {
		return nil
	}
	unlock, err := lockSnapshotStage(dir)
	if errors.Is(err, syscall.EWOULDBLOCK) {
		return nil
	}
	if err != nil {
		return err
	}
	defer unlock()
	return discardOwnStage(name)
}

func newSnapshotStage(dir string) (*os.File, func(), error) {
	unlock, err := lockSnapshotStage(dir)
	if err != nil {
		return nil, nil, err
	}
	name := filepath.Join(dir, snapshotPendingName)
	if err = discardOwnStage(name); err != nil {
		unlock()
		return nil, nil, err
	}
	f, err := os.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		unlock()
		return nil, nil, err
	}
	return f, unlock, nil
}

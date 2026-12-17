package hostagent

import (
	"os"
	"syscall"
)

func openStateDeltaFile(path string, flags int) (*os.File, error) {
	f, err := os.OpenFile(path, flags|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		f.Close()
		return nil, os.ErrInvalid
	}
	if stat, ok := info.Sys().(*syscall.Stat_t); !ok || stat.Nlink != 1 {
		f.Close()
		return nil, os.ErrInvalid
	}
	return f, nil
}

// The invoking updater can still be an older interpreter until its exclusive
// upgrade lock ends. Do not publish a new-format sidecar during that interval.
func holdDeltaUpgradeGuard(path string) (func(), bool) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if os.IsNotExist(err) {
		return func() {}, true
	}
	if err != nil {
		return func() {}, false
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		f.Close()
		return func() {}, false
	}
	if err = syscall.Flock(int(f.Fd()), syscall.LOCK_SH|syscall.LOCK_NB); err != nil {
		f.Close()
		return func() {}, false
	}
	return func() { f.Close() }, true
}

func syncStateDeltaDirectory(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

func preserveStateFileMetadata(f *os.File, source os.FileInfo) error {
	if source == nil {
		return os.ErrInvalid
	}
	stat, ok := source.Sys().(*syscall.Stat_t)
	if !ok {
		return os.ErrInvalid
	}
	if err := f.Chown(int(stat.Uid), int(stat.Gid)); err != nil {
		return err
	}
	return f.Chmod(source.Mode().Perm())
}

//go:build !linux

package hostagent

import "os"

func openStateDeltaFile(path string, flags int) (*os.File, error) {
	if info, err := os.Lstat(path); err == nil && !info.Mode().IsRegular() {
		return nil, os.ErrInvalid
	}
	return os.OpenFile(path, flags, 0600)
}

func syncStateDeltaDirectory(string) error { return nil }

func holdDeltaUpgradeGuard(path string) (func(), bool) { return func() {}, true }

func preserveStateFileMetadata(f *os.File, source os.FileInfo) error {
	if source == nil {
		return os.ErrInvalid
	}
	return f.Chmod(source.Mode().Perm())
}

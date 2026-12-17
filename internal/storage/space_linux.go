//go:build linux

package storage

import (
	"fmt"
	"math"
	"syscall"
)

func available(directory string) (string, Space, error) {
	var fs syscall.Statfs_t
	var st syscall.Stat_t
	if err := syscall.Statfs(directory, &fs); err != nil {
		return "", Space{}, err
	}
	if err := syscall.Stat(directory, &st); err != nil {
		return "", Space{}, err
	}
	block := fs.Frsize
	if block <= 0 {
		block = fs.Bsize
	}
	if block <= 0 {
		return "", Space{}, fmt.Errorf("invalid filesystem block size")
	}
	value := int64(math.MaxInt64)
	if fs.Bavail <= uint64(math.MaxInt64)/uint64(block) {
		value = int64(fs.Bavail) * block
	}
	// Bavail intentionally preserves the filesystem's administrator reserve,
	// including when the caller is root. Do not substitute Bfree.
	s := Space{Known: true, Available: value}
	if fs.Files > 0 {
		count := uint64(fs.Ffree)
		s.FreeInodes = &count
	}
	return fmt.Sprint(st.Dev), s, nil
}

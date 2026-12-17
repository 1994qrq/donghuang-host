package inventory

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

func processGone(err error) bool { return os.IsNotExist(err) || errors.Is(err, syscall.ESRCH) }

func runtimeIdentity(info os.FileInfo) string {
	if info == nil {
		return ""
	}
	s, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return ""
	}
	return fmt.Sprintf("%d/%d/%d/%d/%d/%d/%d", s.Dev, s.Ino, info.Size(), s.Mtim.Sec, s.Mtim.Nsec, s.Ctim.Sec, s.Ctim.Nsec)
}

func fileObjectIdentity(info os.FileInfo) string {
	if info == nil {
		return ""
	}
	if s, ok := info.Sys().(*syscall.Stat_t); ok {
		return fmt.Sprintf("%d/%d", s.Dev, s.Ino)
	}
	return ""
}

func runtimeChangedUnix(info os.FileInfo) int64 {
	if info == nil {
		return 0
	}
	if s, ok := info.Sys().(*syscall.Stat_t); ok {
		return max(s.Ctim.Sec, s.Mtim.Sec)
	}
	return 0
}

func runtimeLocalTimestampFS(file *os.File) bool {
	var s syscall.Statfs_t
	if syscall.Fstatfs(int(file.Fd()), &s) != nil {
		return false
	}
	switch uint64(s.Type) {
	case 0xef53, 0x58465342, 0x9123683e, 0x01021994:
		return true // ext, XFS, btrfs, tmpfs
	default:
		return false // remote, FUSE, or unverified overlay backing
	}
}

func matchesMapping(info os.FileInfo, major, minor, inode uint64) bool {
	if info == nil || !info.Mode().IsRegular() || inode == 0 {
		return false
	}
	s, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return false
	}
	dev := uint64(s.Dev)
	actualMajor := (dev >> 8 & 0xfff) | (dev >> 32 & 0xfffff000)
	actualMinor := (dev & 0xff) | (dev >> 12 & 0xffffff00)
	return actualMajor == major && actualMinor == minor && uint64(s.Ino) == inode
}

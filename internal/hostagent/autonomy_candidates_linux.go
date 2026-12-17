//go:build linux && (amd64 || arm64)

package hostagent

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"syscall"
)

const quickOPath = 0x200000 // Linux O_PATH (amd64/arm64); metadata-only open.

func quickEligibleInfo(info os.FileInfo) bool {
	return info.Mode().IsRegular() && info.Sys().(*syscall.Stat_t).Nlink == 1 && info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) == 0
}

// O_PATH observes the inode without opening a FIFO/device for I/O. Only a
// confirmed regular single-link inode is then reopened via our pinned fd.
func quickOpenRead(root *os.Root, name string) (*os.File, error) {
	if name == "" || strings.Contains(name, "/") {
		return nil, errors.New("需要单个文件名")
	}
	directory, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	defer directory.Close()
	fd, err := syscall.Openat(int(directory.Fd()), name, quickOPath|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	anchor := os.NewFile(uintptr(fd), name)
	defer anchor.Close()
	info, err := anchor.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Sys().(*syscall.Stat_t).Nlink != 1 {
		return nil, errors.New("只读取无硬链接的普通文件")
	}
	f, err := os.OpenFile(fmt.Sprintf("/proc/self/fd/%d", fd), os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	after, err := f.Stat()
	if err != nil || !os.SameFile(info, after) {
		f.Close()
		return nil, errors.New("文件身份已变化")
	}
	return f, nil
}

// Package storage supplies advisory admission for large temporary writes.
// It does not promise disk reservation against other processes or replace
// handling of write, sync, rename and directory-sync failures.
package storage

import (
	"errors"
	"fmt"
	"sync"
)

const SafetyMargin int64 = 16 << 20

var ErrSpace = errors.New("磁盘可用空间不足；保留现有证据，暂停新增大文件写入")

type Space struct {
	Known      bool    `json:"known"`
	Available  int64   `json:"available_bytes"`
	Reserved   int64   `json:"reserved_bytes"`
	FreeInodes *uint64 `json:"free_inodes"`
}

type reservations struct {
	mu    sync.Mutex
	bytes map[string]int64
}

var pending = reservations{bytes: map[string]int64{}}

// Reserve accounts all concurrent large writers in this process on the same
// filesystem. Full reservation is held until close/unlink/sync has completed;
// this is conservative as already-written bytes are also reflected by statfs.
func Reserve(directory string, bytes int64) (func(), error) {
	return pending.reserve(directory, bytes, available)
}

func (r *reservations) reserve(directory string, bytes int64, sample func(string) (string, Space, error)) (func(), error) {
	if bytes < 0 {
		return nil, errors.New("invalid disk space reservation")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	key, s, err := sample(directory)
	if err != nil {
		return nil, fmt.Errorf("无法核验写入磁盘的可用空间: %w", err)
	}
	if !s.Known {
		return func() {}, nil // non-Linux hosts explicitly report unknown
	}
	used := r.bytes[key]
	if s.FreeInodes != nil && *s.FreeInodes == 0 {
		return nil, fmt.Errorf("%w（文件系统inode已用尽）", ErrSpace)
	}
	if s.Available < SafetyMargin || used > s.Available-SafetyMargin || bytes > s.Available-SafetyMargin-used {
		return nil, fmt.Errorf("%w（可用%d，其他预留%d，本次%d，余量%d字节）", ErrSpace, s.Available, used, bytes, SafetyMargin)
	}
	r.bytes[key] = used + bytes
	var once sync.Once
	return func() {
		once.Do(func() {
			r.mu.Lock()
			r.bytes[key] -= bytes
			if r.bytes[key] == 0 {
				delete(r.bytes, key)
			}
			r.mu.Unlock()
		})
	}, nil
}

func Inspect(directory string) (Space, error) {
	pending.mu.Lock()
	defer pending.mu.Unlock()
	key, s, err := available(directory)
	s.Reserved = pending.bytes[key]
	return s, err
}

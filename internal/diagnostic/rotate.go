// Package diagnostic bounds disposable diagnostics independently of security
// evidence. It never rotates website, system journal or rollback files.
package diagnostic

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const FileBytes = 4 << 20
const Files = 4
const RetainDays = 7

type Writer struct {
	mu      sync.Mutex
	root    *os.Root
	file    *os.File
	size    int64
	limit   int64
	files   int
	checked time.Time
}

func Open(dir string) (*Writer, error) { return open(dir, FileBytes, Files) }
func open(dir string, limit int64, files int) (*Writer, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	if st, err := os.Lstat(dir); err != nil || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("diagnostic directory is not a private directory")
	}
	r, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	w := &Writer{root: r, limit: limit, files: files}
	if err = w.expire(); err == nil {
		err = w.openCurrent()
	}
	if err != nil {
		r.Close()
		return nil, err
	}
	return w, nil
}
func name(i int) string {
	if i == 0 {
		return "agent.log"
	}
	return fmt.Sprintf("agent.log.%d", i)
}
func (w *Writer) regular(n string) error {
	s, err := w.root.Lstat(n)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if !s.Mode().IsRegular() {
		return errors.New("diagnostic log is not a regular file")
	}
	return nil
}
func (w *Writer) expire() error {
	now := time.Now()
	for i := 0; i < w.files; i++ {
		if err := w.regular(name(i)); err != nil {
			return err
		}
		s, err := w.root.Stat(name(i))
		if err == nil && (now.Sub(s.ModTime()) > RetainDays*24*time.Hour || s.Size() > w.limit) {
			if err = w.root.Remove(name(i)); err != nil {
				return err
			}
		}
	}
	w.checked = now
	return nil
}
func (w *Writer) openCurrent() error {
	if err := w.regular(name(0)); err != nil {
		return err
	}
	f, err := w.root.OpenFile(name(0), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return err
	}
	s, err := f.Stat()
	if err != nil {
		f.Close()
		return err
	}
	w.file, w.size = f, s.Size()
	return nil
}
func (w *Writer) rotate() error {
	if w.file != nil {
		w.file.Close()
		w.file = nil
	}
	for i := 0; i < w.files; i++ {
		if err := w.regular(name(i)); err != nil {
			return err
		}
	}
	if err := w.root.Remove(name(w.files - 1)); err != nil && !os.IsNotExist(err) {
		return err
	}
	for i := w.files - 2; i >= 0; i-- {
		if err := w.root.Rename(name(i), name(i+1)); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return w.openCurrent()
}
func (w *Writer) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	n := len(p)
	// A single runaway message cannot bypass the disk budget.
	if len(p) > 8192 {
		p = append(append([]byte{}, p[:8100]...), []byte(" [diagnostic truncated; security evidence is separate]\n")...)
	}
	if time.Since(w.checked) > time.Hour {
		if w.file != nil {
			w.file.Close()
			w.file = nil
		}
		if err := w.expire(); err != nil {
			return 0, err
		}
		if err := w.openCurrent(); err != nil {
			return 0, err
		}
	}
	if w.size+int64(len(p)) > w.limit {
		if err := w.rotate(); err != nil {
			return 0, err
		}
	}
	if w.file == nil {
		if err := w.openCurrent(); err != nil {
			return 0, err
		}
	}
	written, err := w.file.Write(p)
	w.size += int64(written)
	if err != nil {
		return 0, err
	}
	if written != len(p) {
		return 0, io.ErrShortWrite
	}
	return n, nil
}
func (w *Writer) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file != nil {
		w.file.Close()
	}
	return w.root.Close()
}

func Status(data string) map[string]any {
	var used int64
	for i := 0; i < Files; i++ {
		if s, e := os.Lstat(filepath.Join(data, "diagnostics", name(i))); e == nil && s.Mode().IsRegular() {
			used += s.Size()
		}
	}
	return map[string]any{"max_bytes": FileBytes * Files, "used_bytes": used, "files": Files, "retention_days": RetainDays, "path": "diagnostics/agent.log", "scope": "仅东皇钟运行诊断；安全证据、业务日志与系统日志单独管理"}
}

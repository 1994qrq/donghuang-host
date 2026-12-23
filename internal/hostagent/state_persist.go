package hostagent

import (
	"bufio"
	"donghuang/internal/storage"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
)

// These dependencies are local to one host-state save, not shared test hooks or
// a general persistence layer. Production always uses the real OS operations.
type statePersistFile interface {
	io.Writer
	Name() string
	Sync() error
	Close() error
}

type statePersistDirectory interface {
	Sync() error
	Close() error
}

type statePersistOps struct {
	gzip           bool
	reserve        func(string, int64) (func(), error)
	createTemp     func(string, string) (statePersistFile, error)
	rename         func(string, string) error
	remove         func(string) error
	openDir        func(string) (statePersistDirectory, error)
	prepareReplace func(string) error
	finishReplace  func(string) error
}

func defaultStatePersistOps() statePersistOps {
	ops := statePersistOps{
		gzip:    true,
		reserve: storage.Reserve,
		createTemp: func(dir, pattern string) (statePersistFile, error) {
			return os.CreateTemp(dir, pattern)
		},
		rename: os.Rename,
		remove: os.Remove,
	}
	if runtime.GOOS == "linux" {
		ops.openDir = func(path string) (statePersistDirectory, error) { return os.Open(path) }
	}
	return ops
}

func persistHostStateFor(reason saveReason, path string, s State, metrics *persistenceMetrics, ops statePersistOps) error {
	w := statePersistWriter{path: path, ops: ops, reason: reason}
	defer w.cleanup()
	// encoding/json v1 still builds a complete internal buffer. This avoids only
	// Marshal's extra returned copy; it is not streaming or a heap allocation cap.
	return w.finish(json.NewEncoder(&w).Encode(s), metrics)
}

// The pinned encoding/json Encoder writes exactly one complete value plus '\n'.
// Enforce that private contract so a toolchain change cannot publish fragments.
// The payload must be consumed during Write: Encoder later recycles its buffer.
type statePersistWriter struct {
	reason    saveReason
	path      string
	ops       statePersistOps
	file      statePersistFile
	tmp       string
	bytes     int
	persisted int
	calls     int
	complete  bool
	closed    bool
	err       error
	release   func()
	sha       string
}

func (w *statePersistWriter) Write(p []byte) (int, error) {
	w.calls++
	if w.err != nil {
		return 0, w.err
	}
	if w.calls != 1 || len(p) < 2 || p[len(p)-1] != '\n' {
		w.err = errors.New("主机状态编码器未输出单个完整 JSON")
		return 0, w.err
	}
	payload := p[:len(p)-1]
	w.sha = stateJSONSHA(payload)
	if len(payload) > maxHostStateBytes {
		w.err = errors.New("主机状态超出容量限制")
		return 0, w.err
	}
	// Keep JSON and capacity errors ahead of path/permission errors, as before.
	if w.ops.reserve != nil {
		if w.release, w.err = w.ops.reserve(filepath.Dir(w.path), int64(len(payload))); w.err != nil {
			return 0, w.err
		}
	}
	f, err := w.ops.createTemp(filepath.Dir(w.path), ".host-state-*")
	if err != nil {
		w.err = err
		return 0, err
	}
	if f == nil {
		w.err = errors.New("主机状态临时文件未创建")
		return 0, w.err
	}
	w.file, w.tmp = f, f.Name()
	out := &stateByteWriter{Writer: f}
	var n int
	if w.ops.gzip {
		// gzip hands over a few hundred bytes at a time: thousands of system
		// calls for one state.
		buffered := bufio.NewWriterSize(out, 256<<10)
		if err = storage.WriteStateGzip(buffered, payload); err == nil {
			err = buffered.Flush()
		}
		n = len(payload)
	} else {
		n, err = out.Write(payload)
	}
	if err != nil {
		w.err = err
		return n, err
	}
	w.bytes, w.complete = len(payload), true
	w.persisted = out.bytes
	// The removed terminator was consumed by this adapter, too.
	return len(p), nil
}

func (w *statePersistWriter) finish(encodeErr error, metrics *persistenceMetrics) error {
	if encodeErr != nil {
		return encodeErr
	}
	if w.err != nil {
		return w.err
	}
	if w.calls != 1 || !w.complete || w.file == nil || w.closed {
		return errors.New("主机状态编码器未完成单次写入")
	}
	err := w.file.Sync()
	closeErr := w.closeFile()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if w.ops.prepareReplace != nil {
		if err = w.ops.prepareReplace(w.sha); err != nil {
			return err
		}
	}
	if err = w.ops.rename(w.tmp, w.path); err != nil {
		return err
	}
	metrics.perReason[w.reason].writes.Add(1)
	metrics.perReason[w.reason].bytes.Add(uint64(w.bytes))
	metrics.perReason[w.reason].persisted.Add(uint64(w.persisted))
	metrics.writes.Add(1)
	metrics.bytes.Add(uint64(w.bytes))
	metrics.persistedBytes.Add(uint64(w.persisted))
	metrics.lastBytes.Store(uint64(w.bytes))
	// As in v39, directory errors occur after replacement and metric updates.
	if w.ops.openDir != nil {
		dir, err := w.ops.openDir(filepath.Dir(w.path))
		if err != nil {
			return err
		}
		defer dir.Close()
		if err = dir.Sync(); err != nil {
			return err
		}
	}
	if w.ops.finishReplace != nil {
		return w.ops.finishReplace(w.sha)
	}
	return nil
}

type stateByteWriter struct {
	io.Writer
	bytes int
}

func (w *stateByteWriter) Write(p []byte) (int, error) {
	n, err := w.Writer.Write(p)
	w.bytes += n
	if err == nil && n != len(p) {
		err = io.ErrShortWrite
	}
	return n, err
}

func (w *statePersistWriter) closeFile() error {
	if w.file == nil || w.closed {
		return nil
	}
	w.closed = true
	return w.file.Close()
}

func (w *statePersistWriter) cleanup() {
	// Close even after an Encode/Write error, before unlinking on every platform.
	_ = w.closeFile()
	if w.tmp != "" {
		_ = w.ops.remove(w.tmp)
	}
	if w.release != nil {
		w.release()
	}
}

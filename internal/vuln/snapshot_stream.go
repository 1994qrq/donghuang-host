package vuln

import (
	"bufio"
	"compress/gzip"
	"context"
	"donghuang/internal/storage"
	"donghuang/internal/workload"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"sort"
)

const (
	legacySnapshotBytes int64 = 48 << 20
	// Large hosts may publish a larger bounded snapshot. Low-memory hosts still
	// fall back to legacySnapshotBytes through reserveSnapshot, so this is not a
	// promise that every machine can hold a 128 MiB staging file.
	maxSnapshotBytes        int64 = 128 << 20
	snapshotExpansionMargin int64 = 128 << 20
	snapshotRowBytes              = 2 << 20
)

// SnapshotReadLimit is recorded by the installer so rollback can compare the
// actual target reader's contract without executing a binary from a backup.
func SnapshotReadLimit() int64 { return extendedSnapshotBytes }

type snapshotWriter struct {
	dst      io.Writer
	left     int64
	limit    int64
	largeRow bool
}

type snapshotCapacityError struct{ limit int64 }

func (e *snapshotCapacityError) Error() string {
	return fmt.Sprintf("本轮漏洞证据超过当前写入预算（%d 字节）；未截断或替换已有证据", e.limit)
}

func (w *snapshotWriter) Write(p []byte) (int, error) {
	if int64(len(p)) > w.left {
		return 0, &snapshotCapacityError{w.limit}
	}
	n, err := w.dst.Write(p)
	w.left -= int64(n)
	if n < len(p) && err == nil {
		err = io.ErrShortWrite
	}
	return n, err
}

// WriteSnapshot retains the existing JSON schema but encodes each large-array
// member separately. json.Encoder.Encode(snapshot) would still buffer the whole
// document before its first write, competing with the active console and scan.
func WriteSnapshot(dst io.Writer, s Snapshot) error {
	return writeSnapshotLimit(dst, s, extendedSnapshotBytes)
}

func writeSnapshotLimit(dst io.Writer, s Snapshot, limit int64) error {
	return encodeSnapshot(dst, s, limit, false)
}

func encodeSnapshot(dst io.Writer, s Snapshot, limit int64, compressed bool) error {
	if len(s.Findings) > 50000 || len(s.Sources) > 50000 || len(s.Coverage) > 50000 {
		return errors.New("漏洞证据数组超过 50000 条，未发布")
	}
	header := s
	header.Findings, header.Coverage, header.Sources = nil, nil, nil
	encoded, err := json.Marshal(header)
	if err != nil {
		return err
	}
	fields := map[string]json.RawMessage{}
	if err = json.Unmarshal(encoded, &fields); err != nil {
		return err
	}
	delete(fields, "findings")
	delete(fields, "coverage")
	delete(fields, "sources")
	keys := make([]string, 0, len(fields))
	for key := range fields {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	w := &snapshotWriter{dst: dst, left: limit, limit: limit}
	if _, err = io.WriteString(w, "{"); err != nil {
		return err
	}
	first := true
	key := func(name string) error {
		if !first {
			if _, e := io.WriteString(w, ","); e != nil {
				return e
			}
		}
		first = false
		b, e := json.Marshal(name)
		if e != nil {
			return e
		}
		if _, e = w.Write(b); e != nil {
			return e
		}
		_, e = io.WriteString(w, ":")
		return e
	}
	for _, name := range keys {
		if err = key(name); err != nil {
			return err
		}
		if _, err = w.Write(fields[name]); err != nil {
			return err
		}
	}
	if err = key("findings"); err != nil {
		return err
	}
	if err = writeSnapshotArray(w, s.Findings); err != nil {
		return err
	}
	if err = key("sources"); err != nil {
		return err
	}
	if err = writeSnapshotArray(w, s.Sources); err != nil {
		return err
	}
	if len(s.Coverage) > 0 {
		if err = key("coverage"); err != nil {
			return err
		}
		if err = writeSnapshotArray(w, s.Coverage); err != nil {
			return err
		}
	}
	_, err = io.WriteString(w, "}")
	if err == nil && (compressed || limit-w.left > legacySnapshotBytes) && (w.largeRow || len(encoded) > 1<<20) {
		return errors.New("大型漏洞快照含超出读取预算的单条证据或元数据，未发布")
	}
	return err
}

func writeSnapshotArray[T any](w io.Writer, values []T) error {
	if values == nil {
		_, err := io.WriteString(w, "null")
		return err
	}
	if _, err := io.WriteString(w, "["); err != nil {
		return err
	}
	encoder := json.NewEncoder(snapshotValueWriter{w})
	for i := range values {
		if i > 0 {
			if _, err := io.WriteString(w, ","); err != nil {
				return err
			}
		}
		if err := encoder.Encode(&values[i]); err != nil {
			return err
		}
	}
	_, err := io.WriteString(w, "]")
	return err
}

// Encoder appends a separator newline for each value. The array writer supplies
// commas itself; consume that newline without charging/writing an extra byte.
// This keeps the persisted size identical to the original compact JSON schema.
type snapshotValueWriter struct{ dst io.Writer }

func (w snapshotValueWriter) Write(p []byte) (int, error) {
	length := len(p)
	if length > 0 && p[length-1] == '\n' {
		if sw, ok := w.dst.(*snapshotWriter); ok && length-1 > snapshotRowBytes {
			sw.largeRow = true
		}
		n, err := w.dst.Write(p[:length-1])
		if err == nil && n == length-1 {
			return length, nil
		}
		if err == nil {
			err = io.ErrShortWrite
		}
		return n, err
	}
	return w.dst.Write(p)
}

// Extra capacity is only offered when
// the service heap budget and the filesystem can support the whole staging file.
// Reserve accounts other writers and its own 16 MiB operating margin atomically.
func reserveSnapshot(directory string, want, heapLimit int64, reserve func(string, int64) (func(), error)) (int64, func(), error) {
	if want > maxSnapshotBytes {
		if heapLimit >= 4*want {
			release, err := reserve(directory, want+snapshotExpansionMargin)
			if err == nil {
				return want, release, nil
			}
			if !errors.Is(err, storage.ErrSpace) {
				return 0, nil, err
			}
		}
		want = maxSnapshotBytes
	}
	if want > legacySnapshotBytes {
		if heapLimit >= 4*maxSnapshotBytes {
			release, err := reserve(directory, want+snapshotExpansionMargin)
			if err == nil {
				return want, release, nil
			}
			if !errors.Is(err, storage.ErrSpace) {
				return 0, nil, err
			}
		}
		want = legacySnapshotBytes
	}
	release, err := reserve(directory, want)
	return want, release, err
}

func saveSnapshot(path string, s Snapshot, limit int64) error {
	return saveSnapshotContext(context.Background(), path, s, limit)
}

// SnapshotPublished reports that rename succeeded. The caller must not pretend
// the old in-memory root is still the disk root if directory durability fails.
type SnapshotPublishedError struct{ Err error }

func (e *SnapshotPublishedError) Error() string {
	return "快照已替换，但目录落盘尚未确认：" + e.Err.Error()
}
func (e *SnapshotPublishedError) Unwrap() error { return e.Err }

func saveSnapshotContext(ctx context.Context, path string, s Snapshot, limit int64) error {
	return saveSnapshotContextWithDigest(ctx, path, s, limit, nil)
}

// The optional digest covers the exact v1 JSON stream before compression.
func saveSnapshotContextWithDigest(ctx context.Context, path string, s Snapshot, limit int64, digest io.Writer) error {
	return saveSnapshotStream(ctx, path, s, limit, digest, nil)
}

type snapshotSize struct {
	logical int64
	limit   int64
	gzip    bool
}

func (s *snapshotSize) Write(p []byte) (int, error) { s.logical += int64(len(p)); return len(p), nil }

func saveSnapshotStream(ctx context.Context, path string, s Snapshot, limit int64, digest io.Writer, size *snapshotSize) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	tmp, unlock, err := newSnapshotStage(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer unlock()
	want, heap := limit, debug.SetMemoryLimit(-1)
	limit, release, err := reserveSnapshot(filepath.Dir(path), want, heap, storage.Reserve)
	if err != nil {
		tmp.Close()
		os.Remove(tmp.Name())
		return err
	}
	defer release()
	defer os.Remove(tmp.Name())
	buffer := bufio.NewWriterSize(tmp, 64<<10)
	var writer io.Writer = buffer
	var gz *gzip.Writer
	if size != nil {
		size.limit = limit
		if size.gzip {
			// Prevent even incompressible input from publishing an unreadable file.
			gz, _ = gzip.NewWriterLevel(&snapshotWriter{dst: buffer, left: limit, limit: limit}, gzip.BestSpeed)
			writer = gz
		}
		writer = io.MultiWriter(writer, size)
	}
	if digest != nil {
		writer = io.MultiWriter(writer, digest)
	}
	if err = tmp.Chmod(0600); err == nil {
		err = encodeSnapshot(workload.ContextWriter{Context: ctx, Writer: writer}, s, limit, gz != nil)
	}
	if gz != nil {
		if closed := gz.Close(); err == nil {
			err = closed
		}
	}
	if err == nil {
		err = buffer.Flush()
	}
	if err == nil {
		err = ctx.Err()
	}
	if err == nil {
		err = tmp.Sync()
	}
	closed := tmp.Close()
	if err == nil {
		err = closed
	}
	if err != nil {
		var capacity *snapshotCapacityError
		if want > limit && errors.As(err, &capacity) {
			if heap < 4*want {
				return fmt.Errorf("%w；当前服务内存预算较低，扩大证据容量需至少 %d MiB 的 Go 内存预算", err, (4*want)>>20)
			}
			return fmt.Errorf("%w；扩大证据容量的暂存空间不足，请检查数据卷的可用空间及并发写入", err)
		}
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	return publishSnapshot(tmp.Name(), path, syncSnapshotDirectory)
}

func publishSnapshot(from, path string, syncDirectory func(string) error) error {
	if err := replaceFile(from, path); err != nil {
		return err
	}
	if err := syncDirectory(filepath.Dir(path)); err != nil {
		return &SnapshotPublishedError{Err: err}
	}
	return nil
}

func syncSnapshotDirectory(directory string) error {
	if runtime.GOOS == "linux" {
		d, err := os.Open(directory)
		if err != nil {
			return fmt.Errorf("请核对磁盘状态文件：%w", err)
		}
		defer d.Close()
		if err = d.Sync(); err != nil {
			return fmt.Errorf("请核对磁盘状态文件：%w", err)
		}
	}
	return nil
}

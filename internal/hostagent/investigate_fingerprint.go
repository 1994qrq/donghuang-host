package hostagent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"time"

	"donghuang/internal/workload"
)

const fingerprintTimeout = 2 * time.Minute

type fingerprintResult struct {
	Sum, State string
	Read       int64
	Elapsed    time.Duration
	Cached     bool
	At         time.Time
}
type fingerprintEntry struct {
	info   os.FileInfo
	result fingerprintResult
}
type fingerprintCache struct {
	mu      sync.Mutex
	entries map[string]fingerprintEntry
}
type fingerprintCacheKey struct{}

// A cache lives for one investigation only. It is never execution authority:
// the repair helper independently binds the current target before changing it.
func withFingerprintCache(ctx context.Context) context.Context {
	return context.WithValue(ctx, fingerprintCacheKey{}, &fingerprintCache{entries: map[string]fingerprintEntry{}})
}

func fingerprintFailure(err error) string {
	switch {
	case errors.Is(err, context.Canceled):
		return "cancelled"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	default:
		return "unavailable"
	}
}

// hashFileContext reads one descriptor with a small buffer and never reads past
// the original size. Growth is rejected by the final descriptor/path checks.
// Cancellation is cooperative at read and
// scheduling boundaries; it cannot interrupt a stuck kernel filesystem read.
func hashFileContext(ctx context.Context, fs *os.Root, p string, expected os.FileInfo, progress func(int64, int64)) (out fingerprintResult) {
	started := time.Now()
	out.State = "unavailable"
	defer func() { out.Elapsed = time.Since(started) }()
	if err := ctx.Err(); err != nil {
		out.State = fingerprintFailure(err)
		return
	}
	if expected == nil || !expected.Mode().IsRegular() || expected.Size() < 0 {
		return
	}
	f, err := fs.OpenFile(hostRel(p), behaviorReadFlags, 0)
	if err != nil {
		return
	}
	defer f.Close()
	before, err := f.Stat()
	if err != nil {
		return
	}
	if !sameHashFile(expected, before) {
		out.State = "changed"
		return
	}
	if progress != nil {
		progress(0, before.Size())
	}
	h := sha256.New()
	reader := workload.ReaderWithCheckpoint(ctx, io.LimitReader(f, before.Size()), func() {
		if progress != nil {
			progress(out.Read, before.Size())
		}
	})
	buf := make([]byte, 64<<10)
	lastProgress := time.Now()
	windowStart, windowBytes := time.Now(), int64(0)
	for out.Read < before.Size() {
		n, readErr := reader.Read(buf)
		if n > 0 {
			_, _ = h.Write(buf[:n])
			out.Read += int64(n)
			windowBytes += int64(n)
		}
		if windowBytes >= 1<<20 || out.Read == before.Size() {
			current, statErr := f.Stat()
			if statErr != nil {
				return
			}
			if !sameHashFile(before, current) {
				out.State = "changed"
				return
			}
			delay := time.Duration(float64(windowBytes)/float64(workload.ReadRate(ctx))*float64(time.Second)) - time.Since(windowStart)
			if delay > 0 {
				timer := time.NewTimer(delay)
				select {
				case <-ctx.Done():
					timer.Stop()
					out.State = fingerprintFailure(ctx.Err())
					return
				case <-timer.C:
				}
			}
			windowStart, windowBytes = time.Now(), 0
		}
		if progress != nil && time.Since(lastProgress) >= 500*time.Millisecond {
			progress(out.Read, before.Size())
			lastProgress = time.Now()
		}
		if readErr != nil {
			if readErr == io.EOF && out.Read == before.Size() {
				break
			}
			if readErr == io.EOF {
				out.State = "changed"
			} else {
				out.State = fingerprintFailure(readErr)
			}
			return
		}
	}
	if err := ctx.Err(); err != nil {
		out.State = fingerprintFailure(err)
		return
	}
	after, err := f.Stat()
	if err != nil {
		return
	}
	current, err := fs.Lstat(hostRel(p))
	if err != nil || !sameHashFile(before, after) || !sameHashFile(after, current) {
		out.State = "changed"
		return
	}
	out.State, out.Sum, out.At = "complete", hex.EncodeToString(h.Sum(nil)), time.Now().UTC()
	if progress != nil {
		progress(out.Read, before.Size())
	}
	return
}

func (a *Agent) fileFingerprint(ctx context.Context, fs *os.Root, root, p string, info os.FileInfo, result map[string]any, progress func(string)) string {
	if secretPath(p) {
		result["sha256_state"] = "withheld"
		return "密钥或口令文件不计算指纹"
	}
	cache, _ := ctx.Value(fingerprintCacheKey{}).(*fingerprintCache)
	key := root + "\x00" + p
	out := fingerprintResult{}
	if cache != nil && ctx.Err() == nil {
		cache.mu.Lock()
		entry, ok := cache.entries[key]
		cache.mu.Unlock()
		_, ctime := sensorFileOwner(info)
		if ok && !ctime.IsZero() && sameHashFile(entry.info, info) {
			if current, err := fs.Lstat(hostRel(p)); err == nil && sameHashFile(info, current) {
				out = entry.result
				out.Cached = true
			}
		}
	}
	if out.State == "" {
		hctx, cancel := context.WithTimeout(ctx, fingerprintTimeout)
		defer cancel()
		hctx, finish := a.budget.Task(hctx, "文件指纹核查")
		defer finish()
		defer workload.Release(hctx)
		lastPhase, lastReport := "", time.Time{}
		out = hashFileContext(hctx, fs, p, info, func(read, total int64) {
			if progress != nil {
				phase := "正在计算完整 SHA256"
				if read == 0 {
					phase = "等待资源调度后计算 SHA256"
				}
				if a.budget != nil {
					view := a.budget.Snapshot()
					if view.Mode == "paused" || !view.PausedSince.IsZero() {
						phase = "资源紧张，文件指纹已暂停，等待资源恢复"
					}
				}
				if phase == lastPhase && time.Since(lastReport) < 500*time.Millisecond && read < total {
					return
				}
				lastPhase, lastReport = phase, time.Now()
				progress(fmt.Sprintf("%s：%.1f / %.1f MiB", phase, float64(read)/(1<<20), float64(total)/(1<<20)))
			}
		})
		if cache != nil && (out.State == "complete" || out.State == "timeout") {
			cache.mu.Lock()
			if len(cache.entries) < 64 {
				cache.entries[key] = fingerprintEntry{info, out}
			}
			cache.mu.Unlock()
		}
	}
	result["sha256_state"], result["sha256_bytes_read"], result["sha256_elapsed_ms"] = out.State, out.Read, out.Elapsed.Milliseconds()
	if out.Cached {
		result["sha256_cached"] = true
	}
	if out.State == "complete" {
		result["sha256"], result["sha256_computed_at"] = out.Sum, stamp(out.At)
		return ""
	}
	note := map[string]string{
		"timeout":     "文件指纹任务达到时间预算（含资源排队），未取得完整 SHA256；本次回答不重复读取同一未变化文件",
		"cancelled":   "文件指纹任务已取消，未取得完整 SHA256",
		"changed":     "文件在核查期间变化或被替换，未取得有效的整文件 SHA256",
		"unavailable": "文件无法完整读取，未取得整文件 SHA256",
	}[out.State]
	result["sha256_note"] = note
	return note
}

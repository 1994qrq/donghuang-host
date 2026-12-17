package vuln

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"time"

	"donghuang/internal/workload"
)

type feedCheck struct {
	verified       string
	checked, retry time.Time
	failures       int
	detail         string
}

func (f *Fetcher) owner() *Fetcher {
	if f.parent != nil {
		return f.parent
	}
	return f
}
func (f *Fetcher) now() time.Time {
	if clock := f.owner().clock; clock != nil {
		return clock().UTC()
	}
	return time.Now().UTC()
}
func (f *Fetcher) previousCheck(key string) feedCheck {
	o := f.owner()
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.checks[key]
}
func (f *Fetcher) remember(key string, c feedCheck) {
	o := f.owner()
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.checks == nil {
		o.checks = make(map[string]feedCheck)
	}
	if _, exists := o.checks[key]; !exists && len(o.checks) >= 16384 {
		for k := range o.checks {
			delete(o.checks, k)
			break
		}
	}
	o.checks[key] = c
}

func (f *Fetcher) failedRequest(key string, previous feedCheck, now time.Time, err error) {
	previous.failures = min(previous.failures+1, 6)
	previous.retry = now.Add(min(6*time.Hour, 15*time.Minute*time.Duration(1<<(previous.failures-1))))
	previous.detail = err.Error()
	f.remember(key, previous)
}

// Compare each incoming chunk with the verified cache. Open the staging file
// only after the first differing byte (or a shorter EOF), then copy its prefix.
func publishFeedBody(ctx context.Context, body io.Reader, path, previousSHA string, limit int64) (int64, string, bool, error) {
	var old, tmp *os.File
	var err error
	if previousSHA != "" {
		old, err = os.Open(path)
		if err != nil {
			return 0, "", false, err
		}
		defer old.Close()
	}
	var total int64
	stage := func() error {
		tmp, err = os.CreateTemp(filepath.Dir(path), "feed-*")
		if err != nil {
			return err
		}
		if total != 0 && old != nil {
			_, err = io.CopyN(tmp, workload.ContextReader{Context: ctx, Reader: io.NewSectionReader(old, 0, total)}, total)
		}
		return err
	}
	defer func() {
		if tmp != nil {
			tmp.Close()
			os.Remove(tmp.Name())
		}
	}()
	digest := sha256.New()
	incoming, stored := make([]byte, 32<<10), make([]byte, 32<<10)
	source := workload.ContextReader{Context: ctx, Reader: io.LimitReader(body, limit+1)}
	for {
		n, readErr := source.Read(incoming)
		if n > 0 {
			if int64(n) > limit-total {
				return 0, "", false, errors.New("source exceeds size budget")
			}
			chunk := incoming[:n]
			digest.Write(chunk)
			if tmp == nil {
				matches := false
				if old != nil {
					nr, e := old.ReadAt(stored[:n], total)
					if e != nil && e != io.EOF {
						return 0, "", false, e
					}
					matches = nr == n && bytes.Equal(chunk, stored[:n])
				}
				if !matches {
					if err := stage(); err != nil {
						return 0, "", false, err
					}
				}
			}
			if tmp != nil {
				if _, err := tmp.Write(chunk); err != nil {
					return 0, "", false, err
				}
			}
			total += int64(n)
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return 0, "", false, readErr
		}
	}
	if total == 0 {
		return 0, "", false, errors.New("empty source")
	}
	sum := hex.EncodeToString(digest.Sum(nil))
	if tmp == nil && sum == previousSHA {
		return total, sum, false, nil
	}
	if tmp == nil {
		if err := stage(); err != nil {
			return 0, "", false, err
		}
	}
	if err := tmp.Close(); err != nil {
		return 0, "", false, err
	}
	if old != nil {
		if err := old.Close(); err != nil {
			return 0, "", false, err
		}
	}
	if err := ctx.Err(); err != nil {
		return 0, "", false, err
	}
	if err := replaceFile(tmp.Name(), path); err != nil {
		return 0, "", false, err
	}
	return total, sum, true, nil
}

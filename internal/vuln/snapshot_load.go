package vuln

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"runtime/debug"
	"runtime/metrics"
	"strings"
	"time"

	"donghuang/internal/storage"
	"donghuang/internal/workload"
)

var snapshotFields = func() map[string]int {
	t := reflect.TypeOf(Snapshot{})
	fields := make(map[string]int, t.NumField())
	for i := 0; i < t.NumField(); i++ {
		name, _, _ := strings.Cut(t.Field(i).Tag.Get("json"), ",")
		if name != "" && name != "-" {
			fields[name] = i
		}
	}
	return fields
}()

const SnapshotItemLimit = 50000

// CheckHistory visits each top-level record separately using the production JSON reader.
func CheckHistory(ctx context.Context, src io.Reader, size, items int64) error {
	if size < 2 || size > SnapshotReadLimit() || items < 1 || items > SnapshotItemLimit {
		return errors.New("漏洞快照读取限制无效")
	}
	input, err := openSnapshotInput(io.LimitReader(src, size+1), SnapshotReadLimit())
	if err != nil {
		return err
	}
	defer input.Close()
	metadata := 0
	visitor := storage.JSONVisitor{
		Arrays: map[string]bool{"findings": true, "sources": true, "coverage": true},
		Field: func(name string, raw json.RawMessage) error {
			if name != "findings" && name != "coverage" && name != "sources" {
				metadata += len(name) + len(raw)
			}
			if (input.gz != nil || size > legacySnapshotBytes) && metadata > 1<<20 {
				return errors.New("大型漏洞快照元数据超过预算")
			}
			return nil
		},
		Item: func(name string, ordinal int64, raw json.RawMessage) error {
			if ordinal >= items {
				return fmt.Errorf("%s 超过目标版本的 %d 条上限", name, items)
			}
			return nil
		},
	}
	if input.gz == nil && size <= legacySnapshotBytes {
		return storage.VisitLegacySnapshotJSON(ctx, input, size, visitor)
	}
	if input.gz != nil {
		size = SnapshotReadLimit()
	}
	return storage.VisitJSON(ctx, input, size, snapshotRowBytes, visitor)
}

// Decode one finding, source or coverage row at a time and reuse identical strings
// before moving on. The digest covers the original bytes (including
// whitespace); it is never a hash of a re-encoding or of a partial read.
func loadSnapshotFile(f *os.File, input *snapshotInput, size int64, withDigest bool) (Snapshot, string, error) {
	var s Snapshot
	var reader io.Reader = input
	large := input.gz != nil || size > legacySnapshotBytes
	hash := sha256.New()
	if withDigest {
		reader = io.TeeReader(reader, hash)
	}
	pool := loadedStringPool{entryLimit: loadedStringEntryLimit, byteLimit: loadedStringByteLimit}
	value := reflect.ValueOf(&s).Elem()
	var metadataBytes int
	arrays := map[string]bool{"findings": true, "sources": true, "coverage": true}
	heapLimit := debug.SetMemoryLimit(-1)
	var sampled time.Time
	checkMemory := func() error {
		if !large {
			return nil
		}
		values := []metrics.Sample{{Name: "/gc/heap/live:bytes"}}
		metrics.Read(values)
		if values[0].Value.Uint64()+(16<<20) >= uint64(heapLimit) {
			return errors.New("读取大型漏洞历史时可用内存不足，保留原文件；请释放内存或调高服务内存预算后重试")
		}
		if runtime.GOOS == "linux" && (sampled.IsZero() || time.Since(sampled) > 250*time.Millisecond) {
			sample := workload.ReadSampleFor("/", 32<<20, 32<<20)
			sampled = time.Now()
			if (sample.HostKnown && sample.HostAvailable < 32<<20) || (sample.Known && sample.Headroom < 32<<20) {
				return errors.New("主机或服务内存余量不足，暂停读取大型漏洞历史；文件已保留，释放资源后可重试")
			}
		}
		return nil
	}
	if err := checkMemory(); err != nil {
		return Empty(), "", err
	}
	visit := storage.JSONVisitor{
		Arrays: arrays,
		Field: func(name string, raw json.RawMessage) error {
			if arrays[name] {
				if string(raw) == "[]" {
					switch name {
					case "findings":
						s.Findings = []Finding{}
					case "sources":
						s.Sources = []Source{}
					case "coverage":
						s.Coverage = []Coverage{}
					}
				}
				return nil
			}
			metadataBytes += len(raw) + len(name)
			if large && metadataBytes > 1<<20 {
				return errors.New("大型漏洞快照元数据超过预算")
			}
			if i, ok := snapshotFields[name]; ok {
				return json.Unmarshal(raw, value.Field(i).Addr().Interface())
			}
			return nil
		},
		Item: func(name string, i int64, raw json.RawMessage) error {
			if i >= SnapshotItemLimit {
				return fmt.Errorf("漏洞状态 %s 超过 50000 条，未载入", name)
			}
			if i%64 == 0 {
				if err := checkMemory(); err != nil {
					return err
				}
			}
			switch name {
			case "findings":
				var row Finding
				if err := json.Unmarshal(raw, &row); err != nil {
					return err
				}
				s.Findings = append(s.Findings, row)
				pool.snapshot(&Snapshot{Findings: s.Findings[i:]})
			case "sources":
				var row Source
				if err := json.Unmarshal(raw, &row); err != nil {
					return err
				}
				s.Sources = append(s.Sources, row)
				pool.snapshot(&Snapshot{Sources: s.Sources[i:]})
			case "coverage":
				var row Coverage
				if err := json.Unmarshal(raw, &row); err != nil {
					return err
				}
				s.Coverage = append(s.Coverage, row)
				pool.snapshot(&Snapshot{Coverage: s.Coverage[i:]})
			}
			return nil
		},
	}
	var err error
	if !large {
		err = storage.VisitLegacySnapshotJSON(context.Background(), reader, size, visit)
	} else {
		err = storage.VisitJSON(context.Background(), reader, SnapshotReadLimit(), snapshotRowBytes, visit)
	}
	if err == nil {
		pool.strings(s.Warnings)
	}
	if err != nil {
		return Empty(), "", fmt.Errorf("漏洞状态读取失败：%w", err)
	}
	if pos, er := f.Seek(0, io.SeekCurrent); er != nil || pos != size {
		return Empty(), "", errors.New("漏洞状态在读取期间发生变化")
	}
	if s.Version != 1 || len(s.Findings) > SnapshotItemLimit {
		return Empty(), "", errors.New("漏洞状态格式无效")
	}
	if withDigest {
		return s, hex.EncodeToString(hash.Sum(nil)), nil
	}
	return s, "", nil
}

func syncRecoveredSnapshot(read *os.File, dir string) error {
	current, err := os.OpenFile(filepath.Join(dir, "snapshot.json"), os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer current.Close()
	observed, err := read.Stat()
	if err != nil {
		return err
	}
	onDisk, err := current.Stat()
	if err != nil {
		return err
	}
	if !os.SameFile(observed, onDisk) {
		return errors.New("历史快照在恢复期间被替换，未确认恢复")
	}
	if err = current.Sync(); err != nil {
		return err
	}
	return syncSnapshotDirectory(dir)
}

package vuln

import (
	"bufio"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime/debug"
	"time"
)

// Limit the expanded v1 stream separately from the file. The normal write
// budget stays within rc.10–12 limits. Going beyond that requires an explicit
// local choice because older readers cannot consume the expanded history.
const extendedSnapshotBytes int64 = 192 << 20
const compressAtFindings = 4096

func validateSnapshotItems(s Snapshot) error {
	if max(len(s.Findings), len(s.Sources), len(s.Coverage)) > SnapshotItemLimit {
		return fmt.Errorf("漏洞证据单类超过 %d 条（发现 %d、覆盖 %d、来源 %d），未截断，保留上次完整证据", SnapshotItemLimit, len(s.Findings), len(s.Coverage), len(s.Sources))
	}
	return nil
}

func (e *Engine) rejectOversizedScan() {
	e.stateMu.Lock()
	defer e.stateMu.Unlock()
	e.snapshotWrites.Failures.Add(1)
	e.snapshotProblem("write_failed", "items")
}

func snapshotWriteLimit() int64 {
	if os.Getenv("DONGHUANG_VULN_SNAPSHOT_MIB") == "192" && debug.SetMemoryLimit(-1) >= 4*extendedSnapshotBytes {
		return extendedSnapshotBytes
	}
	if debug.SetMemoryLimit(-1) < 4*maxSnapshotBytes {
		return legacySnapshotBytes
	}
	return maxSnapshotBytes
}

// gzip is only an envelope. Hashing, exports, shadow migration, preflight
// and memory checks all operate on the same bounded stream of JSON bytes.
// Permit exactly one complete member. The decoder must reach EOF (CRC and
// size verified) before any caller treats the result as publishable.
type snapshotInput struct {
	src     *bufio.Reader
	gz      *gzip.Reader
	logical int64
	limit   int64
}

func openSnapshotInput(stream io.Reader, limit int64) (*snapshotInput, error) {
	r := &snapshotInput{src: bufio.NewReaderSize(stream, 64<<10), limit: limit}
	magic, err := r.src.Peek(2)
	if err != nil {
		return nil, err
	}
	if magic[0] == 0x1f && magic[1] == 0x8b {
		r.gz, err = gzip.NewReader(r.src)
		if err != nil {
			return nil, err
		}
		r.gz.Multistream(false)
	}
	return r, nil
}

func (r *snapshotInput) Read(buf []byte) (int, error) {
	if r.logical > r.limit {
		return 0, &snapshotCapacityError{r.limit}
	}
	if int64(len(buf)) > r.limit-r.logical+1 {
		buf = buf[:r.limit-r.logical+1]
	}
	var stream io.Reader = r.src
	if r.gz != nil {
		stream = r.gz
	}
	n, err := stream.Read(buf)
	r.logical += int64(n)
	if r.logical > r.limit {
		return 0, &snapshotCapacityError{r.limit}
	}
	if err == io.EOF && r.gz != nil {
		if _, extra := r.src.Peek(1); extra != io.EOF {
			if extra != nil {
				return n, extra
			}
			return n, errors.New("漏洞快照压缩流之后有额外数据")
		}
	}
	return n, err
}
func (r *snapshotInput) Close() error {
	if r.gz != nil {
		return r.gz.Close()
	}
	return nil
}

type SnapshotCapacity struct {
	State                  string     `json:"state"`
	Encoding               string     `json:"encoding,omitempty"`
	StoredBytes            int64      `json:"stored_bytes"`
	LogicalBytes           int64      `json:"logical_bytes"`
	WriteLimit             int64      `json:"write_limit_bytes"`
	ReadLimit              int64      `json:"read_limit_bytes"`
	ItemLimit              int        `json:"item_limit"`
	Findings               int        `json:"findings"`
	Sources                int        `json:"sources"`
	Coverage               int        `json:"coverage"`
	NearLimit              bool       `json:"near_limit"`
	RequiresExtendedReader bool       `json:"requires_extended_reader"`
	LastPublished          *time.Time `json:"last_published_at,omitempty"`
	LastCheck              *time.Time `json:"last_checked_at,omitempty"`
	Problem                string     `json:"problem,omitempty"`
}

func (e *Engine) SnapshotCapacity() SnapshotCapacity {
	c := SnapshotCapacity{State: "not_scanned"}
	if x := e.capacity.Load(); x != nil {
		c = *x
	}
	c.ReadLimit = SnapshotReadLimit()
	c.WriteLimit = snapshotWriteLimit()
	c.ItemLimit = SnapshotItemLimit
	c.RequiresExtendedReader = c.LogicalBytes > maxSnapshotBytes
	c.NearLimit = c.LogicalBytes*10 >= c.WriteLimit*9 || max(c.Findings, c.Coverage, c.Sources)*10 >= c.ItemLimit*9
	return c
}

func (e *Engine) publication(s Snapshot, stored, logical int64, compressed bool) {
	c := SnapshotCapacity{State: "available", StoredBytes: stored, LogicalBytes: logical, Encoding: "json", Findings: len(s.Findings), Sources: len(s.Sources), Coverage: len(s.Coverage)}
	if compressed {
		c.Encoding = "gzip"
	}
	if !s.Completed.IsZero() && s.State != "running" && s.State != "interrupted" {
		t := s.Completed
		c.LastPublished = &t
		c.LastCheck = &t
	}
	e.capacity.Store(&c)
}

func (e *Engine) snapshotProblem(state, problem string) {
	c := e.SnapshotCapacity()
	c.State = state
	c.Problem = problem
	e.capacity.Store(&c)
}

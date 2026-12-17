package inventory

import (
	"bytes"
	"context"
	"crypto/sha256"
	"donghuang/internal/workload"
	"encoding/hex"
	"io"
	"os"
	"regexp"
	"time"
)

// SourceRuntime is evidence from a running, non-package executable. It is not
// package-manager evidence and says nothing about local security backports.
type SourceRuntime struct {
	VerifiedAt *time.Time `json:"verified_at,omitempty"`
	Component  string     `json:"component"`
	Version    string     `json:"version,omitempty"`
	State      string     `json:"state"`
	Reason     string     `json:"reason,omitempty"`
	SHA256     string     `json:"sha256,omitempty"`
	EvidenceID string     `json:"evidence_id,omitempty"`
	PID        int        `json:"pid"`
	StartTicks string     `json:"start_ticks,omitempty"`
	CodeState  string     `json:"code_state,omitempty"`
}

var phpBanner = regexp.MustCompile(`X-Powered-By: PHP/(8\.[0-9]{1,2}\.[0-9]{1,3}|7\.[0-9]{1,2}\.[0-9]{1,3}|5\.[0-9]{1,2}\.[0-9]{1,3})\x00`)
var phpHeader = regexp.MustCompile(`(?m)^#define PHP_VERSION "([0-9]+\.[0-9]+\.[0-9]+)"\r?$`)
var phpConfig = regexp.MustCompile(`(?m)^version=["']([0-9]+\.[0-9]+\.[0-9]+)["']\r?$`)

// Fixed-size streaming retains a complete banner across every chunk boundary.
// Do not allocate in proportion to the executable size or execute its contents.
func streamPHP(ctx context.Context, r io.Reader) (string, map[string]bool, int64, error) {
	h := sha256.New()
	versions := map[string]bool{}
	buf := make([]byte, 64*1024+64)
	carry, total := 0, int64(0)
	nextCheckpoint := int64(0)
	for {
		if total >= nextCheckpoint {
			if err := workload.Checkpoint(ctx, "分块核验 PHP 文件"); err != nil {
				return "", versions, total, err
			}
			nextCheckpoint = total + (1 << 20)
		}
		if err := ctx.Err(); err != nil {
			return "", versions, total, err
		}
		n, err := r.Read(buf[carry : 64*1024+carry])
		if n > 0 {
			if total == 0 && (n < 4 || !bytes.Equal(buf[carry:carry+4], []byte("\x7fELF"))) {
				return "", versions, 0, io.ErrUnexpectedEOF
			}
			total += int64(n)
			if total > 128<<20 {
				return "", versions, total, io.ErrShortBuffer
			}
			h.Write(buf[carry : carry+n])
			for _, m := range phpBanner.FindAllSubmatch(buf[:carry+n], -1) {
				versions[string(m[1])] = true
				if len(versions) > 1 {
					return "", versions, total, nil
				}
			}
			end := carry + n
			carry = min(64, end)
			copy(buf[:carry], buf[end-carry:end])
		}
		if err == io.EOF {
			return hex.EncodeToString(h.Sum(nil)), versions, total, nil
		}
		if err != nil {
			return "", versions, total, err
		}
	}
}
func sameRuntimeFile(a, b os.FileInfo) bool {
	return a != nil && b != nil && os.SameFile(a, b) && a.Size() == b.Size() && a.ModTime().Equal(b.ModTime()) && runtimeIdentity(a) == runtimeIdentity(b)
}

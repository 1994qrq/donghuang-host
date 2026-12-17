package workload

import (
	"context"
	"io"
	"time"
)

// Reader checkpoints even inside a decoder's Skip/DecodeElement operation.
// Reads remain bounded while a single XML element spans many input buffers.
func Reader(ctx context.Context, r io.Reader) io.Reader {
	return &pacedReader{ctx: ctx, r: r, bytes: 1 << 20}
}

// ReaderWithCheckpoint reports immediately before a potentially blocking
// admission checkpoint, so consumers can expose resource-pressure pauses.
func ReaderWithCheckpoint(ctx context.Context, r io.Reader, before func()) io.Reader {
	return &pacedReader{ctx: ctx, r: r, bytes: 1 << 20, before: before}
}

// ReadRate bounds optional sequential I/O even on a fast host. This is a
// per-task ceiling, not a promise about storage throughput. Checkpoint still
// controls admission and memory-pressure pauses.
func ReadRate(ctx context.Context) int64 {
	t, _ := ctx.Value(contextKey{}).(*task)
	if t == nil {
		return 64 << 20
	}
	b := t.budget
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.mode != "normal" || b.sample.At.IsZero() || time.Since(b.sample.At) > 20*time.Second {
		return 8 << 20
	}
	return 64 << 20
}

type pacedReader struct {
	ctx    context.Context
	r      io.Reader
	bytes  int
	before func()
}

func (r *pacedReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	if r.bytes >= 1<<20 {
		if r.before != nil {
			r.before()
		}
		if err := Checkpoint(r.ctx, ""); err != nil {
			return 0, err
		}
		r.bytes = 0
	}
	n, err := r.r.Read(p[:min(len(p), 64<<10)])
	r.bytes += n
	return n, err
}

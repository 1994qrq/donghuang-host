package workload

import (
	"context"
	"errors"
	"io"
	"os"
)

// ContextReader deliberately hides WriterTo/ReaderFrom optimizations, so local
// file hashing and buffered copies cannot bypass cooperative cancellation.
type ContextReader struct {
	Context context.Context
	Reader  io.Reader
}

func (r ContextReader) Read(p []byte) (int, error) {
	if err := r.Context.Err(); err != nil {
		return 0, err
	}
	return r.Reader.Read(p[:min(len(p), 64<<10)])
}

type ContextWriter struct {
	Context context.Context
	Writer  io.Writer
}

func (w ContextWriter) Write(p []byte) (int, error) {
	written := 0
	for len(p) > 0 {
		if err := w.Context.Err(); err != nil {
			return written, err
		}
		part := p[:min(len(p), 64<<10)]
		n, err := w.Writer.Write(part)
		written += n
		if err != nil {
			return written, err
		}
		if n != len(part) {
			return written, io.ErrShortWrite
		}
		p = p[n:]
	}
	return written, w.Context.Err()
}

func ReadFile(ctx context.Context, path string, limit int64) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() < 0 || info.Size() > limit {
		return nil, errors.New("本地扫描输入不是预算内的普通文件")
	}
	b := make([]byte, int(info.Size()))
	r := ContextReader{ctx, f}
	if _, err = io.ReadFull(r, b); err != nil {
		return nil, err
	}
	var tail [1]byte
	if n, err := r.Read(tail[:]); err != io.EOF || n != 0 {
		if err != nil && err != io.EOF {
			return nil, err
		}
		return nil, errors.New("扫描输入在读取期间改变")
	}
	return b, ctx.Err()
}

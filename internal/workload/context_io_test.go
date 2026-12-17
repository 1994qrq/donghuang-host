package workload

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
)

type cancellingReader struct {
	cancel context.CancelFunc
	calls  int
}

func (r *cancellingReader) Read(p []byte) (int, error) {
	r.calls++
	r.cancel()
	clear(p)
	return len(p), nil
}

type cancellingWriter struct {
	cancel context.CancelFunc
	calls  int
}

func (w *cancellingWriter) Write(p []byte) (int, error) { w.calls++; w.cancel(); return len(p), nil }

func TestContextIOStopsBetweenBoundedChunks(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	r := &cancellingReader{cancel: cancel}
	n, err := io.Copy(io.Discard, ContextReader{ctx, r})
	if !errors.Is(err, context.Canceled) || r.calls != 1 || n > 64<<10 {
		t.Fatal(n, err, r.calls)
	}
	ctx, cancel = context.WithCancel(context.Background())
	w := &cancellingWriter{cancel: cancel}
	n, err = io.Copy(ContextWriter{ctx, w}, bytes.NewReader(make([]byte, 2<<20)))
	if !errors.Is(err, context.Canceled) || w.calls != 1 || n != 64<<10 {
		t.Fatal(n, err, w.calls)
	}
}

func TestReadFileContextAndBounds(t *testing.T) {
	path := filepath.Join(t.TempDir(), "input")
	if err := os.WriteFile(path, []byte("hello"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadFile(context.Background(), path, 4); err == nil {
		t.Fatal("over budget input read")
	}
	if b, err := ReadFile(context.Background(), path, 5); err != nil || string(b) != "hello" {
		t.Fatal(string(b), err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := ReadFile(ctx, path, 5); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestCancelledCheckpointDoesNotLookLikeExternalWait(t *testing.T) {
	b := New()
	ctx, done := b.Task(context.Background(), "scan")
	defer done()
	ctx, cancel := context.WithCancel(ctx)
	if err := Checkpoint(ctx, "phase"); err != nil {
		t.Fatal(err)
	}
	cancel()
	if err := Checkpoint(ctx, "next"); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	Release(ctx, true)
	v := b.Snapshot()
	if len(v.Jobs) != 1 || v.Jobs[0].State != "cancelled" || b.active != 0 {
		t.Fatal(v, b.active)
	}
}

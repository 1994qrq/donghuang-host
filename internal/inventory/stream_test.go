package inventory

import (
	"bytes"
	"context"
	"crypto/sha256"
	"donghuang/internal/workload"
	"encoding/hex"
	"testing"
	"time"
)

func TestPHPStreamingEveryBannerBoundary(t *testing.T) {
	banner := []byte("X-Powered-By: PHP/8.2.28\x00")
	for offset := 0; offset < len(banner); offset++ {
		data := make([]byte, 128*1024)
		copy(data, "\x7fELF")
		copy(data[64*1024-offset:], banner)
		got, v, n, e := streamPHP(context.Background(), bytes.NewReader(data))
		want := sha256.Sum256(data)
		if e != nil || got != hex.EncodeToString(want[:]) || !v["8.2.28"] || n != int64(len(data)) {
			t.Fatalf("offset %d: %s %v %v", offset, got, v, e)
		}
	}
}
func TestPHPStreamingCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, _, e := streamPHP(ctx, bytes.NewReader([]byte("\x7fELF"))); e != context.Canceled {
		t.Fatal(e)
	}
}

type pressuredShortReader struct {
	r *bytes.Reader
	b *workload.Budget
	n int
}

func (r *pressuredShortReader) Read(p []byte) (int, error) {
	n, e := r.r.Read(p[:min(7777, len(p))])
	r.n += n
	if r.n > 200000 {
		r.b.Update(workload.Sample{At: time.Now(), Known: true, CPUs: 1, HostTotal: 2 << 30, HostAvailable: 32 << 20, MemoryLimit: 256 << 20, Headroom: 100 << 20})
	}
	return n, e
}
func TestPHPShortReadsStillPauseUnderPressure(t *testing.T) {
	data := make([]byte, 4<<20)
	copy(data, "\x7fELFX-Powered-By: PHP/8.2.28\x00")
	b := workload.New()
	b.Update(workload.Sample{At: time.Now(), Known: true, CPUs: 1, HostTotal: 2 << 30, HostAvailable: 512 << 20, MemoryLimit: 256 << 20, Headroom: 100 << 20})
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	ctx, done := b.Task(ctx, "stream")
	defer done()
	r := &pressuredShortReader{r: bytes.NewReader(data), b: b}
	_, _, _, err := streamPHP(ctx, r)
	if err != context.DeadlineExceeded || r.n > 2<<20 {
		t.Fatalf("read ignored pressure: bytes=%d error=%v", r.n, err)
	}
}
func BenchmarkPHPStreaming60MiB(b *testing.B) {
	data := make([]byte, 60<<20)
	copy(data, "\x7fELFX-Powered-By: PHP/8.2.28\x00")
	b.ReportAllocs()
	b.SetBytes(int64(len(data)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, v, _, err := streamPHP(context.Background(), bytes.NewReader(data)); err != nil || !v["8.2.28"] {
			b.Fatal(err)
		}
	}
}

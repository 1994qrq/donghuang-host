package hostagent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"donghuang/internal/workload"
)

func fingerprintFixture(t *testing.T) (*os.Root, os.FileInfo, string) {
	t.Helper()
	dir := t.TempDir()
	name := filepath.Join(dir, "binary")
	if err := os.WriteFile(name, []byte("fixture-file-content"), 0600); err != nil {
		t.Fatal(err)
	}
	fs, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { fs.Close() })
	info, err := fs.Lstat("binary")
	if err != nil {
		t.Fatal(err)
	}
	return fs, info, name
}

func TestFingerprintRejectsChangeDuringRead(t *testing.T) {
	for _, kind := range []string{"grow", "truncate", "rewrite", "replace", "cancel"} {
		t.Run(kind, func(t *testing.T) {
			fs, info, name := fingerprintFixture(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := false
			got := hashFileContext(ctx, fs, "/binary", info, func(n, _ int64) {
				if done || n != 0 {
					return
				}
				done = true
				var err error
				switch kind {
				case "grow":
					err = os.WriteFile(name, []byte("fixture-file-content-plus-new-content"), 0600)
				case "truncate":
					err = os.Truncate(name, 1)
				case "rewrite":
					err = os.WriteFile(name, []byte("Fixture-file-content"), 0600)
					if err == nil {
						err = os.Chtimes(name, info.ModTime(), info.ModTime().Add(time.Second))
					}
				case "replace":
					if runtime.GOOS == "windows" {
						cancel()
						return
					} // Windows refuses replacing an open descriptor.
					err = os.Rename(name, name+".old")
					if err == nil {
						err = os.WriteFile(name, []byte("fixture-file-content"), 0600)
					}
				case "cancel":
					cancel()
				}
				if err != nil {
					t.Fatal(err)
				}
			})
			want := "changed"
			if kind == "cancel" || kind == "replace" && runtime.GOOS == "windows" {
				want = "cancelled"
			}
			if got.State != want || got.Sum != "" {
				t.Fatalf("%+v", got)
			}
			if got.Read > info.Size() {
				t.Fatal("read appended content", got.Read)
			}
		})
	}
}

func TestFingerprintBudgetPauseTimeoutAndRecovery(t *testing.T) {
	a, _ := newConfiguredAgent(t)
	fs, info, name := fingerprintFixture(t)
	a.budget.Update(workload.Sample{Known: true, At: time.Now(), HostAvailable: 16 << 20, Headroom: 16 << 20})
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	result := map[string]any{}
	a.fileFingerprint(ctx, fs, filepath.Dir(name), "/binary", info, result, nil)
	if result["sha256_state"] != "timeout" || result["sha256"] != nil || result["sha256_bytes_read"] != int64(0) {
		t.Fatal(result)
	}
	if len(a.budget.Snapshot().Jobs) != 0 {
		t.Fatal("timed-out task retained its slot")
	}
	for range 3 {
		a.budget.Update(workload.Sample{Known: true, At: time.Now(), CPUs: 4, HostAvailable: 1 << 30, Headroom: 512 << 20, MemoryLimit: 1 << 30})
	}
	result = map[string]any{}
	a.fileFingerprint(context.Background(), fs, filepath.Dir(name), "/binary", info, result, nil)
	if result["sha256_state"] != "complete" || len(a.budget.Snapshot().Jobs) != 0 {
		t.Fatal(result, a.budget.Snapshot())
	}
}

func TestFingerprintCancellationReleasesQueue(t *testing.T) {
	a, _ := newConfiguredAgent(t)
	fs, info, name := fingerprintFixture(t)
	held, finish := a.budget.Task(context.Background(), "other work")
	defer finish()
	if err := workload.Checkpoint(held, "busy"); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	result := map[string]any{}
	a.fileFingerprint(ctx, fs, filepath.Dir(name), "/binary", info, result, func(string) { cancel() })
	if result["sha256_state"] != "cancelled" || result["sha256_bytes_read"] != int64(0) {
		t.Fatal(result)
	}
	if len(a.budget.Snapshot().Jobs) != 1 {
		t.Fatal("cancelled task leaked")
	}
}

func TestFingerprintReusesSingleSlotAssessmentBudget(t *testing.T) {
	a, _ := newConfiguredAgent(t)
	fs, info, name := fingerprintFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ctx, finish := a.budget.Task(ctx, "AI 主机巡检")
	defer finish()
	if err := workload.Checkpoint(ctx, "tool"); err != nil {
		t.Fatal(err)
	}
	result := map[string]any{}
	a.fileFingerprint(ctx, fs, filepath.Dir(name), "/binary", info, result, nil)
	if result["sha256_state"] != "complete" {
		t.Fatal("nested task blocked itself", result)
	}
}

func TestReadLargeTextDoesNotHashWholeLog(t *testing.T) {
	a, _ := newConfiguredAgent(t)
	a.sensorRoot = t.TempDir()
	file, err := os.Create(filepath.Join(a.sensorRoot, "access.log"))
	if err != nil {
		t.Fatal(err)
	}
	block := []byte("GET / ordinary-log-line\n")
	for range 20000 {
		if _, err := file.Write(block); err != nil {
			t.Fatal(err)
		}
	}
	file.Close()
	a.budget.Update(workload.Sample{Known: true, At: time.Now(), HostAvailable: 16 << 20, Headroom: 16 << 20})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	result, check := a.runCheckContext(ctx, checkRequest{Tool: "read_file", Path: "/access.log"}, newAliaser(nil, nil), nil)
	if check.Failed || result["sha256_state"] != "not_requested" || result["sha256"] != nil || result["content"] == nil || ctx.Err() != nil {
		t.Fatal(result, check)
	}
	if len(a.budget.Snapshot().Jobs) != 0 {
		t.Fatal("text excerpt started full hash work")
	}
	result, check = a.runCheckContext(ctx, checkRequest{Tool: "read_file", Path: "/access.log", Line: 19000}, newAliaser(nil, nil), nil)
	if check.Failed || result["more_below"] != true || result["note"] != "起始行超出本次读取的前 256 KiB 范围，后续内容尚未读取" {
		t.Fatal(result, check)
	}
}

func TestFingerprintSessionCacheRevalidatesIdentity(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("cache requires native inode change timestamp")
	}
	a, _ := newConfiguredAgent(t)
	fs, info, name := fingerprintFixture(t)
	ctx := withFingerprintCache(context.Background())
	first, second := map[string]any{}, map[string]any{}
	a.fileFingerprint(ctx, fs, filepath.Dir(name), "/binary", info, first, nil)
	a.fileFingerprint(ctx, fs, filepath.Dir(name), "/binary", info, second, nil)
	if second["sha256_cached"] != true || first["sha256"] != second["sha256"] {
		t.Fatal(first, second)
	}
	if err := os.WriteFile(name, []byte("different"), 0600); err != nil {
		t.Fatal(err)
	}
	info, _ = fs.Lstat("binary")
	third := map[string]any{}
	a.fileFingerprint(ctx, fs, filepath.Dir(name), "/binary", info, third, nil)
	if third["sha256_cached"] == true || third["sha256"] == first["sha256"] || third["sha256_state"] != "complete" {
		t.Fatal(third)
	}
}

// Optional independent-file acceptance: create a materialized large file in an
// isolated VM, record sha256sum, then supply its path. This never executes it.
func TestNativeFingerprintAcceptance(t *testing.T) {
	name := os.Getenv("DONGHUANG_HASH_ACCEPTANCE_FILE")
	if name == "" {
		t.Skip("isolated native file acceptance only")
	}
	info, err := os.Stat(name)
	if err != nil {
		t.Fatal(err)
	}
	fs, err := os.OpenRoot(filepath.Dir(name))
	if err != nil {
		t.Fatal(err)
	}
	defer fs.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	got := hashFileContext(ctx, fs, "/"+filepath.Base(name), info, nil)
	f, err := os.Open(name)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		t.Fatal(err)
	}
	if got.State != "complete" || got.Sum != hex.EncodeToString(h.Sum(nil)) || got.Read != info.Size() {
		t.Fatal(got)
	}
	t.Logf("complete bytes=%d sha256=%s elapsed_ms=%d", got.Read, got.Sum, got.Elapsed.Milliseconds())
}

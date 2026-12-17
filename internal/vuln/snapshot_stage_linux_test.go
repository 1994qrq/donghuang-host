//go:build linux

package vuln

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

type snapshotWriteHook func([]byte) (int, error)

func (f snapshotWriteHook) Write(b []byte) (int, error) { return f(b) }
func stageData() Snapshot {
	s := Empty()
	for i := 0; i < 512; i++ {
		s.Findings = append(s.Findings, Finding{Summary: strings.Repeat("x", 8192)})
	}
	return s
}

func TestSnapshotKilledWriterRecovery(t *testing.T) {
	if d := os.Getenv("DONGHUANG_TEST_KILLED_SNAPSHOT_CHILD"); d != "" {
		m := 0
		hook := snapshotWriteHook(func(b []byte) (int, error) {
			m += len(b)
			if m > 128<<10 {
				if err := os.WriteFile(filepath.Join(d, "child-ready"), []byte("1"), 0600); err != nil {
					return 0, err
				}
				time.Sleep(time.Minute)
			}
			return len(b), nil
		})
		t.Fatal(saveSnapshotContextWithDigest(context.Background(), filepath.Join(d, "snapshot.json"), stageData(), legacySnapshotBytes, hook))
		return
	}
	dir := t.TempDir()
	e := New(dir)
	defer e.Close()
	s := Empty()
	s.State = "previous"
	if err := e.Save(s); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestSnapshotKilledWriterRecovery$")
	cmd.Env = append(os.Environ(), "DONGHUANG_TEST_KILLED_SNAPSHOT_CHILD="+dir)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill() }()
	deadline := time.Now().Add(10 * time.Second)
	for {
		if _, err := os.Stat(filepath.Join(dir, "child-ready")); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("writer did not reach staged write")
		}
		time.Sleep(10 * time.Millisecond)
	}
	// A reader must never reclaim a live writer's temporary evidence.
	if r, err := e.Load(); err != nil || r.State != "previous" {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, snapshotPendingName)); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	if cmd.Wait() == nil {
		t.Fatal("writer did not receive SIGKILL")
	}
	if r, err := e.Load(); err != nil || r.State != "previous" {
		t.Fatal("prior history not readable after SIGKILL", err)
	}
	if _, err := os.Stat(filepath.Join(dir, snapshotPendingName)); !os.IsNotExist(err) {
		t.Fatal("abandoned stage not reclaimed on recovery")
	}
}

func TestSnapshotConcurrentRealENOSPC(t *testing.T) {
	dir := os.Getenv("DONGHUANG_TEST_CAPACITY_TMPFS")
	if dir == "" {
		t.Skip("requires disposable 80 MiB tmpfs")
	}
	var fs syscall.Statfs_t
	if err := syscall.Statfs(dir, &fs); err != nil || fs.Type != 0x01021994 || int64(fs.Blocks)*fs.Bsize != 80<<20 {
		t.Fatal("expected dedicated 80 MiB tmpfs", err)
	}
	e := New(dir)
	defer e.Close()
	old := Empty()
	old.State = "before-test"
	if err := e.Save(old); err != nil {
		t.Fatal(err)
	}
	name := filepath.Join(dir, "snapshot.json")
	want, _ := fileHash(name)
	fill, err := os.OpenFile(filepath.Join(dir, "fill-test"), os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(fill.Name())
	defer fill.Close()
	filled := false
	hook := snapshotWriteHook(func(b []byte) (int, error) {
		if !filled {
			filled = true
			if er := syscall.Fstatfs(int(fill.Fd()), &fs); er != nil {
				return 0, er
			}
			if er := syscall.Fallocate(int(fill.Fd()), 0, 0, int64(fs.Bavail)*fs.Bsize); er != nil {
				t.Fatalf("fixture could not fill admitted area: %v", er)
			}
		}
		return len(b), nil
	})
	err = saveSnapshotContextWithDigest(context.Background(), name, stageData(), legacySnapshotBytes, hook)
	if !filled || !errors.Is(err, syscall.ENOSPC) {
		t.Fatal("kernel must actually refuse the staging write", err)
	}
	got, err := fileHash(name)
	if err != nil || got != want {
		t.Fatal("existing evidence lost", err)
	}
	if _, err := os.Stat(filepath.Join(dir, snapshotPendingName)); !os.IsNotExist(err) {
		t.Fatal("failed stage retained")
	}
}

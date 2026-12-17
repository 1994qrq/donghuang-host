//go:build linux

package hostagent

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestNativeQuickReadRefusesFIFODevicesAndLinksBeforeIO(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if err := syscall.Mkfifo(filepath.Join(dir, "fifo"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/dev/null", filepath.Join(dir, "device")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "file"), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(filepath.Join(dir, "file"), filepath.Join(dir, "hard")); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"fifo", "device", "hard"} {
		done := make(chan error, 1)
		go func() {
			f, e := quickOpenRead(root, name)
			if e == nil {
				f.Close()
			}
			done <- e
		}()
		select {
		case e := <-done:
			if e == nil {
				t.Fatal("special file accepted", name)
			}
		case <-time.After(time.Second):
			t.Fatal("special file blocked reader", name)
		}
	}
}

func TestNativeQuickReadRejectsIntermediateSymlink(t *testing.T) {
	dir := t.TempDir()
	candidateFile(t, dir, "real/package.json", `{"type":"module"}`)
	if err := os.Symlink("real", filepath.Join(dir, "src")); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if _, err := quickRead(root, "src/package.json", 1024); err == nil {
		t.Fatal("intermediate symlink read")
	}
}

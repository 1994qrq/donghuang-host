//go:build linux

package inventory

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestUntrustedFIFOIsRejectedWithoutBlocking(t *testing.T) {
	dir := t.TempDir()
	if err := syscall.Mkfifo(filepath.Join(dir, "package.json"), 0600); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	done := make(chan error, 1)
	go func() { _, err := read(root, "package.json", 1024); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("FIFO accepted")
		}
	case <-time.After(time.Second):
		t.Fatal("service-controlled FIFO blocked inventory")
	}
}

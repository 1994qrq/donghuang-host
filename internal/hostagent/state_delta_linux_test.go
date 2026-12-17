package hostagent

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestNewDeltaWaitsForOldUpdaterTransaction(t *testing.T) {
	path := filepath.Join(t.TempDir(), "update.lock")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	if release, ok := holdDeltaUpgradeGuard(path); ok {
		release()
		t.Fatal("new sidecar admitted while old updater owns transaction")
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_UN); err != nil {
		t.Fatal(err)
	}
	release, ok := holdDeltaUpgradeGuard(path)
	if !ok {
		t.Fatal("completed transaction did not release format gate")
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err == nil {
		t.Fatal("transaction raced a live new-format append")
	}
	release()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
}

func TestStateDeltaRejectsSymlinksHardlinksAndFIFOs(t *testing.T) {
	for _, kind := range []string{"symlink", "hardlink", "fifo"} {
		t.Run(kind, func(t *testing.T) {
			a, _ := deltaTestAgent(t)
			path := stateDeltaPath(a.path)
			target := filepath.Join(t.TempDir(), "other-evidence")
			if err := os.WriteFile(target, []byte("unrelated evidence\n"), 0600); err != nil {
				t.Fatal(err)
			}
			var err error
			switch kind {
			case "symlink":
				err = os.Symlink(target, path)
			case "hardlink":
				err = os.Link(target, path)
			case "fifo":
				err = syscall.Mkfifo(path, 0600)
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, err = New(a.config, filepath.Dir(a.path), false); err == nil {
				t.Fatal("unsafe delta target accepted")
			}
			b, err := os.ReadFile(target)
			if err != nil || string(b) != "unrelated evidence\n" {
				t.Fatal("unrelated evidence changed", err)
			}
		})
	}
}

func TestStateDeltaCompactorPreservesFileMetadata(t *testing.T) {
	a, now := deltaTestAgent(t)
	appendDeltaSSH(t, a, now, 1)
	if err := os.Chmod(a.path, 0640); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(a.path)
	if err != nil {
		t.Fatal(err)
	}
	if err = CompactHostStateToPlain(a.path); err != nil {
		t.Fatal(err)
	}
	after, err := os.Stat(a.path)
	if err != nil {
		t.Fatal(err)
	}
	b := before.Sys().(*syscall.Stat_t)
	c := after.Sys().(*syscall.Stat_t)
	if before.Mode().Perm() != after.Mode().Perm() || b.Uid != c.Uid || b.Gid != c.Gid {
		t.Fatal("compaction changed ownership/permissions")
	}
}

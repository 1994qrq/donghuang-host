package inventory

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestRPMDatabaseIdentityIgnoresOnlyEmptyWALMetadata(t *testing.T) {
	for _, base := range []string{"var/lib/rpm", "usr/lib/sysimage/rpm"} {
		t.Run(base, func(t *testing.T) {
			root := t.TempDir()
			dir := filepath.Join(root, filepath.FromSlash(base))
			if err := os.MkdirAll(dir, 0700); err != nil {
				t.Fatal(err)
			}
			main, wal := filepath.Join(dir, "rpmdb.sqlite"), filepath.Join(dir, "rpmdb.sqlite-wal")
			write := func(path, value string) {
				t.Helper()
				if err := os.WriteFile(path, []byte(value), 0600); err != nil {
					t.Fatal(err)
				}
			}
			write(main, "database")
			original := rpmDBIdentity(root)
			if original == "" {
				t.Fatal("fixture lacks native stat identity")
			}
			write(wal, "")
			if rpmDBIdentity(root) != original {
				t.Fatal("empty WAL differs from absent WAL")
			}
			waitForNativeTimestampAdvance(t, wal)
			if err := os.Chmod(wal, 0640); err != nil {
				t.Fatal(err)
			}
			if rpmDBIdentity(root) != original {
				t.Fatal("empty WAL metadata invalidated package snapshot")
			}
			write(wal, "transaction frame")
			nonempty := rpmDBIdentity(root)
			if nonempty == original {
				t.Fatal("nonempty WAL ignored")
			}
			waitForNativeTimestampAdvance(t, wal)
			if err := os.Chmod(wal, 0644); err != nil {
				t.Fatal(err)
			}
			if rpmDBIdentity(root) == nonempty {
				t.Fatal("ctime control not observed")
			}
			if err := os.Remove(wal); err != nil {
				t.Fatal(err)
			}
			write(main, "")
			if got := rpmDBIdentity(root); got == "" || got == original {
				t.Fatal("empty main database was ignored")
			}
			if err := os.Mkdir(wal, 0700); err != nil {
				t.Fatal(err)
			}
			if rpmDBIdentity(root) != "" {
				t.Fatal("WAL directory was ignored")
			}
			if err := os.Remove(wal); err != nil {
				t.Fatal(err)
			}
			if err := syscall.Mkfifo(wal, 0600); err != nil {
				t.Fatal(err)
			}
			if rpmDBIdentity(root) != "" {
				t.Fatal("WAL FIFO was ignored")
			}
		})
	}
}

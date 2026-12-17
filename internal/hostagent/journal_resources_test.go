package hostagent

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestJournalAllSourceRateResetAndUnavailable(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "42")
	_ = os.Mkdir(dir, 0700)
	write := func(name, value string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("comm", "systemd-journal\n")
	write("cgroup", "1:name=systemd:/system.slice/systemd-journald.service\n")
	stat := func(start int) {
		write("stat", fmt.Sprintf("42 (systemd-journal) S %s %d", strings.Repeat("0 ", 18), start))
	}
	stat(100)
	write("io", "write_bytes: 1000\ncancelled_write_bytes: 900000\n")
	var j journalIO
	now := time.Now()
	first := j.sample(root, now)
	if first["state"] != "warming_up" || first["write_bytes"] != uint64(1000) {
		t.Fatal(first)
	}
	write("io", "write_bytes: 3000\ncancelled_write_bytes: 0\n")
	second := j.sample(root, now.Add(20*time.Second))
	if second["bytes_per_second"] != float64(100) {
		t.Fatal(second)
	}
	stat(101)
	third := j.sample(root, now.Add(40*time.Second))
	if third["state"] != "warming_up" {
		t.Fatal(third)
	}
	_ = os.Remove(filepath.Join(dir, "io"))
	missing := j.sample(root, now.Add(time.Minute))
	if missing["available"] != false || missing["gb_per_day"] != nil {
		t.Fatal(missing)
	}
	// Previously returned maps stay immutable for concurrent JSON serialization.
	if second["bytes_per_second"] != float64(100) {
		t.Fatal("prior sample mutated")
	}
}

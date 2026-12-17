package inventory

import (
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestNativeIdentityDetectsChangeWithRestoredMtime(t *testing.T) {
	p := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(p, []byte("first"), 0600); err != nil {
		t.Fatal(err)
	}
	a := waitForNativeTimestampAdvance(t, p)
	if err := os.WriteFile(p, []byte("other"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(p, a.ModTime(), a.ModTime()); err != nil {
		t.Fatal(err)
	}
	b, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if runtimeIdentity(a) == runtimeIdentity(b) {
		t.Fatal("ctime change not detected")
	}
}

// Some Linux filesystems update ctime at clock-tick precision even though stat
// exposes nanoseconds. Observe a later tick on the same filesystem before the
// controlled mutation; sleeping for a presumed millisecond is not evidence.
func waitForNativeTimestampAdvance(t *testing.T, path string) os.FileInfo {
	t.Helper()
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	baseline, ok := before.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatal("native stat identity unavailable")
	}
	probe, err := os.CreateTemp(filepath.Dir(path), ".clock-probe-")
	if err != nil {
		t.Fatal(err)
	}
	name := probe.Name()
	if err := probe.Close(); err != nil {
		t.Fatal(err)
	}
	defer os.Remove(name)
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if err := os.WriteFile(name, []byte("clock"), 0600); err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(name)
		if err != nil {
			t.Fatal(err)
		}
		clock, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			t.Fatal("native probe stat identity unavailable")
		}
		if clock.Ctim.Sec > baseline.Ctim.Sec || clock.Ctim.Sec == baseline.Ctim.Sec && clock.Ctim.Nsec > baseline.Ctim.Nsec {
			return before
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("filesystem ctime did not advance within one second")
	return nil
}

type nativeIdentityInfo struct{ stat syscall.Stat_t }

func (f nativeIdentityInfo) Name() string       { return "fixture" }
func (f nativeIdentityInfo) Size() int64        { return f.stat.Size }
func (f nativeIdentityInfo) Mode() os.FileMode  { return 0600 }
func (f nativeIdentityInfo) IsDir() bool        { return false }
func (f nativeIdentityInfo) Sys() any           { return &f.stat }
func (f nativeIdentityInfo) ModTime() time.Time { return time.Unix(f.stat.Mtim.Sec, f.stat.Mtim.Nsec) }

func TestRuntimeIdentityIncludesEveryGenerationField(t *testing.T) {
	base := nativeIdentityInfo{stat: syscall.Stat_t{Dev: 1, Ino: 2, Size: 3, Mtim: syscall.Timespec{Sec: 4, Nsec: 5}, Ctim: syscall.Timespec{Sec: 6, Nsec: 7}}}
	for name, change := range map[string]func(*syscall.Stat_t){
		"device":            func(s *syscall.Stat_t) { s.Dev++ },
		"inode":             func(s *syscall.Stat_t) { s.Ino++ },
		"size":              func(s *syscall.Stat_t) { s.Size++ },
		"mtime_seconds":     func(s *syscall.Stat_t) { s.Mtim.Sec++ },
		"mtime_nanoseconds": func(s *syscall.Stat_t) { s.Mtim.Nsec++ },
		"ctime_seconds":     func(s *syscall.Stat_t) { s.Ctim.Sec++ },
		"ctime_nanoseconds": func(s *syscall.Stat_t) { s.Ctim.Nsec++ },
	} {
		t.Run(name, func(t *testing.T) {
			changed := base
			change(&changed.stat)
			if runtimeIdentity(base) == runtimeIdentity(changed) {
				t.Fatal("identity omitted generation field", name)
			}
		})
	}
}
func TestPHPCacheInvalidatesMetadata(t *testing.T) {
	dir, root, pd, p := phpProbeFixture(t, "\x7fELFX-Powered-By: PHP/8.2.28\x00", "8.2.28", "8.2.28")
	c := newRuntimeProbeContext(context.Background(), root, nil)
	first := c.inspectPHP(pd, p, p.Executable)
	if first.build.VersionState != "corroborated" {
		t.Fatal(first)
	}
	next := newRuntimeProbeContext(context.Background(), root, nextRuntimeCache(c))
	second := next.inspectPHP(pd, p, p.Executable)
	if !second.build.CheckedAt.Equal(first.build.CheckedAt) {
		t.Fatal("unchanged binary read again")
	}
	header := filepath.Join(dir, "proc/42/root/opt/php/include/php/main/php_version.h")
	waitForNativeTimestampAdvance(t, header)
	if err := os.WriteFile(header, []byte("#define PHP_VERSION \"8.2.29\"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	third := newRuntimeProbeContext(context.Background(), root, nextRuntimeCache(next)).inspectPHP(pd, p, p.Executable)
	if third.build.VersionState == "corroborated" || third.build.MetadataDigest == first.build.MetadataDigest {
		t.Fatal("changed metadata reused old verification", third)
	}
}

func TestPHPByteRecheckAdvancesTimestampEvenWhenVersionIsUnchanged(t *testing.T) {
	_, root, pd, p := phpProbeFixture(t, "\x7fELFX-Powered-By: PHP/8.2.28\x00", "8.2.28", "8.2.28")
	c := newRuntimeProbeContext(context.Background(), root, nil)
	first := c.inspectPHP(pd, p, p.Executable)
	previous := nextRuntimeCache(c)
	old := time.Now().Add(-7 * time.Hour).UTC()
	for key, value := range previous.bytes {
		value.checked = old
		previous.bytes[key] = value
	}
	for key, value := range previous.views {
		value.CheckedAt = old
		previous.views[key] = value
	}
	next := newRuntimeProbeContext(context.Background(), root, previous)
	second := next.inspectPHP(pd, p, p.Executable)
	if second.build.VersionState != "corroborated" || second.build.SHA256 != first.build.SHA256 || !second.build.CheckedAt.After(old) {
		t.Fatal("reused view froze actual byte verification time", second)
	}
	if sourceRuntimeByteBudget-next.remaining <= int64(len("#define PHP_VERSION \"8.2.28\"\n")) {
		t.Fatal("test did not reread executable bytes")
	}
}

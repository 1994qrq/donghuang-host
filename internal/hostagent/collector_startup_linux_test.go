//go:build linux

package hostagent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func journalStartupFixture(t *testing.T, probe string) (*Agent, string, string) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("DONGHUANG_JOURNAL_TEST_DIR", dir)
	script := `#!/bin/sh
case " $* " in
  *" --follow "*)
    test -f "$DONGHUANG_JOURNAL_TEST_DIR/probed" || exit 19
    printf '%s\n' "$@" > "$DONGHUANG_JOURNAL_TEST_DIR/followed"
    printf '{"__CURSOR":"cursor-next","MESSAGE":"harmless native collector test"}\n'
    exit 0
    ;;
esac
printf '%s\n' "$@" > "$DONGHUANG_JOURNAL_TEST_DIR/probe-args"
` + probe + "\ntouch \"$DONGHUANG_JOURNAL_TEST_DIR/probed\"\n"
	path := filepath.Join(dir, "journalctl")
	if err := os.WriteFile(path, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	a, err := New(DefaultConfig(), filepath.Join(dir, "state"), false)
	if err != nil {
		t.Fatal(err)
	}
	a.state.Cursor = "cursor-original"
	return a, path, dir
}

func TestJournalProbeTimeoutNeverStartsFollower(t *testing.T) {
	a, path, dir := journalStartupFixture(t, "exec sleep 30")
	err := a.collectOnceWithBudget(context.Background(), path, 100*time.Millisecond, time.Now())
	if !errors.Is(err, errJournalProbeTimeout) {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "followed")); !os.IsNotExist(err) {
		t.Fatal("follower started before access was established", err)
	}
	if a.Cursor() != "cursor-original" || a.status.Collector == "connected" {
		t.Fatal("timeout skipped the cursor or claimed connection")
	}
}

func TestJournalProbeCancellationDoesNotBecomePermissionFailure(t *testing.T) {
	a, path, dir := journalStartupFixture(t, "exec sleep 30")
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	err := a.collectOnceWithBudget(ctx, path, 30*time.Second, time.Now())
	if !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, errJournalProbeTimeout) || time.Since(start) > 3*time.Second {
		t.Fatal("cancellation not respected", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "followed")); !os.IsNotExist(err) {
		t.Fatal("cancelled probe started follower", err)
	}
}

func TestJournalRejectedProbeRetainsOriginalCursor(t *testing.T) {
	a, path, dir := journalStartupFixture(t, "echo 'access denied' >&2; exit 17")
	err := a.collectOnceWithBudget(context.Background(), path, time.Second, time.Now())
	if err == nil || errors.Is(err, errJournalProbeTimeout) || !strings.Contains(err.Error(), "access denied") {
		t.Fatal(err)
	}
	if a.Cursor() != "cursor-original" {
		t.Fatal("rejected cursor skipped")
	}
	if _, err := os.Stat(filepath.Join(dir, "followed")); !os.IsNotExist(err) {
		t.Fatal("rejected probe started follower", err)
	}
}

func TestJournalSlowSuccessfulProbeStartsFollowerWithSameCursor(t *testing.T) {
	a, path, dir := journalStartupFixture(t, "sleep 0.2")
	err := a.collectOnceWithBudget(context.Background(), path, 2*time.Second, time.Now())
	if err == nil || !strings.Contains(err.Error(), "unexpectedly ended") {
		t.Fatal("expected harmless follower EOF", err)
	}
	for _, name := range []string{"probe-args", "followed"} {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || !strings.Contains(string(b), "--after-cursor=cursor-original") {
			t.Fatal("probe and follower differ", name, err)
		}
	}
	if a.Cursor() != "cursor-next" {
		t.Fatal("follower record was not durably consumed", a.Cursor())
	}
	restarted, err := New(DefaultConfig(), filepath.Dir(a.path), false)
	if err != nil || restarted.Cursor() != "cursor-next" {
		t.Fatal("cursor was not retained across reload", err)
	}
}

func TestJournalFollowerEOFBeforeProcessExitReportsInterruption(t *testing.T) {
	a, path, _ := journalStartupFixture(t, "")
	script, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// Closing stdout ends consumption while the process is still alive. This
	// deterministically exercises our own cleanup cancellation, not the caller's.
	script = []byte(strings.Replace(string(script), "    exit 0\n", "    exec 1>&-\n    exec sleep 30\n", 1))
	if err := os.WriteFile(path, script, 0700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	started := time.Now()
	err = a.collectOnceWithBudget(ctx, path, 2*time.Second, time.Now())
	if ctx.Err() != nil || time.Since(started) > 3*time.Second {
		t.Fatal("follower cleanup did not complete independently of parent", err)
	}
	if err == nil || !strings.Contains(err.Error(), "unexpectedly ended") {
		t.Fatal("internal cleanup lost follower interruption context", err)
	}
	if a.Cursor() != "cursor-next" {
		t.Fatal("consumed cursor was not durably retained", a.Cursor())
	}
}

func TestJournalInitialWindowDoesNotSlideOnRetry(t *testing.T) {
	a, path, dir := journalStartupFixture(t, "exit 17")
	a.state.Cursor = ""
	since := time.Now().Add(-10 * time.Minute)
	for i := 0; i < 2; i++ {
		_ = a.collectOnceWithBudget(context.Background(), path, time.Second, since)
		b, err := os.ReadFile(filepath.Join(dir, "probe-args"))
		if err != nil || !strings.Contains(string(b), "--since=@"+strconv.FormatInt(since.Unix(), 10)) || strings.Contains(string(b), "--since=-5min") {
			t.Fatal("initial read boundary changed", err)
		}
	}
}

func TestJournalTimeoutRetryBackoffResets(t *testing.T) {
	count := 0
	for _, seconds := range []int{5, 10, 20, 40, 60, 60} {
		wait, next := journalRetryDelay(errJournalProbeTimeout, count)
		if wait != time.Duration(seconds)*time.Second {
			t.Fatal(wait, seconds)
		}
		count = next
	}
	wait, next := journalRetryDelay(errors.New("explicit access rejection"), count)
	if wait != 5*time.Second || next != 0 {
		t.Fatal("retry backoff failed to reset", wait, next)
	}
}

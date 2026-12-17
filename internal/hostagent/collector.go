package hostagent

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

func (a *Agent) Replay(ctx context.Context, r io.Reader) error {
	a.CollectorState("replay", "读取离线 journald 样本；当前未监测任何 Linux 主机")
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 65536), 1<<20)
	for scanner.Scan() {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := a.Process(ctx, scanner.Bytes(), time.Now()); err != nil {
			return err
		}
	}
	if err := scanner.Err(); err != nil {
		a.CollectorState("error", "样本读取失败或单条日志超限")
		return err
	}
	if err := a.FlushCursor(time.Now(), true); err != nil {
		return err
	}
	a.CollectorState("replay_complete", "离线回放完成；不是实时主机监测")
	return nil
}

// Collection failure is visible and retried using the last durable cursor. A
// missing cursor is never silently replaced with "now", which would hide gaps.
func (a *Agent) Collect(ctx context.Context, journalctl string) {
	initialSince := time.Now().Add(-5 * time.Minute)
	timeouts := 0
	for ctx.Err() == nil {
		err := a.collectOnceWithBudget(ctx, journalctl, 30*time.Second, initialSince)
		if ctx.Err() != nil {
			break
		}
		wait, next := journalRetryDelay(err, timeouts)
		timeouts = next
		if errors.Is(err, errJournalProbeTimeout) {
			a.CollectorState("error", fmt.Sprintf("journald 读取探针超时，尚未判定权限或游标无效；保留原读取位置，%s 后重试", wait))
		} else {
			a.CollectorState("error", "journald 采集中断；核对日志权限、游标保留及服务状态。保留原游标重试，不静默跳过缺口")
		}
		log.Printf("journald collector stopped: %v", err)
		select {
		case <-ctx.Done():
		case <-time.After(wait):
		}
	}
	if err := a.FlushCursor(time.Now(), true); err != nil {
		log.Printf("journal cursor flush failed: %v", err)
	}
	a.CollectorState("stopped", "代理正在停止")
}

var errJournalProbeTimeout = errors.New("journal read probe timed out; not a permission verdict")

func journalRetryDelay(err error, timeouts int) (time.Duration, int) {
	if !errors.Is(err, errJournalProbeTimeout) {
		return 5 * time.Second, 0
	}
	return min(5*time.Second<<min(timeouts, 4), time.Minute), min(timeouts+1, 4)
}

// MonitorBehavior takes periodic bounded snapshots. It is intentionally a
// baseline detector, not a replacement for auditd/eBPF's full event stream.
func (a *Agent) MonitorBehavior(ctx context.Context, root string) {
	a.mu.Lock()
	replay := a.status.Replay
	a.mu.Unlock()
	if replay {
		return
	}
	interval := time.NewTicker(30 * time.Second)
	defer interval.Stop()
	for ctx.Err() == nil {
		if err := a.ScanBehavior(root, time.Now().UTC()); err != nil {
			log.Printf("host behavior scan stopped: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-interval.C:
		}
	}
}

func journalArguments(cursor string, follow bool) []string {
	args := []string{"--output=json", "--no-pager", "--all"}
	if follow {
		args = append(args, "--follow", "--no-tail")
	} else {
		args = append(args, "--lines=1")
	}
	if cursor != "" {
		args = append(args, "--after-cursor="+cursor)
	} else {
		args = append(args, "--since=-5min")
	}
	return append(args, "_COMM=sshd", "+", "_COMM=sshd-session", "+", "_COMM=sudo", "+", "_TRANSPORT=kernel", "+", "_TRANSPORT=audit")
}

// A timer independent of incoming records commits idle tails too. Read-ahead
// is bounded to one line, and cancellation closes the pipe to unblock Scanner.
func (a *Agent) consumeJournal(ctx context.Context, pipe io.ReadCloser, tick <-chan time.Time) error {
	type record struct {
		line []byte
		err  error
		end  bool
	}
	rows := make(chan record, 1)
	readCtx, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	defer func() { stop(); _ = pipe.Close(); <-done }()
	go func() {
		defer close(done)
		scanner := bufio.NewScanner(pipe)
		scanner.Buffer(make([]byte, 65536), 1<<20)
		for scanner.Scan() {
			line := append([]byte(nil), scanner.Bytes()...)
			select {
			case rows <- record{line: line}:
			case <-readCtx.Done():
				return
			}
		}
		select {
		case rows <- record{end: true, err: scanner.Err()}:
		case <-readCtx.Done():
		}
	}()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case now := <-tick:
			if err := a.FlushCursor(now, false); err != nil {
				return err
			}
		case row := <-rows:
			if row.end {
				if row.err != nil {
					return row.err
				}
				return a.FlushCursor(time.Now(), true)
			}
			if err := a.Process(ctx, row.line, time.Now()); err != nil {
				return err
			}
		}
	}
}

func (a *Agent) collectOnce(ctx context.Context, path string) error {
	// Single-attempt entry for tests; the production Collect loop retains its anchor.
	return a.collectOnceWithBudget(ctx, path, 30*time.Second, time.Now().Add(-5*time.Minute))
}

func (a *Agent) collectOnceWithBudget(ctx context.Context, path string, probeBudget time.Duration, initialSince time.Time) error {
	// Check one captured cursor before starting the follower. Under disk pressure,
	// concurrent probe/follower seeks amplify I/O and can starve the probe forever.
	cursor := a.Cursor()
	arguments := func(follow bool) []string {
		args := journalArguments(cursor, follow)
		if cursor == "" {
			for i, arg := range args {
				if strings.HasPrefix(arg, "--since=") {
					args[i] = "--since=@" + strconv.FormatInt(initialSince.Unix(), 10)
				}
			}
		}
		return args
	}
	a.CollectorState("starting", "正在核对 journald 读取权限与游标；慢磁盘下等待探针完成")
	probeCtx, stopProbe := context.WithTimeout(ctx, probeBudget)
	probe := exec.CommandContext(probeCtx, path, arguments(false)...)
	probe.Stdout = io.Discard
	var probeStderr boundedOutput
	probe.Stderr = &probeStderr
	probe.WaitDelay = 2 * time.Second
	probeErr := probe.Run()
	probeDeadline := errors.Is(probeCtx.Err(), context.DeadlineExceeded)
	stopProbe()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if probeErr != nil {
		if probeDeadline {
			return fmt.Errorf("%w: %v; %.300s", errJournalProbeTimeout, probeErr, strings.TrimSpace(probeStderr.String()))
		}
		return fmt.Errorf("journal access probe rejected: %w; %.300s", probeErr, strings.TrimSpace(probeStderr.String()))
	}
	childCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := exec.CommandContext(childCtx, path, arguments(true)...)
	cmd.WaitDelay = 2 * time.Second
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	var stderr boundedOutput
	cmd.Stderr = &stderr
	if err = cmd.Start(); err != nil {
		return err
	}
	a.CollectorState("connected", "正在跟随系统 journald，重启从已持久化游标续读")
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	scanErr := a.consumeJournal(ctx, pipe, ticker.C)
	cancel()
	waitErr := cmd.Wait()
	return journalFollowerResult(scanErr, waitErr, ctx.Err())
}

func journalFollowerResult(scanErr, waitErr, parentErr error) error {
	if scanErr != nil {
		return scanErr
	}
	if parentErr != nil {
		return parentErr
	}
	// We cancel the child after EOF to reclaim a process that has closed stdout
	// but remains alive. Wait can report that cleanup cancellation even when the
	// child exited successfully. It is not cancellation by the collector's caller.
	if waitErr != nil && !errors.Is(waitErr, context.Canceled) {
		return fmt.Errorf("journalctl unexpectedly ended: %w", waitErr)
	}
	return errors.New("journalctl unexpectedly ended")
}

package hostagent

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"sync"
	"time"
)

var ErrHostBusy = errors.New("主机正忙，暂未提交此请求；请稍后重试")

// Limit queueing before a transaction starts. Never abandon a committed
// transaction or leave a goroutine that could acquire its lock later.
func waitForLock(ctx context.Context, budget time.Duration, try func() bool) error {
	deadline := time.NewTimer(budget)
	defer deadline.Stop()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for {
		if err := ctx.Err(); err != nil {
			return errors.Join(ErrHostBusy, err)
		}
		if try() {
			return nil
		}
		select {
		case <-ctx.Done():
			return errors.Join(ErrHostBusy, ctx.Err())
		case <-deadline.C:
			return ErrHostBusy
		case <-tick.C:
		}
	}
}

// Completed background work must not be discarded merely because a writer
// briefly owns the publication lock. Its lifecycle context still cancels the
// wait; HTTP request handlers continue to use the bounded waitForLock path.
func waitForBackgroundLock(ctx context.Context, try func() bool) error {
	for {
		err := waitForLock(ctx, time.Second, try)
		if err == nil || ctx.Err() != nil {
			return err
		}
	}
}

// API state locks must not hide filesystem or network stalls. Report a slow
// holder's code location (never request bodies, addresses or credentials).
type agentMutex struct {
	sync.Mutex
	entered time.Time
	caller  uintptr
}

func (m *agentMutex) Lock() {
	m.Mutex.Lock()
	m.entered = time.Now()
	m.caller, _, _, _ = runtime.Caller(1)
}
func (m *agentMutex) TryLock() bool {
	if !m.Mutex.TryLock() {
		return false
	}
	m.entered = time.Now()
	m.caller, _, _, _ = runtime.Caller(1)
	return true
}
func (m *agentMutex) LockContext(ctx context.Context, budget time.Duration) error {
	if err := waitForLock(ctx, budget, m.Mutex.TryLock); err != nil {
		return err
	}
	m.entered = time.Now()
	m.caller, _, _, _ = runtime.Caller(1)
	return nil
}

func (m *agentMutex) LockBackground(ctx context.Context) error {
	if err := waitForBackgroundLock(ctx, m.Mutex.TryLock); err != nil {
		return err
	}
	m.entered = time.Now()
	m.caller, _, _, _ = runtime.Caller(1)
	return nil
}
func (m *agentMutex) Unlock() {
	elapsed, pc := time.Since(m.entered), m.caller
	m.Mutex.Unlock()
	if elapsed >= 250*time.Millisecond {
		name := "unknown"
		if fn := runtime.FuncForPC(pc); fn != nil {
			name = fn.Name()
		}
		processSummaryDiagnostics.submit(fmt.Sprintf("donghuang-state-lock slow_holder=%s duration_ms=%d", name, elapsed.Milliseconds()))
	}
}

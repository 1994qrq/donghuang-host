//go:build !linux

package hostagent

import "context"

// Non-Linux has no perf_event_open and no tracepoints to read.
func (a *Agent) StartKernelEvents(ctx context.Context) {
	a.setKernelState("unavailable", "当前平台没有内核跟踪点接口，进程执行事件未订阅", 0, 0)
}

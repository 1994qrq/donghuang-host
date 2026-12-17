//go:build !linux

package hostagent

import "context"

// Non-Linux has no inotify and no host to watch; fixtures and offline replay
// must not pretend a filesystem is covered.
func (a *Agent) StartFileIntegrity(ctx context.Context) {
	a.setFIMState("unavailable", "当前平台没有 inotify，文件完整性监控未启用", 0, nil, nil)
}

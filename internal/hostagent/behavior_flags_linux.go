//go:build linux

package hostagent

import "syscall"

// Never block on a FIFO or follow a swapped final symlink while scanning
// privileged persistence paths. Parent traversal is constrained by os.Root.
const behaviorReadFlags = syscall.O_RDONLY | syscall.O_NONBLOCK | syscall.O_NOFOLLOW

//go:build linux

package hostagent

import "golang.org/x/sys/unix"

// This inode is created by the root helper, under its non-agent-writable
// directory, before it advertises readiness. The agent only opens for reading.
func lockUpdateDecision(path string) (func(), error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	if err = unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		unix.Close(fd)
		return nil, err
	}
	return func() { unix.Close(fd) }, nil
}

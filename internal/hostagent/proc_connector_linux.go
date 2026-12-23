//go:build linux

package hostagent

import (
	"context"
	"errors"
	"math/bits"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"golang.org/x/sys/unix"
)

// openProcConnector subscribes and waits for the kernel to say so. A kernel
// without process events, or one that sees this process in a container, stays
// silent; silence is a refusal, never an empty stream.
func openProcConnector() (int, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, unix.NETLINK_CONNECTOR)
	if err != nil {
		return -1, err
	}
	fail := func(err error) (int, error) { _ = unix.Close(fd); return -1, err }
	// Forks and exits outnumber execs. Dropping them in the kernel keeps a busy
	// host from waking the agent for each one.
	keep := func(kind uint32) uint32 { return bits.ReverseBytes32(kind) }
	filter := []unix.SockFilter{
		{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: connectorHeader},
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 1, K: keep(connectorExec)},
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jf: 1, K: keep(connectorAck)},
		{Code: unix.BPF_RET | unix.BPF_K, K: 0xffff},
		{Code: unix.BPF_RET | unix.BPF_K, K: 0},
	}
	if err := unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}); err != nil {
		return fail(err)
	}
	_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, 1<<20)
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Usec: 500000}); err != nil {
		return fail(err)
	}
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK, Groups: 1}); err != nil {
		return fail(err)
	}
	number := uint32(time.Now().UnixNano())
	if err := unix.Sendto(fd, connectorRequest(number, true), 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return fail(err)
	}
	buf := make([]byte, 4096)
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); {
		event, err := readProcConnector(fd, buf)
		if err != nil && !errors.Is(err, unix.EAGAIN) && !errors.Is(err, unix.EINTR) && !errors.Is(err, unix.ENOBUFS) {
			return fail(err)
		}
		if err == nil && event.Kind == connectorAck && event.Ack == number+1 {
			if event.Value != 0 {
				return fail(unix.Errno(event.Value))
			}
			return fd, nil
		}
	}
	return fail(errors.New("内核没有确认订阅"))
}

// readProcConnector returns the next event sent by the kernel itself.
func readProcConnector(fd int, buf []byte) (connectorEvent, error) {
	n, from, err := unix.Recvfrom(fd, buf, 0)
	if err != nil {
		return connectorEvent{}, err
	}
	if sender, ok := from.(*unix.SockaddrNetlink); !ok || sender.Pid != 0 {
		return connectorEvent{}, unix.EAGAIN
	}
	event, ok := parseConnectorEvent(buf[:n])
	if !ok {
		return connectorEvent{}, unix.EAGAIN
	}
	return event, nil
}

// watchProcConnector reads exec announcements until the context ends.
func (a *Agent) watchProcConnector(ctx context.Context, fd int, root string) {
	defer unix.Close(fd)
	buf := make([]byte, 4096)
	reads := execReads{}
	for ctx.Err() == nil {
		event, err := readProcConnector(fd, buf)
		switch {
		case errors.Is(err, unix.ENOBUFS):
			// The kernel dropped an unknown number; one is the floor.
			a.mu.Lock()
			a.kernel.Dropped++
			a.mu.Unlock()
			continue
		case errors.Is(err, unix.EAGAIN), errors.Is(err, unix.EINTR):
			continue
		case err != nil:
			a.setKernelState("error", "进程事件连接器读取失败："+err.Error(), 0, 0)
			return
		}
		if event.Kind != connectorExec {
			continue
		}
		exe, err := os.Readlink(filepath.Join(root, "proc", strconv.FormatUint(uint64(event.Value), 10), "exe"))
		unseen := err != nil || exe == ""
		if reads.missed(event.Value, event.At) || unseen {
			a.mu.Lock()
			a.kernel.Unseen++
			a.mu.Unlock()
		}
		if unseen {
			continue
		}
		var now unix.Timespec
		if unix.ClockGettime(unix.CLOCK_MONOTONIC, &now) == nil {
			reads.note(event.Value, uint64(now.Nano()))
		}
		a.recordKernelExec(connectorExecEvent(int(event.Value), exe, time.Now().UTC()))
	}
	_ = unix.Sendto(fd, connectorRequest(0, false), 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK})
}

// startProcConnector takes over where the exec tracepoint cannot be opened.
// refused is the reason, and stays visible with whatever replaced it.
func (a *Agent) startProcConnector(ctx context.Context, root, refused string) {
	fd, err := openProcConnector()
	if err != nil {
		a.setKernelState("unavailable", refused+"；进程事件连接器也不可用："+err.Error(), 0, 0)
		return
	}
	a.kernelEvents = make(chan Event, kernelQueueDepth)
	a.setKernelSource("connector")
	a.setKernelState("active", refused+"。已改用内核进程事件连接器；瞬间结束或随即换成另一程序的进程可能来不及读到路径，只计数", 0, 0)
	go a.flushKernelEvents(ctx)
	go a.watchProcConnector(ctx, fd, root)
}

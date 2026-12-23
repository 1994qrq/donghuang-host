package hostagent

import (
	"encoding/binary"
	"strconv"
	"strings"
	"time"
)

// Debian ships perf_event_paranoid=3 and accepts only CAP_SYS_ADMIN above 2,
// so CAP_PERFMON cannot open the exec tracepoint there. The kernel's process
// connector announces the same exec to a CAP_NET_ADMIN holder, which the agent
// already is. It names a PID and no path, so a process that ends before its
// /proc entry is read leaves only a count.
const (
	connectorHeader = 16 + 20 // struct nlmsghdr, struct cn_msg
	connectorExec   = 2       // PROC_EVENT_EXEC
	connectorAck    = 0       // PROC_EVENT_NONE carries the subscription receipt
)

// connectorEvent is one message of the kernel's process connector.
type connectorEvent struct {
	Kind uint32
	// Ack is one more than the number of the request that a receipt answers.
	// The sequence field is no use here: the kernel overwrites it.
	Ack uint32
	// Value is the thread group of an exec, or the errno of an acknowledgement.
	Value uint32
	// At is the kernel's monotonic clock in nanoseconds.
	At uint64
}

// execReads remembers when the program of a process was last read. If that
// process had started another program by then, the read showed the later one and
// the earlier one is unknown.
type execReads map[uint32]uint64

func (r execReads) missed(process uint32, execAt uint64) bool {
	return execAt < r[process]
}

func (r execReads) note(process uint32, readAt uint64) {
	if len(r) >= maxRepeatKeys {
		clear(r) // only the last few milliseconds matter
	}
	r[process] = readAt
}

// parseConnectorEvent reads one datagram: nlmsghdr, cn_msg, proc_event.
func parseConnectorEvent(b []byte) (connectorEvent, bool) {
	le := binary.LittleEndian
	if len(b) < connectorHeader+20 || uint64(le.Uint32(b)) > uint64(len(b)) || le.Uint32(b[16:]) != 1 || le.Uint32(b[20:]) != 1 {
		return connectorEvent{}, false
	}
	event := connectorEvent{Kind: le.Uint32(b[connectorHeader:]), Ack: le.Uint32(b[28:]), At: le.Uint64(b[connectorHeader+8:])}
	// what, cpu and timestamp take sixteen bytes; an exec then gives pid, tgid.
	body := b[connectorHeader+16:]
	switch event.Kind {
	case connectorAck:
		event.Value = le.Uint32(body)
	case connectorExec:
		if len(body) < 8 {
			return connectorEvent{}, false
		}
		event.Value = le.Uint32(body[4:])
	default:
		return connectorEvent{}, false
	}
	return event, true
}

// connectorRequest asks the kernel to start or stop announcing process events.
func connectorRequest(number uint32, listen bool) []byte {
	b := make([]byte, connectorHeader+4)
	le := binary.LittleEndian
	le.PutUint32(b, uint32(len(b)))
	le.PutUint16(b[4:], 3) // NLMSG_DONE
	le.PutUint32(b[16:], 1)
	le.PutUint32(b[20:], 1)
	le.PutUint32(b[28:], number)
	le.PutUint16(b[32:], 4)
	op := uint32(2) // PROC_CN_MCAST_IGNORE
	if listen {
		op = 1
	}
	le.PutUint32(b[connectorHeader:], op)
	return b
}

// connectorExecEvent describes an exec whose image was read from /proc.
func connectorExecEvent(pid int, exe string, at time.Time) Event {
	path := strings.TrimSuffix(exe, " (deleted)")
	detail := "来自内核进程事件连接器，路径读自 /proc；脚本会显示为它的解释器。这不代表它是恶意的，只说明它确实运行过。"
	if path != exe {
		detail += "读取时程序文件已被删除。"
	}
	return Event{ID: sensorID("exec", path, strconv.Itoa(pid), at.UTC().Format(time.RFC3339Nano)), Time: at.UTC(), Kind: "process_exec", Sensor: "kernel", Source: "local", Path: path, PID: pid, Summary: "进程已执行：" + path, Detail: detail}
}

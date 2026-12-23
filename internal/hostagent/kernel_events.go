package hostagent

import (
	"encoding/binary"
	"errors"
	"strconv"
	"strings"
	"time"
)

// journald is the wrong place to learn that a process started. It is a
// userspace daemon: it is rate limited, it drops under load, and a process that
// lives for fifty milliseconds may never appear in it at all. Those are exactly
// the processes worth seeing.
//
// The kernel already publishes the event — the sched_process_exec tracepoint —
// and a privileged process can subscribe to it directly through perf_event_open
// on the tracepoint id. No module, no BPF program, no C toolchain in the
// release: the tracepoint format file describes the record layout, and it is
// parsed at startup so the offsets come from the running kernel rather than
// from an assumption baked in here.
//
// Everything in this file is the layout work, which is testable without a
// kernel. The subscription itself lives in the platform file.

// traceField is one field of a tracepoint record.
type traceField struct {
	Name    string
	Offset  uint32
	Size    uint32
	DataLoc bool // __data_loc: the value is a packed offset and length
}

// traceFormat is a parsed tracepoint format file.
type traceFormat struct {
	Fields map[string]traceField
}

// parseTraceFormat reads the "field:type name; offset:N; size:M; signed:S"
// lines of a tracepoint format file. Anything it does not understand is
// ignored: a kernel adding a field must not stop the reader.
func parseTraceFormat(text string) (traceFormat, error) {
	out := traceFormat{Fields: map[string]traceField{}}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "field:") {
			continue
		}
		head, rest, ok := strings.Cut(strings.TrimPrefix(line, "field:"), ";")
		if !ok {
			continue
		}
		// The kernel writes the full C declaration, so the name is the last
		// token: "__data_loc char[] filename" is the field named filename.
		parts := strings.Fields(head)
		if len(parts) < 2 {
			continue
		}
		name := parts[len(parts)-1]
		typ := strings.Join(parts[:len(parts)-1], " ")
		field := traceField{Name: name, DataLoc: strings.HasPrefix(typ, "__data_loc")}
		for _, part := range strings.Split(rest, ";") {
			key, value, ok := strings.Cut(strings.TrimSpace(part), ":")
			if !ok {
				continue
			}
			n, err := strconv.ParseUint(strings.TrimSpace(value), 10, 32)
			if err != nil {
				continue
			}
			switch strings.TrimSpace(key) {
			case "offset":
				field.Offset = uint32(n)
			case "size":
				field.Size = uint32(n)
			}
		}
		out.Fields[name] = field
	}
	if len(out.Fields) == 0 {
		return out, errors.New("tracepoint 格式文件没有可识别的字段")
	}
	return out, nil
}

// str returns a NUL-free UTF-8 string field from the record, or "" when the
// field is absent, out of range or the record is shorter than the format says.
func (f traceFormat) str(rec []byte, name string) string {
	field, ok := f.Fields[name]
	if !ok {
		return ""
	}
	if field.DataLoc {
		// __data_loc packs the offset and length of the real bytes into the
		// four bytes at the field position.
		if int(field.Offset)+4 > len(rec) {
			return ""
		}
		packed := binary.LittleEndian.Uint32(rec[field.Offset:])
		offset, size := int(packed&0xffff), int(packed>>16)
		if size == 0 || offset < 0 || offset+size > len(rec) {
			return ""
		}
		return strings.TrimRight(string(rec[offset:offset+size]), "\x00")
	}
	if int(field.Offset)+int(field.Size) > len(rec) || field.Size == 0 {
		return ""
	}
	return strings.TrimRight(string(rec[field.Offset:field.Offset+field.Size]), "\x00")
}

// num returns a signed field of the given width.
func (f traceFormat) num(rec []byte, name string) (int64, bool) {
	field, ok := f.Fields[name]
	if !ok || field.DataLoc {
		return 0, false
	}
	if int(field.Offset)+int(field.Size) > len(rec) {
		return 0, false
	}
	switch field.Size {
	case 1:
		return int64(rec[field.Offset]), true
	case 2:
		return int64(int16(binary.LittleEndian.Uint16(rec[field.Offset:]))), true
	case 4:
		return int64(int32(binary.LittleEndian.Uint32(rec[field.Offset:]))), true
	case 8:
		return int64(binary.LittleEndian.Uint64(rec[field.Offset:])), true
	}
	return 0, false
}

// perfRecord is one sample lifted out of the ring buffer.
type perfRecord struct {
	// Raw tracepoint payload: the bytes the format file describes.
	Raw []byte
}

// nextPerfRecord walks the mmap'd data region. tail and head are the ring's
// own indices, which wrap: the buffer is a power-of-two circle and a record may
// straddle the end. A record that does not fit in what has been published is
// not ready yet, and the caller keeps its position.
func nextPerfRecord(data []byte, tail, head uint64) (perfRecord, uint64, bool) {
	size := uint64(len(data))
	if size == 0 || head <= tail || head-tail < 8 {
		return perfRecord{}, tail, false
	}
	start := tail % size
	var header [8]byte
	readWrap(data, start, header[:])
	recordSize := uint64(binary.LittleEndian.Uint16(header[6:]))
	if recordSize < 8 || recordSize > size || tail+recordSize > head {
		return perfRecord{}, tail, false
	}
	body := make([]byte, recordSize-8)
	readWrap(data, start+8, body)
	// PERF_RECORD_SAMPLE with PERF_SAMPLE_RAW is: u32 payload length, payload.
	// Anything else (a lost-event notice, a throttle notice) is skipped by the
	// caller without being mistaken for a sample.
	if binary.LittleEndian.Uint32(header[:]) != perfRecordSample {
		return perfRecord{}, tail + recordSize, false
	}
	if len(body) < 4 {
		return perfRecord{}, tail + recordSize, false
	}
	n := binary.LittleEndian.Uint32(body)
	if uint64(n) > uint64(len(body)-4) {
		return perfRecord{}, tail + recordSize, false
	}
	return perfRecord{Raw: body[4 : 4+n]}, tail + recordSize, true
}

// perfRecordSample is PERF_RECORD_SAMPLE from perf_event.h.
const perfRecordSample = 9

// readWrap copies out of a circular buffer, splitting at the end.
func readWrap(data []byte, at uint64, dst []byte) {
	size := uint64(len(data))
	at %= size
	first := size - at
	if first > uint64(len(dst)) {
		first = uint64(len(dst))
	}
	copy(dst[:first], data[at:at+first])
	if first < uint64(len(dst)) {
		copy(dst[first:], data[:uint64(len(dst))-first])
	}
}

// kernelExec renders one sched_process_exec record as an event. The tracepoint
// fires after a successful exec has already replaced the image, so this is a
// record of something that happened, not an intent.
func kernelExec(format traceFormat, raw []byte, at time.Time) (Event, bool) {
	path := format.str(raw, "filename")
	if path == "" {
		return Event{}, false
	}
	pid, _ := format.num(raw, "pid")
	oldPID, _ := format.num(raw, "old_pid")
	uid := ""
	summary := "进程已执行：" + path
	detail := "来自内核 sched_process_exec 跟踪点：进程映像已被替换。这不代表它是恶意的，只说明它确实运行过。"
	return Event{
		ID:     sensorID("exec", path, strconv.FormatInt(pid, 10), at.UTC().Format(time.RFC3339Nano)),
		Time:   at.UTC(),
		Kind:   "process_exec",
		Sensor: "kernel",
		Source: "local",
		Path:   path,
		PID:    int(pid),
		PPID:   int(oldPID),
		UID:    uid,
		Summary: summary,
		Detail:  detail,
	}, true
}

// kernelStatus is what the console shows about the kernel event plane. It
// carries the refusal reason, because "no process events" and "we are not
// subscribed to process events" must not look the same.
type kernelStatus struct {
	State  string `json:"state"`
	Detail string `json:"detail,omitempty"`
	// Source is "tracepoint", or "connector" where the kernel refuses tracepoints.
	Source string `json:"source,omitempty"`
	Rings  int    `json:"rings"`
	CPUs   int    `json:"cpus"`
	Events uint64 `json:"events"`
	// Repeats counts executions of a binary already recorded within the hour.
	// It is published so a quiet evidence list is not read as a quiet host.
	Repeats uint64 `json:"repeats"`
	// Dropped counts events that arrived faster than they could be stored.
	Dropped uint64 `json:"dropped"`
	// Unseen counts executions announced by the connector whose process ended
	// or moved on to another program before the first could be read.
	Unseen uint64 `json:"unseen,omitempty"`
}

// kernelNoveltyWindow bounds how long one binary counts as already seen. A
// host runs the same few hundred programs all day; recording each run would
// fill the retained evidence with the operator's own cron jobs and push out
// whatever mattered. The first run of a binary in this window is recorded, and
// the repeats are counted rather than stored.
const kernelNoveltyWindow = time.Hour

func (a *Agent) setKernelState(state, detail string, rings, cpus int) {
	a.mu.Lock()
	a.kernel.State, a.kernel.Detail = state, detail
	a.kernel.Rings, a.kernel.CPUs = rings, cpus
	a.touchReadModelLocked()
	a.mu.Unlock()
}

func (a *Agent) setKernelSource(source string) {
	a.mu.Lock()
	a.kernel.Source = source
	a.mu.Unlock()
}

// kernelFirstSight reports whether this executable should be recorded. It is
// deliberately list-free: what makes a first run worth keeping is that it is
// the first, not that it lives in a directory somebody decided was suspicious.
func (a *Agent) kernelFirstSight(path string, now time.Time) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.execSeen == nil {
		a.execSeen = map[string]time.Time{}
	}
	if at, seen := a.execSeen[path]; seen && now.Sub(at) < kernelNoveltyWindow {
		a.kernel.Repeats++
		return false
	}
	if len(a.execSeen) >= maxRepeatKeys {
		forgetOldest(a.execSeen, func(at time.Time) time.Time { return at })
	}
	a.execSeen[path] = now
	return true
}

// recordKernelExec queues the first run of a program. A run that found the queue
// full was not recorded, so the next one is the first.
func (a *Agent) recordKernelExec(ev Event) {
	if a.kernelFirstSight(ev.Path, ev.Time) && !a.enqueueKernelEvent(ev) {
		a.mu.Lock()
		delete(a.execSeen, ev.Path)
		a.mu.Unlock()
	}
}

func (a *Agent) countKernelEvents(n int) {
	a.mu.Lock()
	a.kernel.Events += uint64(n)
	a.mu.Unlock()
}

func (a *Agent) kernelStatusLocked() kernelStatus { return a.kernel }

// enqueueKernelEvent hands one decoded event to the writer without blocking the
// kernel reader. A full queue means evidence is being produced faster than it
// can be stored; that is counted and published, never hidden.
func (a *Agent) enqueueKernelEvent(ev Event) bool {
	if a.kernelEvents == nil {
		return false
	}
	select {
	case a.kernelEvents <- ev:
		return true
	default:
		a.mu.Lock()
		a.kernel.Dropped++
		a.mu.Unlock()
		return false
	}
}

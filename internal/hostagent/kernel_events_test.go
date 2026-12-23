package hostagent

import (
	"encoding/binary"
	"fmt"
	"strings"
	"testing"
	"time"
)

// The format the kernel actually writes for sched_process_exec.
const execFormat = `name: sched_process_exec
ID: 296
format:
	field:unsigned short common_type;	offset:0;	size:2;	signed:0;
	field:unsigned char common_flags;	offset:2;	size:1;	signed:0;
	field:unsigned char common_preempt_count;	offset:3;	size:1;	signed:0;
	field:int common_pid;	offset:4;	size:4;	signed:1;

	field:__data_loc char[] filename;	offset:8;	size:4;	signed:1;
	field:pid_t pid;	offset:12;	size:4;	signed:1;
	field:pid_t old_pid;	offset:16;	size:4;	signed:1;

print fmt: "filename=%s pid=%d old_pid=%d", __get_str(filename), REC->pid, REC->old_pid
`

// Offsets come from the running kernel's own description, not from a constant
// baked into the agent.
func TestTheFormatIsReadFromTheKernelDescription(t *testing.T) {
	format, err := parseTraceFormat(execFormat)
	if err != nil {
		t.Fatal(err)
	}
	filename, ok := format.Fields["filename"]
	if !ok || !filename.DataLoc || filename.Offset != 8 || filename.Size != 4 {
		t.Fatalf("filename field = %+v", filename)
	}
	pid, ok := format.Fields["pid"]
	if !ok || pid.Offset != 12 || pid.Size != 4 || pid.DataLoc {
		t.Fatalf("pid field = %+v", pid)
	}
}

// execRecord builds a record the way the kernel lays one out: the string lives
// at the end, and the four bytes at the field offset say where and how long.
func execRecord(path string, pid, oldPID int32) []byte {
	const fixed = 20 // through old_pid
	rec := make([]byte, fixed+len(path)+1)
	binary.LittleEndian.PutUint32(rec[8:], uint32(fixed)|uint32(len(path)+1)<<16)
	binary.LittleEndian.PutUint32(rec[12:], uint32(pid))
	binary.LittleEndian.PutUint32(rec[16:], uint32(oldPID))
	copy(rec[fixed:], path)
	return rec
}

func TestAnExecRecordBecomesAPathAndAPID(t *testing.T) {
	format, _ := parseTraceFormat(execFormat)
	ev, ok := kernelExec(format, execRecord("/tmp/.x/curl", 4242, 1), time.Now())
	if !ok {
		t.Fatal("record not decoded")
	}
	if ev.Path != "/tmp/.x/curl" {
		t.Fatalf("path = %q", ev.Path)
	}
	if ev.PID != 4242 {
		t.Fatalf("pid = %d", ev.PID)
	}
	if !strings.Contains(ev.Summary, "/tmp/.x/curl") {
		t.Fatalf("summary omits the path: %q", ev.Summary)
	}
	// Running a program is a fact, not a verdict. The detail may use the word
	// only to deny it, which the next assertion checks.
	for _, banned := range []string{"恶意", "入侵", "攻击"} {
		if strings.Contains(ev.Summary, banned) {
			t.Fatalf("a plain exec was labelled %q in its summary", banned)
		}
	}
	if !strings.Contains(ev.Detail, "不代表它是恶意的") {
		t.Fatalf("detail does not bound the claim: %q", ev.Detail)
	}
}

// A record shorter than the format describes, or one claiming a string outside
// itself, must be refused rather than read past the end.
func TestAMalformedRecordIsRefusedNotTrusted(t *testing.T) {
	format, _ := parseTraceFormat(execFormat)
	if _, ok := kernelExec(format, []byte{1, 2, 3}, time.Now()); ok {
		t.Fatal("a three-byte record produced an event")
	}
	bad := execRecord("/bin/ls", 1, 1)
	binary.LittleEndian.PutUint32(bad[8:], uint32(4096)|uint32(64)<<16) // string points outside
	if _, ok := kernelExec(format, bad, time.Now()); ok {
		t.Fatal("a record pointing outside itself produced an event")
	}
}

// ringRecord wraps a payload the way perf_event_open publishes it.
func ringRecord(payload []byte) []byte {
	body := make([]byte, 4+len(payload))
	binary.LittleEndian.PutUint32(body, uint32(len(payload)))
	copy(body[4:], payload)
	rec := make([]byte, 8+len(body))
	binary.LittleEndian.PutUint32(rec[0:], perfRecordSample)
	binary.LittleEndian.PutUint16(rec[6:], uint16(len(rec)))
	copy(rec[8:], body)
	return rec
}

func TestTheRingIsWalkedRecordByRecord(t *testing.T) {
	first, second := ringRecord([]byte("one")), ringRecord([]byte("two"))
	data := append(append([]byte{}, first...), second...)
	tail := uint64(0)
	head := uint64(len(data))
	var got []string
	for {
		record, next, ok := nextPerfRecord(data, tail, head)
		if next == tail {
			break
		}
		tail = next
		if ok {
			got = append(got, string(record.Raw))
		}
	}
	if len(got) != 2 || got[0] != "one" || got[1] != "two" {
		t.Fatalf("walked %v", got)
	}
}

// The ring is a circle: a record that starts near the end continues at the
// beginning.
func TestARecordThatStraddlesTheEndIsRead(t *testing.T) {
	payload := []byte("straddle")
	rec := ringRecord(payload)
	data := make([]byte, 64)
	start := len(data) - len(rec) + 3
	copy(data[start:], rec[:len(data)-start])
	copy(data, rec[len(data)-start:])
	record, _, ok := nextPerfRecord(data, uint64(start), uint64(start+len(rec)))
	if !ok {
		t.Fatal("a record across the end was not read")
	}
	if string(record.Raw) != "straddle" {
		t.Fatalf("payload = %q", record.Raw)
	}
}

// Nothing published yet is not an error and not a record.
func TestAnEmptyRingYieldsNothing(t *testing.T) {
	data := make([]byte, 64)
	if _, next, ok := nextPerfRecord(data, 5, 5); ok || next != 5 {
		t.Fatal("an empty ring produced a record")
	}
}

// A host runs the same programs all day. Recording every run would fill the
// retained evidence with its own cron jobs and push out what mattered, so only
// the first run in the window is kept — and the repeats are counted, not
// silently dropped.
func TestOnlyTheFirstRunOfABinaryIsRecorded(t *testing.T) {
	a, _ := newConfiguredAgent(t)
	now := time.Now()
	if !a.kernelFirstSight("/usr/bin/crontab", now) {
		t.Fatal("a first run was not recorded")
	}
	for i := 0; i < 5; i++ {
		if a.kernelFirstSight("/usr/bin/crontab", now.Add(time.Duration(i)*time.Minute)) {
			t.Fatalf("repeat %d was recorded again", i)
		}
	}
	a.mu.Lock()
	repeats := a.kernel.Repeats
	a.mu.Unlock()
	if repeats != 5 {
		t.Fatalf("repeats = %d, want 5", repeats)
	}
	// A different binary is a different first sight.
	if !a.kernelFirstSight("/usr/bin/unzip", now) {
		t.Fatal("a different binary was suppressed")
	}
	// After the window the same binary is novel again.
	if !a.kernelFirstSight("/usr/bin/crontab", now.Add(kernelNoveltyWindow+time.Minute)) {
		t.Fatal("a binary was never recorded again after the window")
	}
}

// A run that found the queue full was never written, so it may not make the
// next one a repeat.
func TestARunThatCouldNotBeQueuedIsNotKnown(t *testing.T) {
	a, _ := newConfiguredAgent(t)
	a.kernelEvents = make(chan Event, 1)
	now := time.Now()
	run := func(path string) { a.recordKernelExec(Event{ID: path, Kind: "process_exec", Path: path, Time: now}) }
	run("/usr/bin/id")
	run("/tmp/dropped")
	if a.kernel.Dropped != 1 {
		t.Fatalf("dropped = %d", a.kernel.Dropped)
	}
	<-a.kernelEvents
	run("/tmp/dropped")
	select {
	case ev := <-a.kernelEvents:
		if ev.Path != "/tmp/dropped" {
			t.Fatal(ev.Path)
		}
	default:
		t.Fatal("the program was only counted although its first run was lost")
	}
}

func TestSeenProgramsAreBounded(t *testing.T) {
	a, _ := newConfiguredAgent(t)
	now := time.Now()
	last := ""
	for i := range 3 * maxRepeatKeys {
		last = fmt.Sprint("/tmp/", i)
		a.kernelFirstSight(last, now.Add(time.Duration(i)*time.Millisecond))
	}
	if len(a.execSeen) > maxRepeatKeys || a.execSeen[last].IsZero() {
		t.Fatalf("%d programs remembered", len(a.execSeen))
	}
}

//go:build linux

package hostagent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// kernelFlushInterval and kernelQueueDepth bound what this plane costs the
// host: one durable write per interval, and a queue that drops rather than
// blocks the kernel reader when evidence outpaces it.
//
// The interval matches the bulk evidence checkpoint the rest of the agent
// already uses. A state write is tens of megabytes; anything shorter would
// make this sensor the reason the disk is busy.
const (
	kernelFlushInterval = 10 * time.Second
	kernelFlushMax      = 256
	kernelQueueDepth    = 2048
)

// kernelMaxCPUs bounds how many per-CPU rings this opens. Each ring costs
// eight pages; a host with more cores than this keeps the first ones and the
// console says how many are covered.
const kernelMaxCPUs = 8

// perf ring header field offsets in struct perf_event_mmap_page. These are
// stable kernel ABI, not a guess: data_head and data_tail have been at these
// positions since the interface was introduced.
const (
	perfDataHead  = 1024
	perfDataTail  = 1032
	perfDataOff   = 1040
	perfDataSize  = 1048
	perfDataPages = 8
)

type perfRing struct {
	fd   int
	mm   []byte
	cpu  int
	data []byte
}

func (r *perfRing) close() {
	if r.mm != nil {
		_ = unix.Munmap(r.mm)
		r.mm = nil
	}
	if r.fd >= 0 {
		_ = unix.Close(r.fd)
		r.fd = -1
	}
}

// head and tail read the ring's producer and consumer positions.
func (r *perfRing) head() uint64 { return atomic.LoadUint64((*uint64)(unsafe.Pointer(&r.mm[perfDataHead]))) }
func (r *perfRing) tail() uint64 { return atomic.LoadUint64((*uint64)(unsafe.Pointer(&r.mm[perfDataTail]))) }
func (r *perfRing) advance(tail uint64) {
	atomic.StoreUint64((*uint64)(unsafe.Pointer(&r.mm[perfDataTail])), tail)
}

// tracefsRoot finds the tracepoint filesystem. A host may have it at either of
// the two mount points, and a host with neither is a host where this plane is
// simply not available.
func tracefsRoot(root string) (string, error) {
	for _, candidate := range []string{"/sys/kernel/tracing", "/sys/kernel/debug/tracing"} {
		if info, err := os.Stat(filepath.Join(root, candidate, "events")); err == nil && info.IsDir() {
			return filepath.Join(root, candidate), nil
		}
	}
	return "", errors.New("未挂载 tracefs（/sys/kernel/tracing 或 /sys/kernel/debug/tracing），内核跟踪点不可用")
}

// tracepointID reads the id the kernel assigned to one tracepoint, and the
// format that describes its record.
func tracepointID(tracefs, group, name string) (int, traceFormat, error) {
	dir := filepath.Join(tracefs, "events", group, name)
	b, err := os.ReadFile(filepath.Join(dir, "id"))
	if err != nil {
		return 0, traceFormat{}, err
	}
	id, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil {
		return 0, traceFormat{}, err
	}
	fb, err := os.ReadFile(filepath.Join(dir, "format"))
	if err != nil {
		return 0, traceFormat{}, err
	}
	format, err := parseTraceFormat(string(fb))
	return id, format, err
}

// openRing subscribes to one tracepoint on one CPU.
func openRing(id, cpu int) (*perfRing, error) {
	attr := unix.PerfEventAttr{
		Type:        unix.PERF_TYPE_TRACEPOINT,
		Size:        uint32(unsafe.Sizeof(unix.PerfEventAttr{})),
		Config:      uint64(id),
		Sample_type: unix.PERF_SAMPLE_RAW,
		Sample:      1,
		Wakeup:      1,
	}
	fd, err := unix.PerfEventOpen(&attr, -1, cpu, -1, unix.PERF_FLAG_FD_CLOEXEC)
	if err != nil {
		return nil, err
	}
	page := unix.Getpagesize()
	mm, err := unix.Mmap(fd, 0, page*(perfDataPages+1), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	ring := &perfRing{fd: fd, mm: mm, cpu: cpu}
	offset := *(*uint64)(unsafe.Pointer(&mm[perfDataOff]))
	size := *(*uint64)(unsafe.Pointer(&mm[perfDataSize]))
	if offset == 0 || size == 0 {
		offset, size = uint64(page), uint64(page*perfDataPages)
	}
	if offset+size > uint64(len(mm)) {
		ring.close()
		return nil, errors.New("perf 环形缓冲区映射长度与内核回报不一致")
	}
	ring.data = mm[offset : offset+size]
	return ring, nil
}

// StartKernelEvents subscribes to process execution and feeds each one into the
// same evidence path as a journalled event. What it covers, and what it could
// not, is published so an empty result is never read as a quiet host.
func (a *Agent) StartKernelEvents(ctx context.Context) {
	a.mu.Lock()
	root := a.sensorRoot
	a.mu.Unlock()
	if root == "" {
		return
	}
	// The switch exists because this subscribes to every CPU on a live host.
	// It fails safe: with no tracefs the plane reports itself unavailable.
	if os.Getenv("DONGHUANG_KERNEL_EVENTS") == "0" {
		a.setKernelState("disabled", "已通过 DONGHUANG_KERNEL_EVENTS=0 关闭内核事件订阅", 0, 0)
		return
	}
	tracefs, err := tracefsRoot(root)
	if err != nil {
		a.startProcConnector(ctx, root, err.Error())
		return
	}
	id, format, err := tracepointID(tracefs, "sched", "sched_process_exec")
	if err != nil {
		a.startProcConnector(ctx, root, "读取 sched_process_exec 跟踪点失败："+err.Error())
		return
	}
	cpus := runtime.NumCPU()
	if cpus > kernelMaxCPUs {
		cpus = kernelMaxCPUs
	}
	var rings []*perfRing
	var refused []string
	for cpu := 0; cpu < cpus; cpu++ {
		ring, err := openRing(id, cpu)
		if err != nil {
			refused = append(refused, "CPU"+strconv.Itoa(cpu)+"："+err.Error())
			continue
		}
		rings = append(rings, ring)
	}
	if len(rings) == 0 {
		a.startProcConnector(ctx, root, "无法订阅内核跟踪点："+strings.Join(refused, "；"))
		return
	}
	detail := ""
	if len(refused) > 0 {
		detail = "部分 CPU 未订阅：" + strings.Join(refused, "；")
	}
	a.kernelEvents = make(chan Event, kernelQueueDepth)
	a.setKernelSource("tracepoint")
	a.setKernelState("active", detail, len(rings), runtime.NumCPU())
	go a.flushKernelEvents(ctx)
	for _, ring := range rings {
		go a.readRing(ctx, ring, format)
	}
}

// readRing drains one CPU ring until the context ends. It decodes and filters,
// and never writes: the durable side is flushKernelEvents, which runs once for
// all CPUs.
func (a *Agent) readRing(ctx context.Context, ring *perfRing, format traceFormat) {
	defer ring.close()
	pending := []unix.PollFd{{Fd: int32(ring.fd), Events: unix.POLLIN}}
	for {
		if ctx.Err() != nil {
			return
		}
		pending[0].Revents = 0
		if _, err := unix.Poll(pending, 500); err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			a.setKernelState("error", "内核事件等待失败："+err.Error(), 0, 0)
			return
		}
		tail := ring.tail()
		head := ring.head()
		for {
			record, next, ok := nextPerfRecord(ring.data, tail, head)
			if next == tail {
				break
			}
			tail = next
			if !ok {
				continue
			}
			ev, good := kernelExec(format, record.Raw, time.Now().UTC())
			if !good {
				continue
			}
			// Only the first run of a binary in the window becomes evidence; the rest
			// are counted. See kernelFirstSight.
			if a.kernelFirstSight(ev.Path, ev.Time) {
				a.enqueueKernelEvent(ev)
			}
		}
		ring.advance(tail)
	}
}

// flushKernelEvents is the only writer for this sensor: one durable commit per
// interval, whatever the host is doing. Committing per batch would rewrite the
// whole host state several times a second on a machine running dozens of
// containers, which is the cost this plane exists to remove.
func (a *Agent) flushKernelEvents(ctx context.Context) {
	ticker := time.NewTicker(kernelFlushInterval)
	defer ticker.Stop()
	batch := make([]Event, 0, kernelFlushMax)
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		batch = batch[:0]
		filling := true
		for filling && len(batch) < kernelFlushMax {
			select {
			case ev := <-a.kernelEvents:
				batch = append(batch, ev)
			default:
				filling = false
			}
		}
		if len(batch) == 0 {
			continue
		}
		// Evidence only: severity "" records the event without raising an alert for
		// every new binary. Judgement belongs to the behaviour and correlation
		// layers, not to the fact that something started.
		if err := a.RecordHostObservations(ctx, batch, ""); err != nil && ctx.Err() == nil {
			a.setKernelState("error", "内核事件证据保存失败："+err.Error(), 0, 0)
			continue
		}
		a.countKernelEvents(len(batch))
	}
}

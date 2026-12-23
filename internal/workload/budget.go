// Package workload budgets optional background work, never live collection or
// containment actions. Manual heavy scans still obey this budget. A phase owns
// a permit only while doing local work.
package workload

import (
	"context"
	"sort"
	"sync"
	"time"
)

type Sample struct {
	HostKnown         bool    `json:"host_memory_known"`
	CPUPercent        float64 `json:"cpu_busy_percent"`
	IOWaitPercent     float64 `json:"io_wait_percent"`
	CPUKnown          bool    `json:"cpu_sample_known"`
	total, idle, wait uint64
	At                time.Time `json:"at"`
	Known             bool      `json:"known"`
	CPUs              float64   `json:"effective_cpus"`
	HostTotal         int64     `json:"host_total_bytes"`
	HostAvailable     int64     `json:"host_available_bytes"`
	MemoryLimit       int64     `json:"memory_limit_bytes"`
	MemoryUsed        int64     `json:"memory_used_bytes"`
	Headroom          int64     `json:"memory_headroom_bytes"`
	Detail            string    `json:"detail"`
}
type Job struct {
	Name       string    `json:"name"`
	Phase      string    `json:"phase"`
	State      string    `json:"state"`
	Since      time.Time `json:"since"`
	PhaseSince time.Time `json:"phase_since"`
	UpdatedAt  time.Time `json:"updated_at"`
}
type View struct {
	PausedSince      time.Time `json:"paused_since,omitzero"`
	LastInventory    time.Time `json:"last_inventory_at,omitzero"`
	Resume           string    `json:"resume_condition"`
	Sample           Sample    `json:"sample"`
	Mode             string    `json:"mode"`
	Reason           string    `json:"reason"`
	SmallHost        bool      `json:"small_host"`
	Workers          int       `json:"background_workers"`
	InventorySeconds int       `json:"inventory_interval_seconds"`
	MemoryReleases   uint64    `json:"memory_releases"`
	Jobs             []Job     `json:"jobs"`
}
type Budget struct {
	servicePause               bool
	pausedSince, lastInventory time.Time
	mu                         sync.Mutex
	sample                     Sample
	mode, reason               string
	small                      bool
	good                       int
	slots, active              int
	sequence                   uint64
	tasks                      map[uint64]*task
}
type task struct {
	budget *Budget
	id     uint64
	job    Job
	held   bool
	last   time.Time
}
type contextKey struct{}

func New() *Budget {
	return &Budget{mode: "unknown", reason: "等待资源采样，按保守预算运行", slots: 1, tasks: map[uint64]*task{}}
}

const MiB int64 = 1 << 20

func (b *Budget) Update(s Sample) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if s.total > b.sample.total && b.sample.total > 0 {
		delta := float64(s.total - b.sample.total)
		if s.idle >= b.sample.idle && s.wait >= b.sample.wait {
			s.CPUPercent = 100 * (1 - float64(s.idle-b.sample.idle)/delta)
			s.IOWaitPercent = 100 * float64(s.wait-b.sample.wait) / delta
			s.CPUKnown = true
		}
	}
	b.sample = s
	pause := (s.HostKnown || s.Known) && s.HostAvailable < pauseHost || s.Known && s.Headroom < pauseHeadroom
	if pause {
		if b.mode != "paused" {
			b.pausedSince = time.Now().UTC()
			b.servicePause = false
		}
		b.servicePause = b.servicePause || s.Known && s.Headroom < pauseHeadroom
		b.mode, b.reason, b.slots = "paused", "可用内存不足，后台扫描等待资源恢复", 1
		b.good = 0
		return
	}
	if !s.Known {
		if b.mode == "paused" {
			if !b.servicePause && s.HostKnown && s.HostAvailable > resumeHost {
				b.good++
				if b.good >= 3 {
					b.mode, b.reason, b.slots = "unknown", "主机内存已恢复；服务限额仍待核验，按单任务保守预算继续", 1
					b.pausedSince = time.Time{}
					b.good = 0
					return
				}
			} else {
				b.good = 0
			}
			b.reason = "资源信息暂不可核验，继续暂停并等待恢复确认"
			return
		}
		b.mode, b.reason, b.slots = "unknown", "资源信息采集不完整，按单任务保守预算运行", 1
		b.good = 0
		return
	}
	recover := s.HostAvailable > resumeHost && s.Headroom > resumeHeadroom
	if b.mode == "paused" {
		if recover {
			b.good++
		} else {
			b.good = 0
		}
		if b.good < 3 {
			return
		}
		b.pausedSince = time.Time{}
	}
	b.slots = 1
	if s.CPUs >= 4 && s.MemoryLimit >= 768*MiB && s.Headroom >= 256*MiB && s.HostAvailable >= 512*MiB {
		b.slots = 2
	}
	// The size of a machine is a setting, not a condition it recovers from: a
	// console that warned about it would warn for as long as the machine exists.
	busy := s.CPUKnown && (s.CPUPercent > 90 || s.IOWaitPercent > 20)
	short := s.HostAvailable < max(192*MiB, s.HostTotal/10) || s.Headroom < 96*MiB
	small := s.CPUs < 2 || s.MemoryLimit < 768*MiB
	b.small = small && !busy && !short
	if small || busy || short {
		b.mode, b.slots, b.good = "limited", 1, 0
		switch {
		case busy:
			b.reason = "主机 CPU 或磁盘等待压力较高，后台扫描主动降速"
		case short:
			b.reason = "主机或服务的可用内存偏低，后台扫描一次只做一项并降低频率"
		default:
			b.reason = "按这台机器的 CPU 与内存规格，后台扫描一次只做一项；这是固定安排，不是故障"
		}
	} else {
		if b.mode == "limited" {
			b.good++
			if b.good < 3 {
				b.slots = 1
				return
			}
		}
		b.mode, b.reason = "normal", "资源充足，按正常扫描频率运行"
	}
}
func (b *Budget) Snapshot() View {
	b.mu.Lock()
	defer b.mu.Unlock()
	v := View{Sample: b.sample, Mode: b.mode, Reason: b.reason, Workers: b.slots, InventorySeconds: 300, MemoryReleases: process.count(), SmallHost: b.mode == "limited" && b.small, Jobs: []Job{}}
	v.PausedSince, v.LastInventory, v.Resume = b.pausedSince, b.lastInventory, "主机可用内存超过128 MiB、服务余量超过48 MiB，连续3次采样满足后恢复"
	if b.mode == "paused" && !b.servicePause && !b.sample.Known {
		v.Resume = "主机可用内存连续3次超过128 MiB后恢复保守单任务；服务限额仍标为待核验"
	}
	if b.mode == "paused" || b.mode == "limited" && !b.small {
		v.InventorySeconds = 600
	}
	if b.sample.At.IsZero() || time.Since(b.sample.At) > 20*time.Second {
		v.Mode, v.Reason, v.Workers = "unknown", "资源采样已过期，等待重新核验", 1
		v.SmallHost = false
	}
	for _, t := range b.tasks {
		v.Jobs = append(v.Jobs, t.job)
	}
	sort.Slice(v.Jobs, func(i, j int) bool { return v.Jobs[i].Since.Before(v.Jobs[j].Since) })
	return v
}
func (b *Budget) Task(ctx context.Context, name string) (context.Context, func()) {
	if b == nil {
		return ctx, func() {}
	}
	if ctx.Value(contextKey{}) != nil {
		return ctx, func() {}
	}
	b.mu.Lock()
	b.sequence++
	t := &task{budget: b, id: b.sequence, job: Job{Name: name, State: "queued", Since: time.Now().UTC()}}
	b.tasks[t.id] = t
	b.mu.Unlock()
	return context.WithValue(ctx, contextKey{}, t), func() {
		b.mu.Lock()
		if t.held {
			b.active--
			t.held = false
		}
		delete(b.tasks, t.id)
		b.mu.Unlock()
	}
}

// Release gives the slot back. Only a real network/model wait is external;
// waiting for another local collector remains a queued task.
func Release(ctx context.Context, external ...bool) {
	t, _ := ctx.Value(contextKey{}).(*task)
	if t == nil {
		return
	}
	b := t.budget
	b.mu.Lock()
	if t.held {
		b.active--
		t.held = false
	}
	t.job.State = "queued"
	if len(external) > 0 && external[0] {
		t.job.State = "waiting"
	}
	if ctx.Err() != nil {
		t.job.State = "cancelled"
	}
	b.mu.Unlock()
}
func Checkpoint(ctx context.Context, phase string) error {
	t, _ := ctx.Value(contextKey{}).(*task)
	if t == nil {
		return ctx.Err()
	}
	b := t.budget
	for {
		if err := ctx.Err(); err != nil {
			Release(ctx)
			return err
		}
		b.mu.Lock()
		if phase != "" && t.job.Phase != phase {
			t.job.Phase = phase
			t.job.PhaseSince = time.Now()
		}
		t.job.UpdatedAt = time.Now()
		stale := b.sample.At.IsZero() || time.Since(b.sample.At) > 20*time.Second
		slots := b.slots
		if stale {
			slots = 1
		}
		if b.tasks[t.id] != t {
			b.mu.Unlock()
			return context.Canceled
		}
		paused := b.mode == "paused"
		if paused && t.held {
			t.held = false
			b.active--
		}
		can := !paused && (t.held || b.active < slots)
		delay := time.Duration(0)
		if b.mode != "normal" || stale {
			delay = 25*time.Millisecond - time.Since(t.last)
		}
		if can && delay <= 0 {
			if !t.held {
				b.active++
				t.held = true
			}
			t.job.State = "running"
			t.last = time.Now()
			b.mu.Unlock()
			return nil
		}
		if paused {
			t.job.State = "paused"
		} else {
			t.job.State = "queued"
		}
		b.mu.Unlock()
		if delay <= 0 {
			delay = 250 * time.Millisecond
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			Release(ctx)
			return ctx.Err()
		case <-timer.C:
		}
	}
}
func (b *Budget) Monitor(ctx context.Context, root string) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		b.Update(ReadSampleFor(root, resumeHeadroom, resumeHost))
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
func (b *Budget) InventoryCompleted(at time.Time) {
	if b == nil {
		return
	}
	b.mu.Lock()
	if at.After(b.lastInventory) {
		b.lastInventory = at
	}
	b.mu.Unlock()
}

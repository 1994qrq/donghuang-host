package hostagent

import (
	"context"
	"log"
	"slices"
	"strings"
	"sync"
	"time"
)

// A quiet host has the agent write tens of megabytes an hour. In December 2026
// a site that rewrote one cache file every second made it write four gigabytes
// an hour for three days, and nothing the owner could see said so. The agent
// therefore watches its own disk writes and names what they were for.
const (
	ownWriteSampleEvery = 5 * time.Minute
	ownWriteSettled     = 45 * time.Minute // less than this says little about an hour
	ownWriteHourLimit   = 1 << 30
	ownWriteDayLimit    = 10 << 30
	ownWriteSamples     = int(24*time.Hour/ownWriteSampleEvery) + 1
	ownWriteCauses      = 3
)

// Whole-state saves are told apart by reason instead of appearing as one file.
const ownWriteStatePrefix = "host_state/"

type ownWriteSample struct {
	at     time.Time
	disk   uint64 // counted by the kernel for this process
	known  bool
	causes map[string]uint64
}

func (s ownWriteSample) payload() (total uint64) {
	for _, n := range s.causes {
		total += n
	}
	return total
}

// Kept in memory: a restart starts a new history, which the reported window
// says. An idle cause is left out of a sample, so a day of them stays small.
type ownWriteHistory struct {
	mu      sync.Mutex
	samples []ownWriteSample
	high    bool
}

type ownWriteCause struct {
	Name  string `json:"name"`
	Bytes uint64 `json:"bytes"`
}

type ownWriteWindow struct {
	Bytes   uint64          `json:"bytes"`
	Seconds int64           `json:"seconds"`
	Limit   uint64          `json:"limit_bytes"`
	Causes  []ownWriteCause `json:"causes"`
}

type ownWriteStatus struct {
	State string `json:"state"` // collecting, normal, high
	// Which counter the totals come from. The payload leaves out filesystem
	// overhead, and is used only where the kernel's count cannot be read.
	Basis string         `json:"basis"` // process_io, file_payload
	Hour  ownWriteWindow `json:"hour"`
	Day   ownWriteWindow `json:"day"`
}

func (h *ownWriteHistory) add(s ownWriteSample) {
	h.mu.Lock()
	defer h.mu.Unlock()
	// After a clock correction the older samples no longer say how long ago.
	if n := len(h.samples); n > 0 && s.at.Before(h.samples[n-1].at) {
		h.samples = nil
	}
	if len(h.samples) >= ownWriteSamples {
		h.samples = slices.Delete(h.samples, 0, len(h.samples)-ownWriteSamples+1)
	}
	h.samples = append(h.samples, s)
}

func (h *ownWriteHistory) status(now ownWriteSample) ownWriteStatus {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := ownWriteStatus{State: "collecting", Basis: "process_io"}
	if !now.known {
		out.Basis = "file_payload"
	}
	out.Hour = h.window(now, time.Hour, ownWriteHourLimit)
	out.Day = h.window(now, 24*time.Hour, ownWriteDayLimit)
	switch {
	case out.Hour.Bytes >= out.Hour.Limit || out.Day.Bytes >= out.Day.Limit:
		out.State = "high"
	case out.Hour.Seconds >= int64(ownWriteSettled/time.Second):
		out.State = "normal"
	}
	return out
}

// The window starts at the oldest sample inside it, so it never claims a longer
// time than was measured. The caller holds the lock.
func (h *ownWriteHistory) window(now ownWriteSample, span time.Duration, limit uint64) ownWriteWindow {
	out := ownWriteWindow{Limit: limit, Causes: []ownWriteCause{}}
	at := slices.IndexFunc(h.samples, func(s ownWriteSample) bool {
		gap := now.at.Sub(s.at)
		return gap >= 0 && gap <= span && s.known == now.known
	})
	if at < 0 {
		return out
	}
	from := h.samples[at]
	out.Seconds = int64(now.at.Sub(from.at) / time.Second)
	if now.known {
		out.Bytes = now.disk - min(now.disk, from.disk)
	} else {
		total := now.payload()
		out.Bytes = total - min(total, from.payload())
	}
	for name, total := range now.causes {
		if grown := total - min(total, from.causes[name]); grown > 0 {
			out.Causes = append(out.Causes, ownWriteCause{Name: name, Bytes: grown})
		}
	}
	slices.SortFunc(out.Causes, func(a, b ownWriteCause) int {
		if a.Bytes != b.Bytes {
			if a.Bytes > b.Bytes {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Name, b.Name)
	})
	out.Causes = out.Causes[:min(len(out.Causes), ownWriteCauses)]
	return out
}

// turnedHigh reports each change into the high state once.
func (h *ownWriteHistory) turnedHigh(state string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	was := h.high
	h.high = state == "high"
	return h.high && !was
}

func (a *Agent) ownWriteSample(now time.Time) ownWriteSample {
	s := ownWriteSample{at: now, causes: map[string]uint64{}}
	s.disk, s.known = processWriteBytes()
	for name, counters := range a.persistenceFiles() {
		if n := counters["persisted_bytes"]; n > 0 && name != "host_state" {
			s.causes[name] = n
		}
	}
	for i, name := range saveReasonNames {
		if n := a.persistence.perReason[i].persisted.Load(); n > 0 {
			s.causes[ownWriteStatePrefix+name] = n
		}
	}
	return s
}

func (a *Agent) ownWriteStatus() ownWriteStatus {
	return a.persistence.ownWrites.status(a.ownWriteSample(time.Now()))
}

func (a *Agent) watchOwnWrites(ctx context.Context) {
	ticker := time.NewTicker(ownWriteSampleEvery)
	defer ticker.Stop()
	for {
		sample := a.ownWriteSample(time.Now())
		a.persistence.ownWrites.add(sample)
		if status := a.persistence.ownWrites.status(sample); a.persistence.ownWrites.turnedHigh(status.State) {
			log.Printf("donghuang-own-writes state=high basis=%s hour_bytes=%d hour_seconds=%d day_bytes=%d day_seconds=%d hour_causes=%+v",
				status.Basis, status.Hour.Bytes, status.Hour.Seconds, status.Day.Bytes, status.Day.Seconds, status.Hour.Causes)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

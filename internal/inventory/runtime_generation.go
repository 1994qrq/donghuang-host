package inventory

import (
	"math"
	"os"
	"strconv"
	"strings"
	"time"
)

type runtimeGenerationObservation struct {
	BootID    string
	TickHz    uint64
	UpperTick uint64
	SHA256    string
	Offset    float64
}

type RuntimeGenerationEvidence struct {
	FileIdentity      string `json:"file_identity"`
	SHA256            string `json:"sha256"`
	BootID            string `json:"boot_id"`
	TickHz            uint64 `json:"tick_hz"`
	ObservedUpperTick uint64 `json:"observed_upper_tick"`
	ProcessStartTicks string `json:"process_start_ticks"`
	EvidenceID        string `json:"evidence_id"`
}

func (c *runtimeProbeContext) generationEvidence(info os.FileInfo, start string) RuntimeGenerationEvidence {
	key := runtimeIdentity(info)
	o := c.current.generations[key]
	g := RuntimeGenerationEvidence{FileIdentity: digest("runtime-file-generation", key), SHA256: o.SHA256, BootID: o.BootID, TickHz: o.TickHz, ObservedUpperTick: o.UpperTick, ProcessStartTicks: start}
	g.EvidenceID = digest("runtime-generation-order-v1", g.FileIdentity, g.SHA256, g.BootID, strconv.FormatUint(g.TickHz, 10), strconv.FormatUint(g.ObservedUpperTick, 10), start)
	return g
}

func RuntimeGenerationComplete(b RuntimeBuild, p RuntimeInstance) bool {
	start, err := strconv.ParseUint(p.StartTicks, 10, 64)
	if err != nil || len(b.CodeObjects) == 0 || len(b.CodeObjects) > 2 {
		return false
	}
	coreCount, launcherCount := 0, 0
	for _, object := range b.CodeObjects {
		if !object.HostBound {
			return false
		}
		switch object.Role {
		case "core", "launcher_core":
			coreCount++
			if object.Role == "core" && len(b.CodeObjects) != 2 {
				return false
			}
			if object.SHA256 != b.SHA256 || object.FileIdentity != b.FileIdentity {
				return false
			}
			if object.Role == "launcher_core" && len(b.CodeObjects) != 1 {
				return false
			}
		case "launcher":
			launcherCount++
		default:
			return false
		}
		found := false
		for _, g := range p.GenerationEvidence {
			found = found || g.FileIdentity == object.FileIdentity && object.FileIdentity != "" && g.SHA256 == object.SHA256 && object.SHA256 != "" && g.BootID == p.BootID && p.BootID != "" && g.ProcessStartTicks == p.StartTicks && g.TickHz > 0 && g.ObservedUpperTick > 0 && start > g.ObservedUpperTick && g.EvidenceID != ""
		}
		if !found {
			return false
		}
	}
	return coreCount == 1 && launcherCount == len(b.CodeObjects)-1
}

// Wall-clock timestamps alone cannot exclude a forward clock step before the
// agent first saw a process. A prior same-generation observation on CLOCK_BOOTTIME
// provides a stronger boundary. The cache retains only records seen this round;
// after agent restart, existing processes deliberately lose this negative proof.
func (c *runtimeProbeContext) generationBeforeStart(pd *processDirectory, info os.FileInfo, sum, start string) bool {
	key := runtimeIdentity(info)
	clock := c.clock
	if !clock.Verified {
		clock = readProcessClock(pd.host, pd.native)
	}
	started, err := strconv.ParseUint(start, 10, 64)
	if !pd.native || key == "" || err != nil || !clock.Verified || clock.BootID != c.bootID {
		return false
	}
	matureHash := false
	for _, probe := range c.current.bytes {
		matureHash = matureHash || probe.build.FileIdentity == digest("runtime-file-generation", key) && probe.build.SHA256 == sum && sum != "" && probe.reusable
	}
	if !matureHash {
		return false
	}
	before := time.Now()
	b, e := read(pd.host, "proc/uptime", 256)
	after := time.Now()
	fields := strings.Fields(string(b))
	if e != nil || len(fields) != 2 {
		return false
	}
	u, e := strconv.ParseFloat(fields[0], 64)
	if e != nil || math.IsNaN(u) || math.IsInf(u, 0) || u < 0 || u > 1e10 {
		return false
	}
	if after.Sub(before) > 250*time.Millisecond {
		return false
	}
	offset := float64(before.UnixNano())/1e9 - u
	o, exists := c.current.generations[key]
	if !exists {
		o, exists = c.previous.generations[key]
	}
	if exists && o.BootID == clock.BootID && o.TickHz == clock.TickHz && o.UpperTick > 0 && o.SHA256 == sum && offset >= o.Offset-2 {
		c.current.generations[key] = o
		return started > o.UpperTick
	}
	// proc uptime is printed to hundredths; use the upper bound plus a tick.
	upper := uint64(math.Ceil((u+0.01)*float64(clock.TickHz))) + 1
	if len(c.current.generations) < 1024 {
		c.current.generations[key] = runtimeGenerationObservation{BootID: clock.BootID, TickHz: clock.TickHz, UpperTick: upper, SHA256: sum, Offset: offset}
	}
	return false
}

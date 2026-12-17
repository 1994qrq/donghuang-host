package inventory

import (
	"encoding/binary"
	"math"
	"os"
	"strconv"
	"strings"
	"time"
)

type ProcessClock struct {
	BootID   string `json:"boot_id,omitempty"`
	BootUnix int64  `json:"boot_unix,omitempty"`
	TickHz   uint64 `json:"tick_hz,omitempty"`
	Verified bool   `json:"verified"`
}

func parseClockTickRate(auxv []byte, width int) uint64 {
	if width != 4 && width != 8 || len(auxv)%(2*width) != 0 {
		return 0
	}
	value := func(b []byte) uint64 {
		if width == 4 {
			return uint64(binary.NativeEndian.Uint32(b))
		}
		return binary.NativeEndian.Uint64(b)
	}
	rate := uint64(0)
	for offset := 0; offset+2*width <= len(auxv); offset += 2 * width {
		tag, v := value(auxv[offset:]), value(auxv[offset+width:])
		if tag == 0 {
			return rate
		}
		if tag == 17 {
			if rate != 0 || v == 0 || v > 1000000 {
				return 0
			}
			rate = v
		} // AT_CLKTCK
	}
	return 0
}

func readProcessClock(root *os.Root, native bool) ProcessClock {
	c := ProcessClock{}
	if !native {
		return c
	}
	boot, e1 := read(root, "proc/sys/kernel/random/boot_id", 128)
	stat, e2 := read(root, "proc/stat", 1<<20)
	auxv, e3 := read(root, "proc/self/auxv", 64<<10)
	uptime, e4 := read(root, "proc/uptime", 256)
	if e1 != nil || e2 != nil || e3 != nil || e4 != nil {
		return c
	}
	c.BootID = strings.TrimSpace(string(boot))
	if len(c.BootID) != 36 {
		return ProcessClock{}
	}
	for _, line := range strings.Split(string(stat), "\n") {
		if strings.HasPrefix(line, "btime ") {
			c.BootUnix, _ = strconv.ParseInt(strings.TrimSpace(strings.TrimPrefix(line, "btime ")), 10, 64)
		}
	}
	c.TickHz = parseClockTickRate(auxv, strconv.IntSize/8)
	u := strings.Fields(string(uptime))
	if len(u) != 2 {
		return c
	}
	seconds, err := strconv.ParseFloat(u[0], 64)
	c.Verified = err == nil && !math.IsNaN(seconds) && !math.IsInf(seconds, 0) && seconds >= 0 && c.BootUnix > 0 && c.TickHz > 0 && math.Abs(float64(time.Now().Unix()-c.BootUnix)-seconds) <= 5
	return c
}

func processStartUnix(clock ProcessClock, ticks string) int64 {
	if !clock.Verified || clock.TickHz == 0 {
		return 0
	}
	n, err := strconv.ParseUint(ticks, 10, 64)
	if err != nil || n/clock.TickHz > uint64(math.MaxInt64-clock.BootUnix) {
		return 0
	}
	return clock.BootUnix + int64(n/clock.TickHz)
}

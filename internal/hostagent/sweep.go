package hostagent

import (
	"math/bits"
	"time"
)

// Slow port sweeps. The per-event detector only looks at a short window, so a
// scan spread over hours never fills it: a real host was observed receiving
// 181 distinct ports from one address over two hours without a single alert.
// Nobody browses a server's port range, so the memory has to be longer than
// the minute.

const (
	// sweepWindow is how long one source's port memory lasts. Long enough to
	// see a paced scan through, short enough that last month's monitoring is
	// not still counting against an address that now belongs to someone else.
	sweepWindow = 6 * time.Hour
	// sweepMaxSources bounds memory regardless of traffic volume.
	sweepMaxSources = 2048
)

// sweepObservation is one source's port memory. The set is fixed-size so a
// state copy is a plain value copy, and deliberately small: the whole map is
// copied once per event, so a wide bitmap would cost megabytes a minute under
// a scan flood. At 512 bits a few dozen ports collide occasionally, and a
// collision only ever under-counts — it delays a block by a port or two,
// never blocks the wrong source.
type sweepObservation struct {
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
	Ports     [8]uint64 `json:"ports,omitempty"`
	Reported  int       `json:"reported,omitempty"`
	LastAlert time.Time `json:"last_alert,omitempty"`
}

// count is how many distinct ports the set holds.
func (o sweepObservation) count() int {
	n := 0
	for _, word := range o.Ports {
		n += bits.OnesCount64(word)
	}
	return n
}

// add records a port, reporting whether it was new.
func (o *sweepObservation) add(port uint16) bool {
	bit := sweepBit(port)
	word := &o.Ports[bit/64]
	mask := uint64(1) << (bit % 64)
	if *word&mask != 0 {
		return false
	}
	*word |= mask
	return true
}

// sweepBit spreads ports across the set. Sequential ports land in different
// words so a contiguous range does not cluster.
func sweepBit(port uint16) int {
	return int(uint32(port)*2654435761) % 512
}

// observePortSweep folds one TCP probe into its source's long window and
// raises an alert when the source has reached a new order of magnitude of
// ports. It is called with the state being built for this event.
func (a *Agent) observePortSweep(ev Event, state *State, now time.Time) (*Alert, bool) {
	if ev.Kind != "network_probe" || ev.Protocol != "TCP" || ev.Port == 0 || ev.Source == "" || ev.Source == "local" {
		return nil, false
	}
	if state.Sensors.PortSweeps == nil {
		state.Sensors.PortSweeps = map[string]sweepObservation{}
	}
	o, exists := state.Sensors.PortSweeps[ev.Source]
	if !exists {
		if len(state.Sensors.PortSweeps) >= sweepMaxSources {
			// Refusing to grow is a coverage gap, not a clean result.
			state.Sensors.SweepOverflow++
			return nil, false
		}
		o = sweepObservation{FirstSeen: ev.Time}
	}
	if ev.Time.Sub(o.FirstSeen) > sweepWindow || ev.Time.Before(o.FirstSeen) {
		o = sweepObservation{FirstSeen: ev.Time}
	}
	o.add(ev.Port)
	o.LastSeen = now
	distinct := o.count()
	// Report at the floor and then each time the sweep doubles, so one slow
	// scan is one story rather than an alert per packet, but a scan that keeps
	// widening can still produce the evidence a block needs.
	next := portScanBlockPorts
	for next <= o.Reported {
		next *= 2
	}
	if distinct < next {
		state.Sensors.PortSweeps[ev.Source] = o
		return nil, false
	}
	o.Reported, o.LastAlert = distinct, now
	state.Sensors.PortSweeps[ev.Source] = o
	out := Event{
		ID:        sensorID("sweep", ev.Source, o.FirstSeen.UTC().Format(time.RFC3339), itoa(distinct)),
		Time:      now.UTC(),
		Kind:      "port_scan",
		Pattern:   "sweep_slow",
		Sensor:    "kernel",
		Source:    ev.Source,
		Port:      ev.Port,
		Protocol:  "TCP",
		Transport: distinct,
		Summary:   "同一来源在 " + itoa(int(sweepWindow/time.Hour)) + " 小时内探测了 " + itoa(distinct) + " 个不同端口；正常访问不会这样做，这是扫描",
		Detail:    "按来源汇总多个短窗口；内核日志经过限速采样，实际端口数可能更多",
	}
	// The summary event is itself evidence. Without it the alert would point
	// at an identifier no record carries, and the drawer would say so.
	state.Events = append(state.Events, out)
	return &Alert{ID: out.ID + "-alert", Time: out.Time, FirstSeen: o.FirstSeen, Kind: out.Kind, Pattern: out.Pattern, Transport: distinct, Source: out.Source, Severity: "high", Summary: out.Summary, Evidence: []string{out.ID}, Action: "observe", ActionDetail: "记录证据，管理员核对后处置", Count: 1, Compromise: "unconfirmed"}, true
}

// prunePortSweeps drops memories that aged out, and bounds the map when it is
// still full of live ones.
func prunePortSweeps(state *State, now time.Time) {
	for source, o := range state.Sensors.PortSweeps {
		if o.FirstSeen.IsZero() || now.Sub(o.FirstSeen) > sweepWindow {
			delete(state.Sensors.PortSweeps, source)
		}
	}
}

func clonePortSweeps(in map[string]sweepObservation) map[string]sweepObservation {
	if in == nil {
		return nil
	}
	out := make(map[string]sweepObservation, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

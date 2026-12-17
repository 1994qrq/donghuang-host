package hostagent

import (
	"encoding/json"
	"time"
)

// Call only before taking a pointer into Cases. saveAutonomyLocked must never
// move that slice: submit/revise callers hold a case pointer across a save.
func (a *Agent) prepareAutonomyCapacityLocked(now time.Time) bool {
	defer a.refreshUnknownWatchDetailLocked()
	interval := 1800
	if c, e := a.autonomyControl(); e == nil {
		interval = c.Interval
	}
	// A terminal case must hand its result to its task before it moves away.
	changed := a.syncAutonomyTaskResultsLocked(now, interval)
	if len(a.autonomy.UnknownWatches) >= 4096 {
		a.blockAutonomyCapacity("未知结案观察已达4096条保留上限，继续分批收取回执，原证据与防重放索引不会被清除")
		_ = a.saveAutonomyLocked()
		return false
	}
	// Compact a small batch even below the byte threshold; an idle machine
	// therefore does not retain hundreds of closed cases forever merely because
	// no new work arrives to trigger the count limit.
	for n := 0; n < 16; n++ {
		found := false
		for _, x := range a.autonomy.Cases {
			if autonomyUnknownObservationOpen(x) {
				if !a.unknownArchiveBindingValid(x) {
					continue
				}
				found = true
				break
			}
		}
		if !found {
			break
		}
		if !a.archiveAutonomyLocked(true) {
			if a.autonomy.CapacityBlocked {
				_ = a.saveAutonomyLocked()
				return false
			}
			// Bad historical bindings are skipped; archive I/O faults above
			// still stop new work because durable evidence cannot be assured.
			break
		}
		changed = true
	}
	if len(a.autonomy.UnknownWatches) >= 4096 {
		a.blockAutonomyCapacity("未知结案观察已达4096条保留上限，继续分批收取回执，原证据与防重放索引不会被清除")
		_ = a.saveAutonomyLocked()
		return false
	}
	for {
		b, e := json.Marshal(a.autonomy)
		if e != nil {
			return false
		}
		if len(b) <= 3<<20 && len(a.autonomy.Cases) < 500 {
			break
		}
		if !a.archiveAutonomyLocked() {
			_ = a.saveAutonomyLocked()
			return false
		}
		changed = true
	}
	if a.autonomy.CapacityBlocked {
		a.autonomy.CapacityBlocked = false
		a.autonomy.CapacityDetail = ""
		a.autonomy.Status = "记录容量已恢复，正在继续核对回执与调度条件"
		changed = true
	}
	if changed || a.autonomyError != "" {
		return a.saveAutonomyLocked() == nil
	}
	return true
}

func (a *Agent) blockAutonomyCapacity(detail string) {
	a.autonomy.CapacityBlocked = true
	a.autonomy.CapacityDetail = detail
	a.autonomy.Status = "自主新任务因记录容量暂停：" + detail
}

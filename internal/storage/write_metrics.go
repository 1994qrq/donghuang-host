package storage

import "sync/atomic"

// WriteMetrics counts published file payloads, not block-device traffic.
// Callers record after rename even if the following directory fsync fails.
type WriteMetrics struct {
	Writes   atomic.Uint64
	Bytes    atomic.Uint64
	Failures atomic.Uint64
	Skipped  atomic.Uint64
}

func (m *WriteMetrics) Record(bytes int64) {
	if m != nil {
		m.Writes.Add(1)
		m.Bytes.Add(uint64(bytes))
	}
}

func (m *WriteMetrics) Snapshot() map[string]uint64 {
	return map[string]uint64{"writes": m.Writes.Load(), "persisted_bytes": m.Bytes.Load(), "failures": m.Failures.Load(), "unchanged_writes_skipped": m.Skipped.Load()}
}

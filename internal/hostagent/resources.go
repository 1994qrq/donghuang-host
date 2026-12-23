package hostagent

import (
	"context"
	"donghuang/internal/diagnostic"
	"donghuang/internal/storage"
	"fmt"
	"os"
	"path/filepath"
	"runtime/metrics"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

type persistenceMetrics struct {
	hostFailures                                                  atomic.Uint64
	journald                                                      journalIO
	ownWrites                                                     ownWriteHistory
	deltaFiles                                                    storage.WriteMetrics
	deltaRecords, deltaCompactions, deltaTailIgnored              atomic.Uint64
	deltaEvents, deltaReplayed                                    atomic.Uint64
	deltaSensorPacked                                             atomic.Uint64
	deltaFallback                                                 [deltaFallbackCount]atomic.Uint64
	deltaLargeField                                               [len(deltaLargeFieldNames)]atomic.Uint64
	sensorDeferred                                                atomic.Uint64
	lastSuccessfulSave                                            atomic.Pointer[hostSaveProof]
	inventory, conversations, autonomyFiles, archive, otherConfig storage.WriteMetrics
	autonomyCursor                                                storage.WriteMetrics
	autonomyDeltaFiles                                            storage.WriteMetrics
	autonomyDeltaRecords                                          atomic.Uint64
	autonomyDeltaFallbacks                                        atomic.Uint64
	procBaseline                                                  uint64
	perReason                                                     [saveReasonCount]struct{ writes, bytes, persisted atomic.Uint64 }
	persistedBytes, autonomyPersistedBytes                        atomic.Uint64
	llmRequests, casesStarted, staleEvidenceSkipped               atomic.Uint64
	probeRequests, probeSuccesses, probeFailures                  atomic.Uint64
	writes                                                        atomic.Uint64
	bytes                                                         atomic.Uint64
	skipped                                                       atomic.Uint64
	behaviorDeferred                                              atomic.Uint64
	millis                                                        atomic.Int64
	autonomyWrites, autonomyBytes, autonomyFailures               atomic.Uint64
	lastBytes, autonomySkipped                                    atomic.Uint64
}

// Ordinary journal and Web cursors share one bounded checkpoint. Security
// evidence and actions bypass this delay and remain durable before execution.
func (a *Agent) bulkCheckpointInterval() time.Duration {
	interval := cursorFlushInterval
	if a.budget != nil {
		mode := a.budget.Snapshot().Mode
		if mode == "limited" || mode == "paused" {
			interval = pressuredCursorFlushInterval
		}
	}
	// Ordinary counters/cursors may wait; security evidence and action intents
	// still bypass this path. Large snapshots share up to three minutes of
	// ordinary replay/observation buffering, with a 32 KiB/s target.
	seconds := (a.persistence.lastBytes.Load() + (32 << 10) - 1) / (32 << 10)
	return max(interval, min(3*time.Minute, time.Duration(seconds)*time.Second))
}

// Persisted timestamps have no monotonic component. A wall-clock correction
// must flush a pending batch rather than postpone it until the old time returns.
//
// A small step back is not a correction. Collectors note the time before they
// read or wait for the transaction lock, so whatever another one saved in the
// meantime looks newer than now, and that very save made the next one
// unnecessary. Such a gap delays the checkpoint by at most its own length.
func evidenceCheckpointDue(now, last time.Time, interval time.Duration) bool {
	gap := now.Sub(last)
	return last.IsZero() || gap >= interval || -gap >= min(interval, time.Minute)
}

func (a *Agent) MonitorResources(ctx context.Context, root string) {
	a.chatMu.Lock()
	a.chatBase = ctx
	a.chatMu.Unlock()
	defer func() {
		a.chatMu.Lock()
		defer a.chatMu.Unlock()
		for _, job := range a.chatJobs {
			job.cancel()
		}
	}()
	go a.watchOwnWrites(ctx)
	a.budget.Monitor(ctx, root)
}

// persistenceFiles counts what the agent published to each of its own files.
func (a *Agent) persistenceFiles() map[string]map[string]uint64 {
	p := &a.persistence
	files := map[string]map[string]uint64{
		"host_state":       {"writes": p.writes.Load(), "persisted_bytes": p.persistedBytes.Load(), "failures": p.hostFailures.Load()},
		"inventory":        p.inventory.Snapshot(),
		"conversations":    p.conversations.Snapshot(),
		"autonomy":         p.autonomyFiles.Snapshot(),
		"autonomy_archive": p.archive.Snapshot(),
		"other_config":     p.otherConfig.Snapshot(),
		"host_delta":       p.deltaFiles.Snapshot(),
		"autonomy_cursor":  p.autonomyCursor.Snapshot(),
		"autonomy_delta":   p.autonomyDeltaFiles.Snapshot(),
	}
	if a.vulnEngine != nil {
		files["vulnerabilities"] = a.vulnEngine.PersistenceStatus()
		files["vulnerability_feeds"] = a.vulnEngine.FeedPersistenceStatus()
	}
	return files
}
func (a *Agent) resourceStatus() map[string]any {
	space, err := storage.Inspect(filepath.Dir(a.path))
	disk := map[string]any{"sample": space, "margin_bytes": storage.SafetyMargin}
	if err != nil {
		disk["error"] = "可用磁盘空间暂不可核验"
	}
	disk["diagnostics"] = diagnostic.Status(filepath.Dir(a.path))
	disk["evidence_retention"] = map[string]any{"event_limit": maxHostEvents, "alert_limit": maxHostAlerts, "policy": "优先保留待处理告警证据；达到上限先淘汰未引用采样。缺失证据在详情标明。"}
	writes, bytes := a.persistence.saveReasons()
	persisted := map[string]uint64{}
	for i, name := range saveReasonNames {
		persisted[name] = a.persistence.perReason[i].persisted.Load()
	}
	files := a.persistenceFiles()
	var snapshotCapacity any
	if a.vulnEngine != nil {
		snapshotCapacity = a.vulnEngine.SnapshotCapacity()
	}
	var payload uint64
	for _, value := range files {
		payload += value["persisted_bytes"]
	}
	physical, known := processWriteBytes()
	physical -= min(physical, a.persistence.procBaseline)
	ledger := map[string]any{"attributed_payload_bytes": payload, "process_write_bytes_since_agent_start": physical, "process_io_available": known, "unattributed_or_filesystem_bytes": int64(physical) - int64(payload), "scope": "published file payloads; difference includes diagnostics, filesystem overhead, partial failed writes and uninstrumented helpers; sampled counters are not one atomic transaction"}
	return map[string]any{"probe_sampling": a.probeSamplingView(), "model_daily_budget": a.modelBudgetStatus(time.Now()), "budget": a.budget.Snapshot(), "journald": a.journalResources(), "go_runtime": runtimeResourceMetrics(), "disk": disk, "persistence": map[string]any{
		"files":                                    files,
		"vulnerability_snapshot":                   snapshotCapacity,
		"own_writes":                               a.ownWriteStatus(),
		"autonomy_delta_pending_records":           a.persistence.autonomyDeltaRecords.Load(),
		"autonomy_delta_full_fallbacks":            a.persistence.autonomyDeltaFallbacks.Load(),
		"autonomy_delta_max_records":               maxAutonomyDeltaRecords,
		"autonomy_delta_record_max_bytes":          maxAutonomyDeltaLine,
		"autonomy_delta_checkpoint_seconds":        int(autonomyCompactInterval / time.Second),
		"delta_pending_records":                    a.persistence.deltaRecords.Load(),
		"delta_compactions":                        a.persistence.deltaCompactions.Load(),
		"delta_tail_ignored_bytes":                 a.persistence.deltaTailIgnored.Load(),
		"delta_events_committed":                   a.persistence.deltaEvents.Load(),
		"delta_sensor_compressed_records":          a.persistence.deltaSensorPacked.Load(),
		"journal_nonbulk_full_decisions_by_reason": a.persistence.deltaFallbackStatus(),
		"journal_nonbulk_oversize_composition":     a.persistence.deltaLargeStatus(),
		"delta_records_replayed":                   a.persistence.deltaReplayed.Load(),
		"delta_max_records":                        maxStateDeltaRecords,
		"ledger":                                   ledger,
		"inventory_unchanged_checkpoint_seconds":   1800,
		"ordinary_checkpoint_max_seconds":          180,
		"behavior_liveness_seconds":                1800,
		"sensor_events_deferred":                   a.persistence.sensorDeferred.Load(),
		"logical_bytes":                            a.persistence.bytes.Load(), "persisted_bytes": a.persistence.persistedBytes.Load(), "persisted_bytes_by_reason": persisted,
		"autonomy_logical_bytes": a.persistence.autonomyBytes.Load(), "autonomy_persisted_bytes": a.persistence.autonomyPersistedBytes.Load(),
		"state_codec": fmt.Sprintf("gzip-level-%d", storage.StateGzipLevel), "byte_scope": "logical_bytes/bytes count JSON; persisted_bytes count encoded file payload, excluding filesystem overhead",
		"writes_by_reason": writes, "bytes_by_reason": bytes, "writes": a.persistence.writes.Load(), "unchanged_behavior_writes_skipped": a.persistence.skipped.Load(), "bytes": a.persistence.bytes.Load(), "last_duration_ms": a.persistence.millis.Load(), "bulk_checkpoint_seconds": int(a.bulkCheckpointInterval() / time.Second),
		"autonomy_writes": a.persistence.autonomyWrites.Load(), "autonomy_bytes": a.persistence.autonomyBytes.Load(), "autonomy_write_failures": a.persistence.autonomyFailures.Load(),
		"last_snapshot_bytes": a.persistence.lastBytes.Load(), "unchanged_autonomy_writes_skipped": a.persistence.autonomySkipped.Load(),
		"behavior_bulk_writes_deferred": a.persistence.behaviorDeferred.Load(),
	}, "autonomy_counters": a.autonomyCounters(), "scope": "预算约束后台扫描及普通日志检查点；实时安全检测与管理员处置不等待批量保存"}
}

func processWriteBytes() (uint64, bool) {
	b, err := os.ReadFile("/proc/self/io")
	if err != nil {
		return 0, false
	}
	for _, line := range strings.Split(string(b), "\n") {
		if value, ok := strings.CutPrefix(line, "write_bytes:"); ok {
			n, err := strconv.ParseUint(strings.TrimSpace(value), 10, 64)
			return n, err == nil
		}
	}
	return 0, false
}

func (a *Agent) autonomyCounters() map[string]uint64 {
	return map[string]uint64{
		"autonomy_llm_requests_total":           a.persistence.llmRequests.Load(),
		"autonomy_probe_http_requests_total":    a.persistence.probeRequests.Load(),
		"autonomy_probes_succeeded_total":       a.persistence.probeSuccesses.Load(),
		"autonomy_probes_failed_total":          a.persistence.probeFailures.Load(),
		"autonomy_cases_started_total":          a.persistence.casesStarted.Load(),
		"autonomy_skipped_stale_evidence_total": a.persistence.staleEvidenceSkipped.Load(),
	}
}

// Numeric runtime counters only; no heap dump, stack, keys or host content.
// Served by the existing authenticated resources route, never public health.
func runtimeResourceMetrics() map[string]any {
	names := []string{"/gc/heap/live:bytes", "/gc/heap/goal:bytes", "/gc/heap/allocs:bytes", "/gc/cycles/total:gc-cycles", "/cpu/classes/gc/total:cpu-seconds", "/memory/classes/total:bytes", "/memory/classes/heap/released:bytes", "/sched/goroutines:goroutines"}
	samples := make([]metrics.Sample, len(names))
	for i, name := range names {
		samples[i].Name = name
	}
	metrics.Read(samples)
	out := map[string]any{}
	for _, s := range samples {
		switch s.Value.Kind() {
		case metrics.KindUint64:
			out[s.Name] = s.Value.Uint64()
		case metrics.KindFloat64:
			out[s.Name] = s.Value.Float64()
		default:
			out[s.Name] = nil
		}
	}
	return out
}

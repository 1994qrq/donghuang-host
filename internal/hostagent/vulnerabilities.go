package hostagent

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"donghuang/internal/inventory"
	"donghuang/internal/storage"
	"donghuang/internal/vuln"
	"donghuang/internal/workload"
)

func vulnerabilityConfigKey(c Config) string {
	return hostConfigDigest(Config{AI: c.AI, Vulnerabilities: c.Vulnerabilities})
}

func (a *Agent) MonitorVulnerabilities(ctx context.Context, root string) {
	defer a.vulnEngine.Close()
	if a.coldVulnerability != nil {
		defer a.coldVulnerability.close()
		a.restoreColdVulnerability(ctx)
	}
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	initial := time.NewTimer(8 * time.Second)
	defer initial.Stop()
	for {
		manual := false
		admitted := false
		trigger := "scheduled"
		select {
		case <-ctx.Done():
			return
		case <-initial.C:
			trigger = "startup"
		case <-ticker.C:
		case requestedByOwner := <-a.vulnJobs:
			admitted = true
			manual = true
			trigger = "manual"
			if !requestedByOwner {
				trigger = "configuration"
			}
		}
		a.vulnerabilityCycle(ctx, root, trigger, manual, admitted)
	}
}

// HTTP/config admission transfers a reservation to the worker before putting
// the scan on the channel. There is no false idle window after dequeue, and an
// already accepted manual scan is allowed to finish while new scans are held.
func (a *Agent) queueVulnerabilityScan(manual bool) bool {
	a.reservedVulnerabilityScans.Add(1)
	select {
	case a.vulnJobs <- manual:
		return true
	default:
		a.reservedVulnerabilityScans.Add(-1)
		return false
	}
}
func (a *Agent) vulnerabilityCycle(ctx context.Context, root, trigger string, manual, admitted bool) {
	if admitted {
		defer func() { a.reservedVulnerabilityScans.Add(-1); a.wakeWaitingUpdate() }()
	}
	a.mu.Lock()
	options := a.config.Vulnerabilities
	previous := a.vulnState
	// Only newly observed stable targets bypass backlog catch-up. A collection
	// clock, worker PID or listener inode change is not a new scan target.
	if a.vulnInventoryPending {
		previous.State = "stale"
		if !manual {
			trigger = "inventory_changed"
		}
	}
	busy := a.vulnRunning
	// A retest the owner is waiting on does not wait for the schedule.
	if a.retestPendingLocked() {
		manual, trigger = true, "retest"
	}
	retryAt := a.vulnAttempt.RetryAt
	queues := a.vulnQueues
	provider, routing := a.providerLocked(purposeVulnerabilities)
	aiAvailable := routing == "" && a.config.AI.AllowEvidenceExport && a.meter.Health(provider.Profile).State != "half_open"
	a.mu.Unlock()
	if busy {
		return
	}
	if options == (vuln.Options{}) {
		options = vuln.DefaultOptions()
	}
	if !options.Enabled {
		return
	}
	interval := queues.interval(time.Duration(options.IntervalMinutes)*time.Minute, options.RecentAI && aiAvailable)
	if !vulnerabilityScanDue(previous, manual, interval, retryAt, time.Now()) {
		return
	}
	if manual {
		a.inventoryCollector.Invalidate()
	}
	if admitted {
		a.scanAdmittedVulnerabilities(ctx, root, trigger)
	} else {
		a.scanVulnerabilities(ctx, root, trigger)
	}
	// A scan that could not run still owes waiting retests an answer.
	a.mu.Lock()
	after := a.vulnState
	a.mu.Unlock()
	if after.State == "error" {
		a.resolveRetests(after)
	}
}
func (a *Agent) scanVulnerabilities(ctx context.Context, root string, triggers ...string) {
	if a.beginUpdateWork() != nil {
		return
	}
	defer a.endUpdateWork()
	a.scanAdmittedVulnerabilities(ctx, root, triggers...)
}
func (a *Agent) scanAdmittedVulnerabilities(ctx context.Context, root string, triggers ...string) {
	scanCtx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()
	if err := waitForBackgroundLock(scanCtx, a.vulnMu.TryLock); err != nil {
		return
	}
	defer a.vulnMu.Unlock()
	capture, err := a.captureVulnerabilityScan(scanCtx)
	if err != nil {
		return
	}
	previous, config, key := capture.comparison, capture.config, capture.key
	a.mu.Lock()
	failures := a.vulnAttempt.Failures
	trigger := "direct"
	if len(triggers) > 0 {
		trigger = triggers[0]
	}
	a.vulnAttempt = vulnerabilityAttempt{Trigger: trigger, Started: time.Now(), Failures: failures}
	a.vulnCancel = cancel
	if vulnerabilityConfigKey(a.config) != key {
		cancel()
	}
	a.mu.Unlock()
	defer func() { a.mu.Lock(); a.vulnCancel = nil; a.mu.Unlock() }()
	scanCtx, finishTask := a.budget.Task(scanCtx, "漏洞扫描")
	defer finishTask()
	setStatus := func(state, detail string) {
		a.mu.Lock()
		if a.vulnScanToken == capture.token {
			a.vulnState.State, a.vulnState.Detail = state, detail
			a.touchReadModelLocked()
		}
		a.mu.Unlock()
	}
	fail := func(detail string) {
		if state, message, valid := a.recordFailedVulnerabilityAttempt(capture, scanCtx, detail); valid {
			setStatus(state, message)
			// No findings or coverage are passed to the retest evaluator on an
			// incomplete attempt. It receives an explicit terminal failure.
			a.resolveRetests(vuln.Snapshot{State: state, Detail: message})
		}
	}
	defer func() {
		a.mu.Lock()
		if a.vulnScanToken == capture.token {
			a.vulnRunning = false
			a.assetRevision++
			a.touchReadModelLocked()
		}
		a.mu.Unlock()
	}()
	scanStarted := time.Now().UTC()
	if err := a.vulnEngine.BeginScan(scanCtx, capture.original, scanStarted); err != nil {
		var published *vuln.ScanReceiptDurabilityError
		if errors.As(err, &published) {
			a.mu.Lock()
			a.status.StorageOK = false
			a.mu.Unlock()
		}
		fail("无法保存扫描起始回执：" + err.Error())
		return
	}
	snapshot, err := a.collectInventory(scanCtx, root)
	if err != nil {
		fail("本轮资产采集失败，保留上次漏洞结果")
		return
	}
	options := config.Vulnerabilities
	if options == (vuln.Options{}) {
		options = vuln.DefaultOptions()
	}
	log.Printf("donghuang-feed-dns public_doh_fallback=%t (enabled: Cloudflare/Google fallback; disabled: system DNS or offline import)", options.FeedDoHFallback)
	a.mu.Lock()
	provider, _ := a.providerLocked(purposeVulnerabilities)
	a.mu.Unlock()
	result := a.vulnEngine.Scan(scanCtx, snapshot, previous, options, provider, config.AI.AllowEvidenceExport, &a.providerBudget, func(detail string) {
		workload.Release(scanCtx)
		if err := workload.Checkpoint(scanCtx, detail); err != nil {
			cancel()
			return
		}
		// Feed/model waits do not occupy a local-work slot. The parsers explicitly
		// acquire it again before memory-intensive matching.
		workload.Release(scanCtx, true)
		a.mu.Lock()
		a.vulnState.Detail = detail
		a.scanAttemptProgressLocked(detail, time.Now())
		a.assetRevision++
		a.touchReadModelLocked()
		a.mu.Unlock()
	})
	a.mu.Lock()
	changed := vulnerabilityConfigKey(a.config) != key
	a.mu.Unlock()
	if changed {
		fail("扫描期间配置已变化")
		return
	}
	if scanCtx.Err() != nil {
		fail("")
		return
	}
	if result.State == "error" {
		fail(result.Detail)
		return
	}
	result.Started = scanStarted
	readPart, err := prepareGroupVulnerabilitiesContext(scanCtx, result)
	if err != nil {
		fail("漏洞只读证据准备失败，保留上次结果")
		return
	}
	// Serialize the final disk/publication pair with configuration writers, but
	// keep all hashing, matching and the long scan outside this transaction.
	if err := waitForBackgroundLock(scanCtx, a.processMu.TryLock); err != nil {
		fail("扫描生命周期已中断，保留上次结果")
		return
	}
	a.mu.Lock()
	valid := a.vulnScanToken == capture.token && a.vulnEvidenceGeneration == capture.generation && vulnerabilityConfigKey(a.config) == key
	a.mu.Unlock()
	if !valid {
		a.processMu.Unlock()
		setStatus("stale", "扫描绑定已变化，保留当前证据")
		return
	}
	a.mu.Lock()
	nextQueues := a.vulnQueues
	nextQueues.observe(result)
	routed, reason := a.providerLocked(purposeVulnerabilities)
	canAdvanceAI := reason == "" && config.AI.AllowEvidenceExport && options.RecentAI && a.meter.Health(routed.Profile).State != "half_open" && (result.AIState == "partial" || result.AIState == "ready")
	a.mu.Unlock()
	nextInterval := nextQueues.interval(time.Duration(options.IntervalMinutes)*time.Minute, canAdvanceAI)
	if result.AIPendingBatches > 0 && canAdvanceAI {
		result.AIEstimatedMinutes = vuln.QueueEstimateMinutes(result.AIPendingBatches, int(nextInterval/time.Minute), routed.PerMinute, time.Since(scanStarted))
	} else {
		result.AIEstimatedMinutes = 0
	}
	snapshotSHA256, skipped, err := a.vulnEngine.PublishScan(scanCtx, result, trigger == "scheduled" || trigger == "startup", a.vulnEvidencePath != "")
	if err != nil {
		var receipt *vuln.ScanReceiptDurabilityError
		if errors.As(err, &receipt) {
			a.mu.Lock()
			a.status.StorageOK = false
			a.mu.Unlock()
		}
		var published *vuln.SnapshotPublishedError
		if errors.As(err, &published) {
			// Rename is the publication boundary. Align memory with the new disk
			// evidence, report degraded storage, and never use it to confirm fixes.
			result.State, result.Detail = "error", err.Error()
			a.mu.Lock()
			a.publishVulnerabilityReadLocked(result, readPart)
			a.status.StorageOK = false
			a.mu.Unlock()
		}
		a.processMu.Unlock()
		fail("漏洞证据持久化失败：" + err.Error())
		return
	}
	a.mu.Lock()
	if skipped {
		// Keep the published evidence and cold-view binding. A retest queued
		// during this scan still gets a separate durable publication.
		view := capture.original
		view.State, view.Detail = result.State, result.Detail
		view.Started, view.Completed = result.Started, result.Completed
		view.AICalls, view.AIEstimatedMinutes = result.AICalls, result.AIEstimatedMinutes
		a.publishVulnerabilityReadLocked(view, nil, true)
	} else {
		a.publishVulnerabilityReadLocked(result, readPart)
	}
	a.vulnQueues = nextQueues
	a.vulnInventoryPending = vulnerabilityTargetsAdded(snapshot, a.inventory)
	readInput := a.groupInputs
	a.vulnAttempt.Finished, a.vulnAttempt.Reason = time.Now(), "completed"
	a.vulnAttempt.Failures, a.vulnAttempt.RetryAt = 0, time.Time{}
	a.mu.Unlock()
	a.processMu.Unlock()
	if skipped {
		return
	}
	a.resolveRetests(result)
	if snapshotSHA256 != "" && scanCtx.Err() == nil {
		workload.Release(scanCtx)
		a.shadowPublishVulnerabilityEvidence(scanCtx, result, snapshot, snapshotSHA256, readInput)
	}
}

// shadowPublishVulnerabilityEvidence builds the cold representation after the
// legacy snapshot is durable. The legacy path remains authoritative until a
// later cutover explicitly consumes this store.
// The caller holds vulnMu; opening the legacy path here is safe even if it
// has been replaced externally, because publication requires the exact digest.
func (a *Agent) shadowPublishVulnerabilityEvidence(parent context.Context, snapshot vuln.Snapshot, collected inventory.Snapshot, snapshotSHA256 string, input *groupInput) {
	defer func() {
		if recover() != nil {
			log.Printf("漏洞冷证据影子构建异常退出；保留正式扫描和复测记录")
		}
	}()
	ctx, cancel := context.WithTimeout(parent, 2*time.Minute)
	defer cancel()
	if err := workload.Checkpoint(ctx, "建立漏洞证据影子库"); err != nil {
		log.Printf("漏洞冷证据影子构建未获得资源：%v", err)
		return
	}
	defer workload.Release(ctx)
	create := false
	if _, err := os.Stat(a.vulnEvidencePath); os.IsNotExist(err) {
		create = true
	}
	var store *vuln.EvidenceStore
	var err error
	c := a.coldVulnerability
	if c == nil {
		store, err = vuln.OpenEvidenceStore(ctx, a.vulnEvidencePath, create)
	} else {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.view, c.lastReason = 0, "unavailable"
		store, err = c.open(ctx, a.vulnEvidencePath, create)
	}
	if err != nil {
		log.Printf("漏洞冷证据影子构建未启用：%v", err)
		return
	}
	if c == nil {
		defer store.Close()
	}
	file, err := os.Open(filepath.Join(a.vulnEngine.Dir, "snapshot.json"))
	if err != nil {
		log.Printf("漏洞冷证据影子构建无法读取快照：%v", err)
		return
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		log.Printf("漏洞冷证据影子构建无法确认快照是普通文件：%v", err)
		return
	}
	// Readers fall back while the owner reclaims and publishes. Skip the next
	// import if cleanup has not finished, so batches cannot accumulate.
	cleanup, finishCleanup := context.WithTimeout(ctx, 15*time.Second)
	clean, err := store.ReclaimInactiveEvidence(cleanup, 4096)
	finishCleanup()
	if err != nil || !clean {
		log.Printf("漏洞冷证据旧代待回收，跳过本轮影子构建：%v", err)
		return
	}
	head, found, err := store.Head(ctx)
	if err != nil {
		log.Printf("漏洞冷证据影子构建无法读取当前代：%v", err)
		return
	}
	base := int64(0)
	if found {
		base = head.Generation
	}
	raw, err := store.ImportSnapshot(ctx, file, base)
	if err != nil {
		log.Printf("漏洞冷证据影子导入失败：%v", err)
		return
	}
	if err = store.VerifyAndPublishMatching(ctx, raw, file, snapshotSHA256); err != nil {
		log.Printf("漏洞冷证据影子发布失败：%v", err)
		return
	}
	inv := vuln.GroupInventoryInput(collected)
	inventoryKey, err := vuln.GroupInventoryHash(inv)
	if err != nil {
		log.Printf("漏洞冷证据资产绑定失败：%v", err)
		return
	}
	group, err := store.BuildGroupEvidence(ctx, raw, inventoryKey, inv)
	if err != nil {
		log.Printf("漏洞冷证据分组失败：%v", err)
		return
	}
	if err = store.PublishGroupEvidence(ctx, group, inventoryKey); err != nil {
		log.Printf("漏洞冷证据分组发布失败：%v", err)
		return
	}
	runtime := vuln.RuntimeGroupInput(collected, snapshot.Coverage)
	runtimeKey, err := vuln.RuntimeViewHash(runtime)
	if err != nil {
		log.Printf("漏洞冷证据运行态绑定失败：%v", err)
		return
	}
	binding := vuln.GroupViewBinding{Raw: raw, Group: group, Inventory: inventoryKey, Runtime: runtimeKey, ValidUntil: time.Now().Add(15 * time.Minute)}
	view, err := store.BuildGroupView(ctx, binding, inv, runtime)
	if err != nil {
		log.Printf("漏洞冷证据只读视图发布失败：%v", err)
		return
	}
	if c != nil {
		c.activate(input, view, binding)
	}
	log.Printf("漏洞冷证据影子视图已发布：raw=%d group=%d findings=%d", raw, group, len(snapshot.Findings))
}

type vulnerabilityScanCapture struct {
	original, comparison vuln.Snapshot
	config               Config
	key                  string
	token, generation    uint64
}

// Caller owns vulnMu. Inventory is a captured comparison basis, not a CAS
// requirement: regular inventory refresh must not prevent a long scan starting.
func (a *Agent) captureVulnerabilityScan(ctx context.Context) (vulnerabilityScanCapture, error) {
	for {
		if err := waitForBackgroundLock(ctx, a.mu.TryLock); err != nil {
			return vulnerabilityScanCapture{}, err
		}
		original, inv, config, generation := a.vulnState, a.inventory, a.config, a.vulnEvidenceGeneration
		key, oldToken := vulnerabilityConfigKey(config), a.vulnScanToken
		a.mu.Unlock()
		comparison := vuln.BindPreviousTargets(original, inv)
		if err := waitForBackgroundLock(ctx, a.mu.TryLock); err != nil {
			return vulnerabilityScanCapture{}, err
		}
		if a.vulnEvidenceGeneration != generation || a.vulnScanToken != oldToken || vulnerabilityConfigKey(a.config) != key {
			a.mu.Unlock()
			continue
		}
		a.vulnScanToken++
		token := a.vulnScanToken
		a.vulnRunning = true
		a.vulnState.State, a.vulnState.Started, a.vulnState.Detail = "running", time.Now().UTC(), "正在重新采集安装与运行证据"
		a.assetRevision++
		a.touchReadModelLocked()
		a.mu.Unlock()
		return vulnerabilityScanCapture{original, comparison, config, key, token, generation}, nil
	}
}
func (a *Agent) vulnerabilityList(r *http.Request) (map[string]any, error) {
	engine := a.vulnEngine
	page, limit, err := pagination(r)
	if err != nil {
		return nil, err
	}
	q := r.URL.Query()
	work := q.Get("work")
	workClass := false
	switch work {
	case "", "pending", "archived", "version_excluded_runtime_pending":
	case vuln.WorkRepair, vuln.WorkSuspected, vuln.WorkAwaiting, vuln.WorkUndetermined, vuln.WorkSettled:
		workClass = true
	default:
		return nil, errors.New("工作列表筛选无效")
	}
	var coldPage vuln.GroupViewPage
	var coldArchived int
	var kernelCounts map[string]int
	var projection *Agent
	var readMode *vulnerabilityReadMode
	software := q.Get("software")
	if q.Get("runtime_id") == "" && software == "" {
		filter := storage.ProjectionFilter{Status: q.Get("status"), Work: work, Reason: q.Get("reason"), Severity: q.Get("severity"), Path: q.Get("path"), Search: q.Get("q"), KEV: q.Get("kev") == "true"}
		projection, readMode = a.withColdVulnerability(r.Context(), func(ctx context.Context, p *Agent, c *coldVulnerabilityReader) (string, error) {
			if p.workReviewError != "" {
				return "work_review_unavailable", nil
			}
			var err error
			coldPage, coldArchived, err = p.coldVulnerabilityPage(ctx, c, filter, (page-1)*limit, limit)
			if err == nil {
				kernelCounts = c.kernelCounts
			}
			return "", err
		})
	}
	if projection == nil {
		legacy, _, _, release, err := a.captureReadProjection(r.Context(), false)
		if err != nil {
			return nil, err
		}
		defer release()
		projection = legacy
	}
	a = projection
	s := a.vulnState
	// Keep the list body and its lazy evidence token from one captured read
	// projection. The metadata endpoint intentionally compares this token with
	// the current live generation and returns 409 after a newer scan.
	evidenceVersion := a.vulnEvidenceVersion
	if evidenceVersion == "" {
		evidenceVersion = a.vulnerabilityMetadataVersion()
	}
	workIndex := a.workReviewIndexLocked()
	items := []vuln.Finding{}
	workViews := map[string]vulnerabilityWorkView{}
	workClasses := map[string]string{}
	total, offset := 0, (page-1)*limit
	search := strings.ToLower(q.Get("q"))
	counts := map[string]int{"affected": 0, "suspected": 0, "actionable": 0, "unknown": 0, "not_affected": 0, "kev": 0, "restart": 0, "needs_revalidation": 0, "pending_work": 0, "manual_archived": 0, "version_excluded_runtime_pending": 0}
	appendItem := func(f vuln.Finding) {
		workClasses[f.ID] = vuln.WorkClass(f)
		if f.AppInstallationID != "" || f.ReasonCode == "legacy_app_subject" {
			workViews[f.ID] = a.workReviewViewLocked(f, false, workIndex)
		}
		f.References, f.Conditions, f.EvidenceIDs = nil, nil, nil
		items = append(items, f)
	}
	var summary vuln.GroupViewSummary
	if readMode != nil && readMode.Source == "sqlite" {
		summary, total = coldPage.Summary, coldPage.Total
		counts["manual_archived"] = coldArchived
		counts["pending_work"] = summary.Actionable - coldArchived
		for _, f := range coldPage.Items {
			appendItem(f)
		}
	} else {
		metrics := vuln.NewFindingMetrics()
		candidates := a.groupedVulnerabilitiesLocked().Each
		if runtimeID := q.Get("runtime_id"); runtimeID != "" {
			candidates = func(yield func(int, vuln.Finding) bool) {
				for i, f := range s.Findings {
					if stringIn(f.RuntimeComponentIDs, runtimeID) && !yield(i, f) {
						return
					}
				}
			}
		}
		for _, f := range candidates {
			workState := a.vulnerabilityWorkStateLocked(f, workIndex)
			versionExcluded := vuln.VersionExcludedRuntimePending(f)
			metrics.Add(f)
			if workState == "pending" {
				counts["pending_work"]++
			}
			if workState == "archived" {
				counts["manual_archived"]++
			}
			if status := q.Get("status"); status == "actionable" && !vuln.NeedsAction(f) || status != "" && status != "actionable" && status != f.Status {
				continue
			}
			if work == "pending" && workState != "pending" || work == "archived" && workState != "archived" || work == "version_excluded_runtime_pending" && !versionExcluded || workClass && work != vuln.WorkClass(f) {
				continue
			}
			if reason := q.Get("reason"); reason != "" && reason != f.ReasonCode && !stringIn(f.ReasonCodes, reason) {
				continue
			}
			if severity := q.Get("severity"); severity != "" && severity != f.Severity {
				continue
			}
			if path := q.Get("path"); path != "" && path != f.Path {
				continue
			}
			if runtimeID := q.Get("runtime_id"); runtimeID != "" && !stringIn(f.RuntimeComponentIDs, runtimeID) {
				continue
			}
			if q.Get("kev") == "true" && !f.KEV || software != "" && !stringIn(vuln.SoftwareKeys(f), software) {
				continue
			}
			if search != "" {
				if !strings.Contains(vuln.FindingSearchText(f), search) {
					continue
				}
			}
			total++
			if total <= offset || len(items) >= limit {
				continue
			}
			appendItem(f)
		}
		summary = metrics.Summary()
	}
	for status, n := range summary.Status {
		counts[status] += n
	}
	counts["actionable"] += summary.Actionable
	counts["kev"] += summary.KEV
	counts["restart"] += summary.Restart
	counts["needs_revalidation"] += summary.NeedsRevalidation
	counts["version_excluded_runtime_pending"] += summary.VersionExcludedRuntimePending
	compact := q.Get("view") == "list"
	breakdown := coverageBreakdown(s.Coverage, !compact)
	coverage, coverageCounts := breakdown.rows, breakdown.all
	unassessed, components := 0, 0
	if kernelCounts == nil {
		kernelCounts = kernelAssessmentCounts(s)
	}
	for _, c := range s.Coverage {
		if c.Kind == "component_gap" {
			components++
			unassessed += c.Records
		}
	}
	result := map[string]any{"items": items, "work_reviews": workViews, "work_review_storage_error": a.workReviewError, "total": total, "page": page, "limit": limit, "counts": counts, "record_counts": map[string]int{"cves": summary.CVEs, "security_advisories": summary.SecurityAdvisories, "other_advisories": summary.Other, "risk_objects": summary.Total, "unchecked_components": components, "unassessed_component_advisory_pairs": unassessed}, "kernel": s.Kernel, "kernel_assessment_counts": kernelCounts, "collection_status": s.CollectionStatus, "raw_findings": len(s.Findings), "grouped": q.Get("runtime_id") == "", "reason_counts": summary.Reasons, "state": s.State, "detail": s.Detail, "started_at": s.Started, "completed_at": s.Completed, "inventory_time": s.InventoryTime, "sources": s.Sources, "warnings": s.Warnings, "coverage": coverage, "coverage_counts": coverageCounts, "packages": s.Packages, "dependencies": s.Dependencies, "ai_state": s.AIState, "ai_calls": s.AICalls, "ai_pending": s.AIPending, "ai_pending_batches": s.AIPendingBatches, "ai_estimated_minutes": s.AIEstimatedMinutes, "revision": a.revision, "options": a.config.Vulnerabilities, "running": a.vulnRunning, "scan_attempt": a.vulnAttempt, "retests": a.recentRetestsLocked(time.Now())}
	result["general_coverage_counts"] = breakdown.general
	result["target_coverage_counts"] = breakdown.targets
	result["target_review_counts"] = breakdown.reasons
	result["work_counts"], result["work_classes"] = workCountsOf(summary), workClasses
	for _, c := range s.Coverage {
		if c.ReasonCode == vuln.KernelUnsupported {
			result["kernel_gap"] = c.Detail
			break
		}
	}
	if programs := vuln.UncheckedPrograms(s.Coverage); len(programs) > 0 {
		result["unchecked_programs"] = programs
	}
	if settled := s.Settled.Summary(); settled != nil {
		result["settled_packages"] = settled
		if search != "" {
			matches, complete := s.Settled.Search(search)
			result["settled_match"] = map[string]any{"total": len(matches), "complete": complete, "items": matches[:min(len(matches), 3)]}
		}
	}
	if engine != nil {
		result["snapshot_capacity"] = engine.SnapshotCapacity()
	}
	if readMode != nil {
		result["evidence_read"] = readMode
	}
	if compact {
		for _, key := range []string{"coverage", "sources", "warnings", "kernel"} {
			delete(result, key)
		}
		result["evidence_version"] = evidenceVersion
		result["general_unchecked"] = breakdown.general["total"] - breakdown.general["checked"]
		available := 0
		for _, src := range s.Sources {
			if src.State == "ready" || src.State == "imported" {
				available++
			}
		}
		result["source_counts"] = map[string]int{"total": len(s.Sources), "available": available}
	}
	return result, nil
}

// settledPackages pages through the packages whose installed version already
// answers the advisories, so the console can show what the counts stand for.
func (a *Agent) settledPackages(r *http.Request) (map[string]any, error) {
	page, limit, err := pagination(r)
	if err != nil {
		return nil, err
	}
	if err := a.mu.LockContext(r.Context(), time.Second); err != nil {
		return nil, err
	}
	settled := a.vulnState.Settled
	a.mu.Unlock()
	matches, complete := settled.Search(r.URL.Query().Get("q"))
	start := min((page-1)*limit, len(matches))
	return map[string]any{"items": matches[start:min(start+limit, len(matches))], "total": len(matches), "complete": complete, "page": page, "limit": limit, "summary": settled.Summary()}, nil
}

func (a *Agent) vulnerabilityMetadataVersion() string {
	if a.vulnEvidenceVersion != "" {
		return a.vulnEvidenceVersion
	}
	return fmt.Sprintf("%s/%d", a.ReadModelEpoch(), a.vulnEvidenceGeneration)
}

var errVulnerabilityVersionChanged = errors.New("扫描结果已更新，请刷新列表后查看这一轮证据。")

func (a *Agent) serveVulnerabilities(w http.ResponseWriter, r *http.Request, path string) {
	if r.Method == "GET" {
		switch path {
		case "vulnerabilities/metadata":
			if err := a.mu.LockContext(r.Context(), time.Second); err != nil {
				apiError(w, err)
				return
			}
			s, version := a.vulnState, a.vulnerabilityMetadataVersion()
			a.mu.Unlock()
			if r.URL.Query().Get("version") != version {
				apiError(w, errVulnerabilityVersionChanged)
				return
			}
			general, _ := coverageOverview(s.Coverage)
			writeAPI(w, map[string]any{"evidence_version": version, "coverage": general, "sources": s.Sources, "warnings": s.Warnings, "kernel": s.Kernel})
			return
		case "vulnerabilities/software":
			v, err := a.vulnerabilitySoftware(r)
			if err != nil {
				apiError(w, err)
			} else {
				writeAPI(w, v)
			}
			return
		case "vulnerabilities/settled":
			v, err := a.settledPackages(r)
			if err != nil {
				apiError(w, err)
			} else {
				writeAPI(w, v)
			}
			return
		case "vulnerabilities/coverage":
			v, err := a.vulnerabilityCoverage(r)
			if err != nil {
				apiError(w, err)
			} else {
				writeAPI(w, v)
			}
			return
		case "vulnerabilities":
			v, err := a.vulnerabilityList(r)
			if err != nil {
				apiError(w, err)
				return
			}
			writeAPI(w, v)
			return
		case "vulnerabilities/export":
			a.mu.Lock()
			s := a.vulnState
			a.mu.Unlock()
			w.Header().Set("Content-Disposition", `attachment; filename="donghuang-vulnerabilities.json"`)
			w.Header().Set("Content-Type", "application/json")
			if err := vuln.WriteSnapshot(w, s); err != nil {
				log.Printf("vulnerability export stopped: %v", err)
				panic(http.ErrAbortHandler)
			}
			return
		}
		id := strings.TrimPrefix(path, "vulnerabilities/")
		var f vuln.Finding
		var found bool
		projection, readMode := a.withColdVulnerability(r.Context(), func(ctx context.Context, _ *Agent, c *coldVulnerabilityReader) (string, error) {
			var err error
			f, found, err = c.store.GroupViewFinding(ctx, c.view, c.binding, id)
			if !found {
				// Legacy lookup also recognizes individual findings and owns 404s.
				return "individual_record", err
			}
			return "", err
		})
		if projection == nil {
			legacy, _, _, release, err := a.captureReadProjection(r.Context(), false)
			if err != nil {
				apiError(w, err)
				return
			}
			defer release()
			projection = legacy
			f, found = projection.findingLocked(id)
		}
		a = projection
		if found {
			links := []map[string]any{}
			for _, asset := range a.inventory.Assets {
				for _, linked := range f.AssetIDs {
					if asset.ID == linked {
						association := "indirect"
						if stringIn(f.DirectAssetIDs, asset.ID) {
							association = "direct"
						}
						links = append(links, map[string]any{"id": asset.ID, "protocol": asset.Protocol, "address": asset.Address, "port": asset.Port, "type": asset.ObservedType, "bind_scope": asset.BindScope, "reachability": asset.Reachability, "association": association})
						break
					}
				}
			}
			proofs := []vuln.Coverage{}
			for _, c := range a.vulnState.Coverage {
				if stringIn(f.CoverageIDs, c.ID) {
					proofs = append(proofs, c)
				}
			}
			runtimeEvidence, runtimeTotal := a.runtimeEvidenceForFindingLocked(f)
			result := map[string]any{"finding": f, "asset_links": links, "runtime_evidence": runtimeEvidence, "runtime_evidence_total": runtimeTotal, "state": a.vulnState.State, "completed_at": a.vulnState.Completed, "revision": a.revision, "running": a.vulnRunning, "retest": a.retestForLocked(f.ID), "verification_coverage": proofs}
			result["work_review"], result["work_class"] = a.workReviewViewLocked(f, true), vuln.WorkClass(f)
			if readMode != nil {
				result["evidence_read"] = readMode
			}
			a.releaseSummaryGroups()
			writeAPI(w, result)
			return
		}
		a.releaseSummaryGroups()
		http.NotFound(w, r)
		return
	}
	if r.Method != "POST" || (path != "vulnerabilities/scan" && path != "vulnerabilities/import" && path != "vulnerabilities/retest" && path != "vulnerabilities/review") {
		http.NotFound(w, r)
		return
	}
	revision, err := strconv.ParseUint(strings.Trim(r.Header.Get("If-Match"), `"`), 10, 64)
	if err != nil || revision == 0 {
		w.WriteHeader(http.StatusPreconditionRequired)
		writeAPI(w, map[string]string{"error": "需要 If-Match 配置版本"})
		return
	}
	if path == "vulnerabilities/review" {
		var body vulnerabilityWorkRequest
		if err := decodeBody(w, r, &body); err != nil {
			apiError(w, err)
			return
		}
		view, err := a.reviewVulnerabilityWork(body, revision)
		if err != nil {
			apiError(w, err)
			return
		}
		writeAPI(w, view)
		return
	}
	if path == "vulnerabilities/retest" {
		var body struct {
			ID string `json:"id"`
		}
		if err := decodeBody(w, r, &body); err != nil {
			apiError(w, err)
			return
		}
		retest, err := a.RequestRetest(body.ID, revision)
		if err != nil {
			apiError(w, err)
			return
		}
		w.WriteHeader(http.StatusAccepted)
		writeAPI(w, retest)
		return
	}
	a.mu.Lock()
	if revision != a.revision {
		a.mu.Unlock()
		apiError(w, ErrHostConfigConflict)
		return
	}
	if a.status.Replay {
		a.mu.Unlock()
		apiError(w, errors.New("离线事件回放进程不执行主机漏洞扫描或导入"))
		return
	}
	if a.vulnRunning {
		a.mu.Unlock()
		w.WriteHeader(http.StatusConflict)
		writeAPI(w, map[string]string{"error": "漏洞扫描正在运行，请等待当前任务完成"})
		return
	}
	if !a.config.Vulnerabilities.Enabled && a.config.Vulnerabilities != (vuln.Options{}) {
		a.mu.Unlock()
		apiError(w, errors.New("请先在漏洞设置中启用扫描"))
		return
	}
	a.mu.Unlock()
	if path == "vulnerabilities/scan" {
		if a.queueVulnerabilityScan(true) {
			w.WriteHeader(http.StatusAccepted)
			writeAPI(w, map[string]string{"state": "queued", "detail": "已排入重新采集与漏洞扫描"})
		} else {
			w.WriteHeader(http.StatusConflict)
			writeAPI(w, map[string]string{"error": "已有待执行扫描"})
		}
		return
	}
	if !a.vulnMu.TryLock() {
		w.WriteHeader(http.StatusConflict)
		writeAPI(w, map[string]string{"error": "扫描或导入正在执行"})
		return
	}
	defer a.vulnMu.Unlock()
	controller := http.NewResponseController(w)
	_ = controller.SetReadDeadline(time.Now().Add(120 * time.Second))
	_ = controller.SetWriteDeadline(time.Now().Add(120 * time.Second))
	a.mu.Lock()
	snapshot := a.inventory
	a.vulnRunning = true
	a.assetRevision++
	a.touchReadModelLocked()
	a.mu.Unlock()
	defer func() { a.mu.Lock(); a.vulnRunning = false; a.assetRevision++; a.touchReadModelLocked(); a.mu.Unlock() }()
	src, err := a.vulnEngine.Import(r.Context(), r.URL.Query().Get("kind"), http.MaxBytesReader(w, r.Body, 128<<20), snapshot)
	if err != nil {
		apiError(w, fmt.Errorf("导入失败：%w", err))
		return
	}
	writeAPI(w, map[string]any{"imported": true, "source": src, "detail": "导入文件已验证；切换离线模式并复扫后应用"})
}
func (a *Agent) vulnerabilitySummaryLocked(traces ...*summaryTiming) map[string]any {
	// Keep the old computation available as a release rollback switch. Corrupt
	// or out-of-contract receipt collections are never silently truncated.
	if a.legacyVulnerabilitySummary || len(a.workReviewLatest) > maxWorkReviewObjects {
		return a.vulnerabilitySummaryLegacyLocked(traces...)
	}
	var trace *summaryTiming
	if len(traces) != 0 {
		trace = traces[0]
	}
	trace.phase("vulnerability_work_index")
	started := time.Now()
	trace.duration("vuln_work_index", started)
	trace.phase("vulnerability_groups")
	started = time.Now()
	view, state := a.groupViewLocked()
	if trace != nil {
		trace.vulnerabilityMeasured, trace.vulnerabilityFindings = true, len(a.vulnState.Findings)
		trace.vulnerabilityCacheHit = state == "current"
	}
	var overview vulnerabilityOverview
	var groups *vuln.FindingView
	if state == "current" {
		overview, groups = view.overview, view.groups
	}
	if trace != nil {
		trace.vulnerabilityGroups = groups.Len()
	}
	trace.duration("vuln_group", started)
	trace.phase("vulnerability_work_counts")
	started = time.Now()
	archived, top := a.overviewWork(groups, overview)
	trace.duration("vuln_work_counts", started)
	result := map[string]any{"state": a.vulnState.State, "group_state": state, "affected": overview.affected, "suspected": overview.suspected, "unknown": overview.unknown, "pending_work": overview.actionable - archived, "manual_archived": archived, "completed_at": a.vulnState.Completed, "top": top, "work_counts": overview.work}
	if state == "current" && !a.vulnState.Completed.IsZero() {
		result["kev_by_status"], result["kev_by_work"] = overview.kevByStatus, overview.kevByWork
	}
	a.addRestartsLocked(result)
	return result
}

func (a *Agent) vulnerabilitySummaryLegacyLocked(traces ...*summaryTiming) map[string]any {
	var trace *summaryTiming
	if len(traces) > 0 {
		trace = traces[0]
	}
	trace.phase("vulnerability_work_index")
	started := time.Now()
	var workIndexes []*workReviewIndex
	if len(a.workReviewLatest) > 0 {
		workIndexes = []*workReviewIndex{a.workReviewIndexLocked()}
	}
	trace.duration("vuln_work_index", started)
	trace.phase("vulnerability_groups")
	started = time.Now()
	if trace != nil {
		trace.vulnerabilityMeasured, trace.vulnerabilityFindings = true, len(a.vulnState.Findings)
	}
	groups, cacheHit := a.groupedVulnerabilitiesWithCacheLocked()
	trace.duration("vuln_group", started)
	if trace != nil {
		trace.vulnerabilityGroups = groups.Len()
		trace.vulnerabilityCacheHit = cacheHit
	}
	trace.phase("vulnerability_work_counts")
	started = time.Now()
	affected, suspected, unknown := 0, 0, 0
	var kevByStatus kevStatusCounts
	var classes, kevByWork workCounts
	pending, archived := 0, 0
	top := []map[string]any{}
	for _, f := range groups.Each {
		kevByStatus.add(f)
		class := vuln.WorkClass(f)
		classes.add(class)
		if f.KEV {
			kevByWork.add(class)
		}
		if f.Status == "unknown" {
			unknown++
		}
		if f.Status == "affected" {
			affected++
		}
		if f.Status == "suspected" {
			suspected++
		}
		work := a.vulnerabilityWorkStateLocked(f, workIndexes...)
		if work == "archived" {
			archived++
		}
		if work == "pending" {
			pending++
			if len(top) < 3 {
				top = append(top, vulnerabilityTopItem(f))
			}
		}
	}
	trace.duration("vuln_work_counts", started)
	_, groupState := a.groupViewLocked()
	result := map[string]any{"state": a.vulnState.State, "group_state": groupState, "affected": affected, "suspected": suspected, "unknown": unknown, "pending_work": pending, "manual_archived": archived, "completed_at": a.vulnState.Completed, "top": top, "work_counts": classes}
	if groupState == "current" && !a.vulnState.Completed.IsZero() {
		result["kev_by_status"], result["kev_by_work"] = kevByStatus, kevByWork
	}
	a.addRestartsLocked(result)
	return result
}

// addRestartsLocked reports upgrades that have not taken effect: the package is
// fixed on disk while a process still runs the old copy. The advisories are
// settled, so no finding in the list would mention it.
func (a *Agent) addRestartsLocked(result map[string]any) {
	if settled := a.vulnState.Settled.Summary(); settled != nil && settled.Stale > 0 {
		result["restart_pending"] = map[string]any{"packages": settled.Stale, "services": settled.Restart}
	}
}

func stringIn(values []string, wanted string) bool {
	for _, v := range values {
		if v == wanted {
			return true
		}
	}
	return false
}

// Caller holds a.mu. Rebuild only when immutable scan or inventory evidence changes.
func (a *Agent) groupedVulnerabilitiesLocked() *vuln.FindingView {
	groups, _ := a.groupedVulnerabilitiesWithCacheLocked()
	return groups
}

// The diagnostic hit is returned by the cache itself, not a second copy of its
// validity rule. Inventory collection time remains part of the evidence key.
func (a *Agent) groupedVulnerabilitiesWithCacheLocked() (*vuln.FindingView, bool) {
	view, state := a.groupViewLocked()
	if state != "current" {
		return nil, false
	}
	return view.groups, true
}

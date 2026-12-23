package hostagent

import (
	"context"
	"fmt"
	"reflect"
	"time"

	"donghuang/internal/vuln"
)

type readCaptureMode bool

const (
	boundedReadCapture       readCaptureMode = false
	backgroundReadCapture    readCaptureMode = true
	summaryCaptureRetryDelay                 = 100 * time.Millisecond
)

func waitCaptureRetry(ctx context.Context, trace *summaryTiming) error {
	trace.phase("capture_input_changed")
	timer := time.NewTimer(summaryCaptureRetryDelay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

type summaryHintProbe struct {
	root       string
	controller ServiceController
	done       chan struct{}
	hints      summaryHints
	completed  time.Time
	err        error
}

func sameSummaryController(a, b ServiceController) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	t := reflect.TypeOf(a)
	return t == reflect.TypeOf(b) && t.Comparable() && a == b
}

// At most one uncancellable helper call can occupy this agent. Caller timeout
// abandons only the wait, never creates another probe behind a stuck syscall.
func (a *Agent) readSummaryHints(ctx context.Context, root string, controller ServiceController) (summaryHints, error) {
	requested := time.Now()
	for {
		probe := a.readHintProbe.Load()
		if probe != nil {
			select {
			case <-ctx.Done():
				return summaryHints{}, ctx.Err()
			case <-probe.done:
				if probe.root == root && sameSummaryController(probe.controller, controller) && !probe.completed.Before(requested) {
					return probe.hints, probe.err
				}
			}
		}
		next := &summaryHintProbe{root: root, controller: controller, done: make(chan struct{})}
		if !a.readHintProbe.CompareAndSwap(probe, next) {
			continue
		}
		go func() {
			defer func() {
				if recover() != nil {
					next.err = errSummaryHelper
				}
				next.completed = time.Now()
				close(next.done)
			}()
			next.hints = loadSummaryHints(root, controller)
		}()
	}
}

// captureReadProjection borrows only already-published immutable roots. It does
// not clone the event store or select pendingState, and runs no derived work.
// The returned private Agent is constructed field-by-field; no locks, writers,
// worker state or live mutable Agent is copied.
func (a *Agent) captureReadProjection(ctx context.Context, waitGroup bool) (*Agent, time.Time, uint64, func(), error) {
	return a.captureReadProjectionMode(ctx, waitGroup, boundedReadCapture, nil)
}

func (a *Agent) captureReadProjectionMode(ctx context.Context, waitGroup bool, mode readCaptureMode, trace *summaryTiming) (*Agent, time.Time, uint64, func(), error) {
	for attempt := 0; mode == backgroundReadCapture || attempt < 2; attempt++ {
		needsWait := waitGroup
		if !needsWait && a.groupReads.runtime.Load() == nil {
			if err := a.mu.LockContext(ctx, time.Second); err != nil {
				return nil, time.Time{}, 0, nil, err
			}
			_, state := a.groupViewLocked()
			needsWait = state != "current"
			a.mu.Unlock()
		}
		if needsWait {
			if _, err := a.waitCurrentGroupsMode(ctx, mode, trace); err != nil {
				return nil, time.Time{}, 0, nil, err
			}
		}
		var err error
		if mode == backgroundReadCapture {
			trace.phase("capture_lock_wait")
			err = a.mu.LockBackground(ctx)
		} else {
			err = a.mu.LockContext(ctx, time.Second)
		}
		if err != nil {
			return nil, time.Time{}, 0, nil, err
		}
		groups, groupState := a.groupViewLocked()
		if groupState != "current" {
			a.requestGroupReadRefresh()
			a.mu.Unlock()
			if waitGroup {
				if mode == backgroundReadCapture {
					if err := waitCaptureRetry(ctx, trace); err != nil {
						return nil, time.Time{}, 0, nil, err
					}
				}
				continue
			}
			return nil, time.Time{}, 0, nil, errEvidencePreparing
		}
		now, generation := time.Now().UTC(), a.readGeneration.Load()
		release := acquireGroupLease(groups)
		p := a.copyReadRootsLocked(now, groups, release)
		a.mu.Unlock()
		return p, now, generation, release, nil
	}
	return nil, time.Time{}, 0, nil, errEvidencePreparing
}

func (a *Agent) copyReadRootsLocked(now time.Time, groups *groupReadView, release func()) *Agent {
	p := &Agent{config: a.config, state: a.state, sampledBlockEffects: a.sampledBlockEffects, status: a.status, revision: a.revision,
		legacyVulnerabilitySummary: a.legacyVulnerabilitySummary,
		inventory:                  a.inventory, inventoryState: a.inventoryState, inventoryDetail: a.inventoryDetail,
		vulnState: a.vulnState, vulnRunning: a.vulnRunning, vulnAttempt: a.vulnAttempt, workReviewLatest: a.workReviewLatest,
		workReviewError: a.workReviewError, workReviews: a.workReviews, posture: a.posture, sensorRoot: a.sensorRoot,
		sensorBootID: a.sensorBootID, sensorBootTime: a.sensorBootTime, localProbes: a.localProbes,
		services: a.services, webSensor: a.webSensor, webDropped: a.webDropped,
		fim: a.fim, kernel: a.kernel, exposure: a.exposure,
		sensorSources: a.sensorSources, serviceScan: a.serviceScan, journalLagSeconds: a.journalLagSeconds,
		auditReceivedAt: a.auditReceivedAt, journalFollowedAt: a.journalFollowedAt,
		readDetachedGroups: groups, readCapturedAt: now, readReleaseGroups: release,
		retests: append([]Retest(nil), a.retests...)}
	p.assessView.Store(a.assessView.Load())
	p.webSurfaces.Store(a.webSurfaces.Load())
	p.webSurfaceGaps.Store(a.webSurfaceGaps.Load())
	p.webSessionPorts.Store(a.webSessionPorts.Load())
	p.vulnEvidenceGeneration = a.vulnEvidenceGeneration
	epoch := a.ReadModelEpoch()
	p.readEpoch.Store(&epoch)
	p.vulnEvidenceVersion = fmt.Sprintf("%s/%d", epoch, a.vulnEvidenceGeneration)
	return p
}

// Inbox and posture have no grouped-vulnerability dependency. Their read path
// must remain available even while the initial group is still being built.
func (a *Agent) capturePlainReadProjection(ctx context.Context) (*Agent, uint64, error) {
	if err := a.mu.LockContext(ctx, time.Second); err != nil {
		return nil, 0, err
	}
	p := a.copyReadRootsLocked(time.Now().UTC(), nil, nil)
	generation := a.ReadModelGeneration()
	a.mu.Unlock()
	p.vulnState = vuln.Snapshot{}
	return p, generation, nil
}

func (a *Agent) summarySnapshot(ctx context.Context, trace *summaryTiming) (map[string]any, time.Time, time.Time, uint64, error) {
	return a.summarySnapshotMode(ctx, trace, boundedReadCapture)
}

func (a *Agent) summarySnapshotMode(ctx context.Context, trace *summaryTiming, mode readCaptureMode) (map[string]any, time.Time, time.Time, uint64, error) {
	for attempt := 0; mode == backgroundReadCapture || attempt < 2; attempt++ {
		view, captured, valid, generation, retry, err := a.summarySnapshotAttempt(ctx, trace, mode)
		if err != nil || !retry {
			return view, captured, valid, generation, err
		}
		if mode == backgroundReadCapture {
			if err := waitCaptureRetry(ctx, trace); err != nil {
				return nil, time.Time{}, time.Time{}, 0, err
			}
		}
	}
	return nil, time.Time{}, time.Time{}, 0, errEvidencePreparing
}

// Each attempt releases its own lease before retrying, including panic paths.
func (a *Agent) summarySnapshotAttempt(ctx context.Context, trace *summaryTiming, mode readCaptureMode) (map[string]any, time.Time, time.Time, uint64, bool, error) {
	var err error
	if mode == backgroundReadCapture {
		trace.phase("state_lock_wait")
		err = a.mu.LockBackground(ctx)
	} else {
		err = a.mu.LockContext(ctx, time.Second)
	}
	if err != nil {
		return nil, time.Time{}, time.Time{}, 0, false, err
	}
	root, controller := a.sensorRoot, a.services
	a.mu.Unlock()
	trace.phase("helper_hints")
	hints, err := a.readSummaryHints(ctx, root, controller)
	if err != nil {
		return nil, time.Time{}, time.Time{}, 0, false, err
	}
	trace.phase("vulnerability_groups")
	projection, captured, generation, release, err := a.captureReadProjectionMode(ctx, true, mode, trace)
	trace.mark("group_wait")
	if err != nil {
		return nil, time.Time{}, time.Time{}, 0, false, err
	}
	defer release()
	if projection.sensorRoot != root || !sameSummaryController(projection.services, controller) {
		return nil, time.Time{}, time.Time{}, 0, true, nil
	}
	if trace != nil {
		// Count the same immutable input used by this summary, not newer live
		// state or an inconsistent capture that will be retried.
		trace.events, trace.alerts = len(projection.state.Events), len(projection.state.Alerts)
		trace.inputCountsAvailable = true
	}
	valid := projection.readValidityBoundary(captured)
	view, err := projection.summaryLocked(ctx, hints, trace)
	return view, captured, valid, generation, false, err
}

func (a *Agent) readNow() time.Time {
	if !a.readCapturedAt.IsZero() {
		return a.readCapturedAt
	}
	return time.Now().UTC()
}

func (a *Agent) releaseSummaryGroups() {
	if a.readReleaseGroups == nil {
		return
	}
	a.readReleaseGroups()
	a.readReleaseGroups = nil
	a.readDetachedGroups = nil
	// No subsequent inbox/posture/helper operation consumes raw vulnerability
	// input. Retain only the small response assembled from this capture.
	a.vulnState = vuln.Snapshot{}
}

func (a *Agent) readValidityBoundary(now time.Time) time.Time {
	next := now.Truncate(time.Hour).Add(time.Hour)
	add := func(at time.Time) {
		if at.After(now) && at.Before(next) {
			next = at
		}
	}
	add(a.status.BehaviorLastScan.Add(2 * time.Minute))
	add(a.inventory.CollectedAt.Add(5 * time.Minute))
	for _, values := range []map[string]time.Time{a.state.Blocks, a.state.ManualBlocks} {
		for _, expiry := range values {
			add(expiry)
		}
	}
	for _, policy := range a.state.PortRestrictions {
		add(policy.Expires)
	}
	if a.state.Sensors.Maintenance != nil {
		add(a.state.Sensors.Maintenance.Until)
	}
	for _, alert := range a.state.Alerts {
		add(alert.Time.Add(72 * time.Hour))
	}
	return next
}

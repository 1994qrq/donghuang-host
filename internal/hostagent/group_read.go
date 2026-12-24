package hostagent

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"donghuang/internal/inventory"
	"donghuang/internal/vuln"
)

var errEvidencePreparing = errors.New("版本风险证据正在后台整理，请稍后重试；尚不能据此确认无风险")
var errReadModelsStopped = errors.New("后台只读模型已停止")

type groupInventoryPart struct {
	core                       vuln.GroupInventory
	runtime                    vuln.GroupRuntimeInput
	coreExact, coreBasis       string
	runtimeExact, runtimeBasis string
	assets                     map[string]correlationAssetBind
	installed                  map[string]string
}

type groupVulnerabilityPart struct {
	findings                  []vuln.Finding
	proofs                    []vuln.Coverage
	completed                 time.Time
	findingsBasis, proofBasis string
	proofExact                string
	assets                    map[string]string
}

type groupInput struct {
	inventory               *groupInventoryPart
	vulnerabilities         *groupVulnerabilityPart
	key, coreKey, coreBasis string
	epoch                   string
	inventoryGeneration     uint64
	vulnerabilityGeneration uint64
}

type correlationRisk struct {
	Evidence RiskEvidence
	KEV      bool
}

type groupCoreSlot struct {
	core     *vuln.FindingCore
	key      string
	leases   atomic.Int64
	done     chan struct{}
	retired  atomic.Bool
	onUnused func()
}

type groupReadView struct {
	key, coreKey, coreBasis  string
	runtimeBasis, proofBasis string
	completed, collected     time.Time
	groups                   *vuln.FindingView
	overview                 vulnerabilityOverview
	slot                     *groupCoreSlot
	assets                   map[string]correlationAssetBind
	positive                 map[string][]correlationRisk
}

type groupRuntime struct {
	ctx        context.Context
	cancel     context.CancelFunc
	wake       chan struct{}
	done       chan struct{}
	parentStop func() bool
}
type groupBuildFailure struct {
	err error
	at  time.Time
}
type groupNotification struct{ done chan struct{} }
type groupReadCoordinator struct {
	init       sync.Mutex
	build      sync.Mutex
	closed     atomic.Bool
	dirty      atomic.Bool
	runtime    atomic.Pointer[groupRuntime]
	published  atomic.Pointer[groupReadView]
	changed    atomic.Pointer[groupNotification]
	coreBuilds atomic.Uint64
	viewBuilds atomic.Uint64
	failure    atomic.Pointer[groupBuildFailure]
	// Only the single build gate accesses these slots. Before a third core
	// could be created, every detached reader must release the retired core.
	current, retired *groupCoreSlot
}

func prepareGroupInventory(s inventory.Snapshot) (*groupInventoryPart, error) {
	p := &groupInventoryPart{core: vuln.GroupInventoryInput(s), runtime: vuln.RuntimeGroupInput(s, nil), assets: map[string]correlationAssetBind{}, installed: map[string]string{}}
	var err error
	if p.coreExact, err = readModelExactDigest(p.core); err != nil {
		return nil, err
	}
	if p.coreBasis, err = readModelCanonicalDigest(p.core); err != nil {
		return nil, err
	}
	if p.runtimeExact, err = readModelExactDigest(p.runtime); err != nil {
		return nil, err
	}
	identity := struct {
		Host       string
		Components []vuln.GroupRuntimeComponent
	}{p.runtime.RuntimeHostKey, p.runtime.Components}
	if p.runtimeBasis, err = readModelCanonicalDigest(identity); err != nil {
		return nil, err
	}
	for _, a := range s.Assets {
		p.assets[a.ID] = correlationAssetBind{ID: a.ID, Inventory: inventory.EvidenceHash(a), Protocol: a.Protocol, Namespace: a.Namespace, BindScope: a.BindScope}
	}
	for _, item := range s.Packages {
		p.installed[item.Name] = item.Version
	}
	return p, nil
}

func prepareGroupVulnerabilities(s vuln.Snapshot) (*groupVulnerabilityPart, error) {
	return prepareGroupVulnerabilitiesContext(context.Background(), s)
}

func prepareGroupVulnerabilitiesContext(ctx context.Context, s vuln.Snapshot) (*groupVulnerabilityPart, error) {
	p := &groupVulnerabilityPart{findings: s.Findings, proofs: s.Coverage, completed: s.Completed, assets: s.AssetEvidence}
	var err error
	if p.findingsBasis, err = readModelDigestContext(ctx, s.Findings, true); err != nil {
		return nil, err
	}
	if p.proofBasis, err = readModelDigestContext(ctx, s.Coverage, true); err != nil {
		return nil, err
	}
	if p.proofExact, err = readModelDigestContext(ctx, s.Coverage, false); err != nil {
		return nil, err
	}
	return p, nil
}

func (a *Agent) ReadModelGeneration() uint64 { return a.readGeneration.Load() }

func (a *Agent) ReadModelEpoch() string {
	if epoch := a.readEpoch.Load(); epoch != nil {
		return *epoch
	}
	value, err := randomID()
	if err != nil {
		value = fmt.Sprintf("process-%d-%p", time.Now().UnixNano(), a)
	}
	a.readEpoch.CompareAndSwap(nil, &value)
	return *a.readEpoch.Load()
}

// Caller holds a.mu. All expensive input preparation happened before entry.
func (a *Agent) combineGroupInputsLocked(inv *groupInventoryPart, scan *groupVulnerabilityPart) {
	if inv == nil || scan == nil {
		return
	}
	epoch := a.ReadModelEpoch()
	a.groupInputs = &groupInput{inventory: inv, vulnerabilities: scan, epoch: epoch,
		inventoryGeneration: a.inventoryEvidenceGeneration, vulnerabilityGeneration: a.vulnEvidenceGeneration,
		key:       fmt.Sprintf("%s/%d/%d/%s/%s", epoch, a.inventoryEvidenceGeneration, a.vulnEvidenceGeneration, inv.runtimeExact, scan.proofExact),
		coreKey:   fmt.Sprintf("%s/%d/%s", epoch, a.vulnEvidenceGeneration, inv.coreExact),
		coreBasis: scan.findingsBasis + "/" + inv.coreBasis}
	a.requestGroupReadRefresh()
}

func (a *Agent) touchReadModelLocked() {
	a.readGeneration.Add(1)
	a.publishConfigReadLocked()
	a.requestReadModelRefresh()
}

func (a *Agent) publishInventoryReadLocked(s inventory.Snapshot, part *groupInventoryPart) {
	a.inventory = s
	a.inventoryEvidenceGeneration++
	var scan *groupVulnerabilityPart
	if a.groupInputs != nil {
		scan = a.groupInputs.vulnerabilities
	}
	a.combineGroupInputsLocked(part, scan)
	a.touchReadModelLocked()
}

func (a *Agent) publishVulnerabilityReadLocked(s vuln.Snapshot, part *groupVulnerabilityPart, checkedOnly ...bool) {
	a.vulnState = s
	if len(checkedOnly) > 0 && checkedOnly[0] {
		a.touchReadModelLocked()
		return
	}
	a.vulnEvidenceGeneration++
	var inv *groupInventoryPart
	if a.groupInputs != nil {
		inv = a.groupInputs.inventory
	}
	a.combineGroupInputsLocked(inv, part)
	a.touchReadModelLocked()
}

func (a *Agent) initializeReadInputs(ctx context.Context) error {
	for attempt := 0; attempt < 2; attempt++ {
		if err := waitForBackgroundLock(ctx, a.mu.TryLock); err != nil {
			return err
		}
		if a.groupInputs != nil {
			a.mu.Unlock()
			return nil
		}
		inv, scan := a.inventory, a.vulnState
		inventoryGeneration, vulnerabilityGeneration := a.inventoryEvidenceGeneration, a.vulnEvidenceGeneration
		a.mu.Unlock()
		ip, err := prepareGroupInventory(inv)
		if err != nil {
			return err
		}
		vp, err := prepareGroupVulnerabilities(scan)
		if err != nil {
			return err
		}
		if err = waitForBackgroundLock(ctx, a.mu.TryLock); err != nil {
			return err
		}
		if a.groupInputs != nil {
			a.mu.Unlock()
			return nil
		}
		if a.inventoryEvidenceGeneration != inventoryGeneration || a.vulnEvidenceGeneration != vulnerabilityGeneration {
			a.mu.Unlock()
			continue
		}
		a.inventoryEvidenceGeneration = max(1, a.inventoryEvidenceGeneration)
		a.vulnEvidenceGeneration = max(1, a.vulnEvidenceGeneration)
		a.combineGroupInputsLocked(ip, vp)
		a.touchReadModelLocked()
		a.mu.Unlock()
		return nil
	}
	return errEvidencePreparing
}

func (a *Agent) requestGroupReadRefresh() {
	a.groupReads.dirty.Store(true)
	if runtime := a.groupReads.runtime.Load(); runtime != nil {
		select {
		case runtime.wake <- struct{}{}:
		default:
		}
	}
}

func (a *Agent) StartGroupReadModels(parent context.Context) {
	g := &a.groupReads
	g.init.Lock()
	if g.closed.Load() {
		g.init.Unlock()
		return
	}
	if runtime := g.runtime.Load(); runtime != nil {
		if parent.Done() != nil && runtime.parentStop == nil {
			runtime.parentStop = context.AfterFunc(parent, a.StopGroupReadModels)
		}
		g.init.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	runtime := &groupRuntime{ctx: ctx, cancel: cancel, wake: make(chan struct{}, 1), done: make(chan struct{})}
	if parent.Done() != nil {
		runtime.parentStop = context.AfterFunc(parent, a.StopGroupReadModels)
	}
	g.changed.Store(&groupNotification{done: make(chan struct{})})
	g.runtime.Store(runtime)
	g.init.Unlock()
	a.startCorrelationReadModels(ctx)
	go a.runGroupReader(runtime)
	a.requestGroupReadRefresh()
}

func (a *Agent) StopGroupReadModels() {
	g := &a.groupReads
	g.init.Lock()
	g.closed.Store(true)
	if runtime := g.runtime.Load(); runtime != nil {
		runtime.cancel()
		if runtime.parentStop != nil {
			runtime.parentStop()
		}
	}
	g.init.Unlock()
	a.stopCorrelationReadModels()
}

func (a *Agent) WaitGroupReadModels(ctx context.Context) error {
	if runtime := a.groupReads.runtime.Load(); runtime != nil {
		select {
		case <-runtime.done:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return a.waitCorrelationReadModels(ctx)
}

func (a *Agent) runGroupReader(runtime *groupRuntime) {
	defer close(runtime.done)
	failures := 0
	for {
		select {
		case <-runtime.ctx.Done():
			return
		case <-runtime.wake:
		}
		if !a.groupReads.dirty.Swap(false) {
			continue
		}
		_, err := a.buildGroupSafely(runtime.ctx)
		if runtime.ctx.Err() != nil {
			return
		}
		if err != nil {
			a.groupReads.failure.Store(&groupBuildFailure{err: fmt.Errorf("%w: %v", errEvidencePreparing, err), at: time.Now().UTC()})
			a.notifyGroupReaders()
			failures = min(failures+1, 5)
			delay := min(time.Duration(1<<uint(failures-1))*time.Second, 30*time.Second)
			timer := time.NewTimer(delay)
			select {
			case <-runtime.ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
			a.requestGroupReadRefresh()
		} else {
			failures = 0
			a.groupReads.failure.Store(nil)
		}
		if a.groupReads.dirty.Load() {
			a.requestGroupReadRefresh()
		}
	}
}

func (a *Agent) notifyGroupReaders() {
	if previous := a.groupReads.changed.Swap(&groupNotification{done: make(chan struct{})}); previous != nil {
		close(previous.done)
	}
}

func (a *Agent) buildGroupSafely(ctx context.Context) (view *groupReadView, err error) {
	defer func() {
		if recover() != nil {
			view, err = nil, errors.New("group evidence build failed")
		}
	}()
	return a.buildCurrentGroup(ctx)
}

func (a *Agent) waitCurrentGroups(ctx context.Context) (*groupReadView, error) {
	return a.waitCurrentGroupsMode(ctx, boundedReadCapture, nil)
}

func (a *Agent) waitCurrentGroupsMode(ctx context.Context, mode readCaptureMode, trace *summaryTiming) (*groupReadView, error) {
	a.StartGroupReadModels(context.Background())
	for {
		if a.groupReads.closed.Load() {
			return nil, errReadModelsStopped
		}
		notification := a.groupReads.changed.Load()
		var err error
		if mode == backgroundReadCapture {
			trace.phase("group_lock_wait")
			err = a.mu.LockBackground(ctx)
		} else {
			err = a.mu.LockContext(ctx, time.Second)
		}
		if err != nil {
			return nil, err
		}
		view, state := a.groupViewLocked()
		a.mu.Unlock()
		if state == "current" {
			return view, nil
		}
		if failure := a.groupReads.failure.Load(); failure != nil {
			return nil, failure.err
		}
		a.requestGroupReadRefresh()
		if notification == nil {
			continue
		}
		runtime := a.groupReads.runtime.Load()
		if runtime == nil {
			return nil, errReadModelsStopped
		}
		trace.phase("vulnerability_groups")
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-runtime.done:
			return nil, errReadModelsStopped
		case <-notification.done:
		}
	}
}

// buildCurrentGroup is the only host entrypoint allowed to construct grouping.
// It is shared by the event-driven worker and bounded synchronous Summary.
func (a *Agent) buildCurrentGroup(ctx context.Context) (*groupReadView, error) {
	g := &a.groupReads
	if g.closed.Load() {
		return nil, errReadModelsStopped
	}
	if err := waitForLock(ctx, 2*time.Minute, g.build.TryLock); err != nil {
		return nil, err
	}
	defer g.build.Unlock()
	if err := a.initializeReadInputs(ctx); err != nil {
		return nil, err
	}
	if g.closed.Load() {
		return nil, errReadModelsStopped
	}
	if err := waitForBackgroundLock(ctx, a.mu.TryLock); err != nil {
		return nil, err
	}
	input := a.groupInputs
	a.mu.Unlock()
	if input == nil {
		return nil, errEvidencePreparing
	}
	if g.retired != nil && g.retired.leases.Load() == 0 {
		g.retired = nil
	}
	if current := g.published.Load(); current != nil && current.key == input.key {
		g.failure.Store(nil)
		return current, nil
	}
	slot := g.current
	if slot == nil || slot.key != input.coreKey {
		if retired := g.retired; retired != nil {
			for retired.leases.Load() > 0 {
				select {
				case <-ctx.Done():
					return nil, ctx.Err()
				case <-retired.done:
				}
			}
			g.retired = nil
		}
		core, err := vuln.BuildGroupCore(ctx, input.vulnerabilities.findings, input.inventory.core)
		if err != nil {
			return nil, err
		}
		g.coreBuilds.Add(1)
		slot = &groupCoreSlot{core: core, key: input.coreKey, done: make(chan struct{}, 1), onUnused: a.requestGroupReadRefresh}
	}
	runtime := input.inventory.runtime
	runtime.Coverage = input.vulnerabilities.proofs
	findings, err := vuln.FinalizeGroupCore(ctx, slot.core, runtime)
	if err != nil {
		return nil, err
	}
	g.viewBuilds.Add(1)
	view := &groupReadView{key: input.key, coreKey: input.coreKey, coreBasis: input.coreBasis, runtimeBasis: input.inventory.runtimeBasis,
		proofBasis: input.vulnerabilities.proofBasis, completed: input.vulnerabilities.completed, collected: runtime.CollectedAt,
		groups: findings, slot: slot, assets: make(map[string]correlationAssetBind, len(input.inventory.assets)), positive: map[string][]correlationRisk{}}
	view.overview = prepareVulnerabilityOverview(findings)
	for id, bind := range input.inventory.assets {
		bind.Scan = input.vulnerabilities.assets[id]
		view.assets[id] = bind
	}
	for _, f := range findings.Each {
		if f.Status != "affected" && f.Status != "suspected" && f.ReasonCode != "distro_pending" && f.ReasonCode != "distro_unfixed" {
			continue
		}
		fresh := true
		for _, p := range f.Packages {
			fresh = fresh && input.inventory.installed[p.Name] == p.Installed
		}
		if !fresh {
			continue
		}
		for _, id := range f.DirectAssetIDs {
			bind, ok := view.assets[id]
			if !ok || bind.Protocol != "tcp" || bind.BindScope == "loopback" || bind.Namespace != "host" || bind.Scan == "" || bind.Scan != bind.Inventory || len(view.positive[id]) >= 8 {
				continue
			}
			view.positive[id] = append(view.positive[id], correlationRisk{RiskEvidence{FindingID: f.ID, CVE: vuln.PublicID(f), Component: f.Component, Status: f.Status, Installed: f.Installed, Reason: f.Reason, At: view.completed, Relationship: "same_directly_running_asset"}, f.KEV})
		}
	}
	// Export deltas while the old immutable slot still exists. The queue owns
	// only small copied risk rows, never a view or the raw scan's backing array.
	if previous := g.published.Load(); previous != nil {
		if err := a.queueCorrelationForView(ctx, previous); err != nil {
			return nil, err
		}
	}
	if err := a.queueCorrelationForView(ctx, view); err != nil {
		return nil, err
	}
	if err := waitForBackgroundLock(ctx, a.mu.TryLock); err != nil {
		return nil, err
	}
	if slot != g.current {
		if g.current != nil && g.current.leases.Load() > 0 {
			g.current.retired.Store(true)
			g.retired = g.current
		}
		g.current = slot
	}
	g.failure.Store(nil)
	g.published.Store(view)
	a.touchReadModelLocked()
	if a.groupInputs == nil || a.groupInputs.key != input.key {
		a.requestGroupReadRefresh()
	}
	if a.emergencyWake != nil {
		select {
		case a.emergencyWake <- struct{}{}:
		default:
		}
	}
	a.mu.Unlock()
	a.notifyGroupReaders()
	a.requestCorrelationRefresh()
	return view, nil
}

func (a *Agent) groupViewLocked() (*groupReadView, string) {
	if a.readDetachedGroups != nil {
		return a.readDetachedGroups, "current"
	}
	view := a.groupReads.published.Load()
	if view == nil {
		return nil, "unbuilt"
	}
	if a.groupInputs == nil || view.key != a.groupInputs.key {
		return view, "stale"
	}
	return view, "current"
}

func acquireGroupLease(view *groupReadView) func() {
	if view == nil || view.slot == nil {
		return func() {}
	}
	slot := view.slot
	slot.leases.Add(1)
	var once sync.Once
	return func() {
		once.Do(func() {
			current := slot
			slot = nil // The deferred release closure must not pin the released core.
			if current.leases.Add(-1) == 0 {
				select {
				case current.done <- struct{}{}:
				default:
				}
				if current.retired.Load() && current.onUnused != nil {
					current.onUnused()
				}
			}
		})
	}
}

package hostagent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"reflect"
	"runtime"
	"sync"
	"testing"
	"time"
	"weak"

	"donghuang/internal/inventory"
	"donghuang/internal/vuln"
)

func groupTestAgent(t *testing.T) *Agent {
	t.Helper()
	a, _ := newConfiguredAgent(t)
	now := time.Now().UTC()
	a.inventory = inventory.Snapshot{CollectedAt: now, RuntimeHostKey: "group-host", Status: "ready"}
	a.vulnState = vuln.Snapshot{Completed: now, State: "ready", Findings: []vuln.Finding{{ID: "finding-a", Vulnerability: "CVE-FIXTURE-1", Component: "fixture", Status: "affected", Severity: "high"}}}
	publishTestReadModels(t, a)
	return a
}

func TestGroupCallerCancellationDoesNotCancelSharedWorker(t *testing.T) {
	a, _ := newConfiguredAgent(t)
	a.groupReads.build.Lock()
	a.StartGroupReadModels(context.Background())
	short, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := a.waitCurrentGroups(short); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("caller cancellation: %v", err)
	}
	if runtime := a.groupReads.runtime.Load(); runtime == nil || runtime.ctx.Err() != nil {
		t.Fatal("caller cancelled shared worker")
	}
	a.groupReads.build.Unlock()
	ctx, finish := context.WithTimeout(context.Background(), 2*time.Second)
	defer finish()
	var wait sync.WaitGroup
	errors := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wait.Add(1)
		go func() { defer wait.Done(); _, err := a.waitCurrentGroups(ctx); errors <- err }()
	}
	wait.Wait()
	close(errors)
	for err := range errors {
		if err != nil {
			t.Fatal(err)
		}
	}
	if a.groupReads.coreBuilds.Load() != 1 || a.groupReads.viewBuilds.Load() != 1 {
		t.Fatal("duplicate cold build", a.groupReads.coreBuilds.Load(), a.groupReads.viewBuilds.Load())
	}
}

func TestGroupCollectionClockRefreshUsesCoreButRevalidatesRuntime(t *testing.T) {
	a := groupTestAgent(t)
	beforeCore := a.groupReads.coreBuilds.Load()
	beforeView := a.groupReads.published.Load()
	copy := a.inventory
	copy.CollectedAt = copy.CollectedAt.Add(time.Second)
	part, err := prepareGroupInventory(copy)
	if err != nil {
		t.Fatal(err)
	}
	a.mu.Lock()
	a.publishInventoryReadLocked(copy, part)
	if _, state := a.groupViewLocked(); state != "stale" {
		t.Fatal("collection clock did not stale final view", state)
	}
	a.mu.Unlock()
	view, err := a.buildCurrentGroup(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if view.key == beforeView.key || view.slot != beforeView.slot || a.groupReads.coreBuilds.Load() != beforeCore {
		t.Fatal("runtime refresh rebuilt static core")
	}
	want := vuln.GroupFindings(a.vulnState.Findings, copy, a.vulnState.Coverage)
	w, _ := json.Marshal(want)
	g, _ := json.Marshal(view.groups.Materialize())
	if string(w) != string(g) {
		t.Fatal("final view differs from grouping contract")
	}
}

func TestGroupThirdCoreWaitsForRetiredReaderLease(t *testing.T) {
	a := groupTestAgent(t)
	a.mu.Lock()
	first, _ := a.groupViewLocked()
	oldCore := weak.Make(first.slot.core)
	release := acquireGroupLease(first)
	a.mu.Unlock()
	defer release()
	publish := func(id string) {
		scan := a.vulnState
		scan.Findings = append([]vuln.Finding(nil), scan.Findings...)
		scan.Findings[0].ID = id
		part, err := prepareGroupVulnerabilities(scan)
		if err != nil {
			t.Fatal(err)
		}
		a.mu.Lock()
		a.publishVulnerabilityReadLocked(scan, part)
		a.mu.Unlock()
	}
	publish("finding-b")
	if _, err := a.buildCurrentGroup(context.Background()); err != nil {
		t.Fatal(err)
	}
	if a.groupReads.coreBuilds.Load() != 2 {
		t.Fatal("second generation missing")
	}
	publish("finding-c")
	done := make(chan error, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	go func() { _, err := a.buildCurrentGroup(ctx); done <- err }()
	select {
	case err := <-done:
		t.Fatalf("third core bypassed lease: %v", err)
	case <-time.After(30 * time.Millisecond):
	}
	if a.groupReads.coreBuilds.Load() != 2 {
		t.Fatal("third core allocated while old reader still pinned")
	}
	release()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if a.groupReads.coreBuilds.Load() != 3 {
		t.Fatal("lease release did not resume builder")
	}
	first = nil
	for i := 0; i < 10; i++ {
		runtime.GC()
		if oldCore.Value() == nil {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("released core stayed pinned by retained release function or coordinator")
}

func TestGroupStopIsPermanentAndStopsWaitingWorkers(t *testing.T) {
	a, _ := newConfiguredAgent(t)
	a.mu.Lock()
	a.StartGroupReadModels(context.Background())
	a.StopGroupReadModels()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := a.WaitGroupReadModels(ctx); err != nil {
		a.mu.Unlock()
		t.Fatal(err)
	}
	a.mu.Unlock()
	before := a.groupReads.runtime.Load()
	a.StartGroupReadModels(context.Background())
	if a.groupReads.runtime.Load() != before {
		t.Fatal("stopped worker restarted")
	}
	if _, err := a.waitCurrentGroups(ctx); !errors.Is(err, errReadModelsStopped) {
		t.Fatal(err)
	}
}

func TestReadCaptureUsesOneTimeAndDoesNotBorrowWriterBuffers(t *testing.T) {
	a := groupTestAgent(t)
	a.mu.Lock()
	buffered := a.stateCopyLocked("buffered-cursor")
	buffered.Events = append(buffered.Events, Event{ID: "uncommitted", Time: time.Now()})
	a.pendingState = &buffered
	a.pendingCursor = buffered.Cursor
	a.mu.Unlock()
	projection, captured, generation, release, err := a.captureReadProjection(context.Background(), false)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	if len(projection.state.Events) != len(a.state.Events) || projection.state.Cursor == "buffered-cursor" || projection.readNow() != captured || generation != a.ReadModelGeneration() {
		t.Fatal("read mixed buffered input or capture metadata")
	}
	before, _ := json.Marshal(projection.state)
	a.processMu.Lock()
	a.mu.Lock()
	state := a.stateCopyLocked(a.effectiveCursorLocked())
	state.Events = append(state.Events, Event{ID: "new-durable", Time: time.Now()})
	a.mu.Unlock()
	err = a.commitEvidence(state, time.Now())
	a.processMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	after, _ := json.Marshal(projection.state)
	if !reflect.DeepEqual(before, after) || a.ReadModelGeneration() <= generation {
		t.Fatal("captured roots changed or generation failed to advance")
	}
}

func TestVulnerabilityBindingKeepsOriginalEvidenceAndIgnoresOnlyInventoryMovement(t *testing.T) {
	a := groupTestAgent(t)
	a.vulnState.Findings[0].RuntimeComponentIDs = []string{"legacy-runtime"}
	a.vulnState.Findings[0].RuntimeSubjectKey = ""
	before, _ := json.Marshal(a.vulnState.Findings)
	a.vulnMu.Lock()
	capture, err := a.captureVulnerabilityScan(context.Background())
	a.vulnMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	after, _ := json.Marshal(a.vulnState.Findings)
	if string(before) != string(after) {
		t.Fatal("Bind published private comparison changes")
	}
	if capture.comparison.Findings[0].ReasonCode != "legacy_runtime_contract" || capture.original.Findings[0].Status != "affected" {
		t.Fatal("comparison binding was not isolated")
	}
	inv := a.inventory
	inv.CollectedAt = inv.CollectedAt.Add(time.Second)
	part, err := prepareGroupInventory(inv)
	if err != nil {
		t.Fatal(err)
	}
	a.mu.Lock()
	a.publishInventoryReadLocked(inv, part)
	a.mu.Unlock()
	if a.vulnEvidenceGeneration != capture.generation || a.vulnScanToken != capture.token || vulnerabilityConfigKey(a.config) != capture.key {
		t.Fatal("inventory clock invalidated unrelated scan token")
	}
}

type blockedGroupDetailWriter struct {
	*httptest.ResponseRecorder
	started chan struct{}
	resume  chan struct{}
	once    sync.Once
}

func (w *blockedGroupDetailWriter) Write(data []byte) (int, error) {
	w.once.Do(func() { close(w.started); <-w.resume })
	return w.ResponseRecorder.Write(data)
}

func TestGroupDetailReleasesCoreBeforeSlowHTTPWrite(t *testing.T) {
	for _, fixture := range []struct {
		id     string
		status int
	}{{"finding-a", 200}, {"missing-finding", 404}} {
		t.Run(fixture.id, func(t *testing.T) {
			a := groupTestAgent(t)
			writer := &blockedGroupDetailWriter{ResponseRecorder: httptest.NewRecorder(), started: make(chan struct{}), resume: make(chan struct{})}
			done := make(chan struct{})
			go func() {
				defer close(done)
				a.serveVulnerabilities(writer, httptest.NewRequest("GET", "/api/v1/vulnerabilities/"+fixture.id, nil), "vulnerabilities/"+fixture.id)
			}()
			select {
			case <-writer.started:
			case <-time.After(time.Second):
				close(writer.resume)
				t.Fatal("detail did not reach writer")
			}
			leased := a.groupReads.published.Load().slot.leases.Load()
			close(writer.resume)
			<-done
			if leased != 0 || writer.Code != fixture.status {
				t.Fatal("slow client pinned complete group core", leased, writer.Code)
			}
		})
	}
}

func TestGroupCompletedCoreSurvivesLongPublicationLockContention(t *testing.T) {
	a := groupTestAgent(t)
	scan := a.vulnState
	scan.Findings = append([]vuln.Finding(nil), scan.Findings...)
	scan.Findings[0].ID = "second-risk"
	part, err := prepareGroupVulnerabilities(scan)
	if err != nil {
		t.Fatal(err)
	}
	a.mu.Lock()
	a.publishVulnerabilityReadLocked(scan, part)
	a.mu.Unlock()
	before := a.groupReads.coreBuilds.Load()
	// Hold the small delta coordinator so the builder has completed its core
	// before we introduce the publication-lock delay.
	a.correlationReads.mu.Lock()
	correlationLocked, mainLocked := true, false
	defer func() {
		if correlationLocked {
			a.correlationReads.mu.Unlock()
		}
		if mainLocked {
			a.mu.Unlock()
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := a.buildCurrentGroup(ctx); done <- err }()
	for end := time.Now().Add(2 * time.Second); a.groupReads.coreBuilds.Load() == before && time.Now().Before(end); {
		time.Sleep(time.Millisecond)
	}
	if a.groupReads.coreBuilds.Load() != before+1 {
		t.Fatal("new core did not finish")
	}
	a.mu.Lock()
	mainLocked = true
	a.correlationReads.mu.Unlock()
	correlationLocked = false
	select {
	case err := <-done:
		t.Fatalf("finished core was discarded under publication contention: %v", err)
	case <-time.After(1200 * time.Millisecond):
	}
	a.groupReads.failure.Store(&groupBuildFailure{err: errEvidencePreparing, at: time.Now()})
	a.mu.Unlock()
	mainLocked = false
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if a.groupReads.coreBuilds.Load() != before+1 || a.groupReads.failure.Load() != nil {
		t.Fatal("publication rebuilt the completed core or retained old failure")
	}
	view := a.groupReads.published.Load()
	if _, ok := view.groups.ByID("second-risk"); !ok {
		t.Fatal("completed core was not published")
	}
}

func TestBackgroundPublicationLockRemainsCancellable(t *testing.T) {
	var lock sync.Mutex
	lock.Lock()
	defer lock.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := waitForBackgroundLock(ctx, lock.TryLock); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("background lock ignored lifecycle cancellation", err)
	}
}

func TestLazyGroupInitializationIgnoresUnrelatedReadGenerations(t *testing.T) {
	a, _ := newConfiguredAgent(t)
	a.groupInputs = nil
	a.inventoryEvidenceGeneration, a.vulnEvidenceGeneration = 7, 11
	for i := 0; i < 2000; i++ {
		a.inventory.Packages = append(a.inventory.Packages, inventory.Package{Name: "fixture-package", Version: "1.0", Source: "fixture-package (1.0)"})
	}
	// This exercises the lazy/bare-agent path. Unrelated status/event updates
	// must not invalidate its separately captured asset and vulnerability roots.
	stop, stopped, started := make(chan struct{}), make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		a.readGeneration.Add(1)
		close(started)
		for {
			select {
			case <-stop:
				return
			default:
				a.readGeneration.Add(1)
				runtime.Gosched()
			}
		}
	}()
	<-started
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	err := a.initializeReadInputs(ctx)
	close(stop)
	<-stopped
	if err != nil || a.groupInputs == nil {
		t.Fatal("unrelated events prevented group input initialization", err)
	}
	if a.inventoryEvidenceGeneration != 7 || a.vulnEvidenceGeneration != 11 {
		t.Fatal("initialization regressed evidence generations")
	}
}

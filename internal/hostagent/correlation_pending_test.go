package hostagent

import (
	"bufio"
	"context"
	"donghuang/internal/storage"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"donghuang/internal/inventory"
	"donghuang/internal/vuln"
)

func pendingTestAgent(t *testing.T) *Agent {
	t.Helper()
	a, _ := newConfiguredAgent(t)
	now := time.Now().UTC()
	pkg := inventory.Package{Name: "nginx", Version: "1.0", Source: "nginx (1.0)"}
	asset := inventory.Asset{ID: "fixture-web", Protocol: "tcp", Port: 8080, Namespace: "host", BindScope: "all_interfaces", Packages: []inventory.Package{pkg}}
	a.inventory = inventory.Snapshot{Status: "ready", CollectedAt: now, RuntimeHostKey: "fixture-host", Assets: []inventory.Asset{asset}, Packages: []inventory.Package{pkg}}
	a.vulnState = vuln.Snapshot{Version: 1, State: "ready", Completed: now, AssetEvidence: map[string]string{asset.ID: inventory.EvidenceHash(asset)}, Findings: []vuln.Finding{{ID: "fixture-risk", Vulnerability: "CVE-FIXTURE", Component: "nginx", Path: "ubuntu", Ecosystem: "ubuntu", Installed: "1.0", Status: "affected", Severity: "high", AssetIDs: []string{asset.ID}}}}
	publishTestReadModels(t, a)
	return a
}

func makePendingObservation(t *testing.T, a *Agent, id string) (State, Alert) {
	t.Helper()
	a.groupReads.published.Store(nil)
	a.mu.Lock()
	state := a.stateCopyLocked(a.effectiveCursorLocked())
	event := Event{ID: id, Kind: "web_probe", Time: time.Now().UTC(), Source: "198.51.100.44", AssetIDs: []string{"fixture-web"}}
	a.addObservationLocked(&state, event, "medium")
	a.mu.Unlock()
	if len(state.Alerts) == 0 {
		t.Fatal("base alert missing")
	}
	alert := state.Alerts[len(state.Alerts)-1]
	if alert.CorrelationState != "pending" || alert.CorrelationBasis == nil {
		t.Fatal("group not-ready silently lost correlation")
	}
	return state, alert
}

func savePendingState(t *testing.T, a *Agent, state State) {
	t.Helper()
	a.processMu.Lock()
	err := a.commitEvidence(state, time.Now().UTC())
	a.processMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
}

func currentTestAlert(t *testing.T, a *Agent, id string) Alert {
	t.Helper()
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, alert := range a.state.Alerts {
		if alert.ID == id {
			return alert
		}
	}
	t.Fatal("retained alert missing")
	return Alert{}
}

func TestCorrelationPendingKeepsBufferedEventsAndCommitsIdempotently(t *testing.T) {
	a := pendingTestAgent(t)
	state, alert := makePendingObservation(t, a, "pending-one")
	savePendingState(t, a, state)
	view, err := a.buildCurrentGroup(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	a.mu.Lock()
	buffered := a.stateCopyLocked("new-buffered-cursor")
	buffered.Events = append(buffered.Events, Event{ID: "buffered-event", Time: time.Now(), Kind: "network_probe"})
	a.pendingState, a.pendingCursor = &buffered, buffered.Cursor
	a.mu.Unlock()
	if err := a.queueCorrelationForView(context.Background(), view); err != nil {
		t.Fatal(err)
	}
	if err := a.commitCorrelationBatch(context.Background(), time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	got := currentTestAlert(t, a, alert.ID)
	if got.CorrelationState != "at_event" || got.Severity != "high" || len(got.RiskEvidence) != 1 || got.RiskEvidence[0].BasisDigest == "" {
		t.Fatal("missing positive binding", got.CorrelationState)
	}
	a.mu.Lock()
	retained := false
	for _, event := range a.state.Events {
		retained = retained || event.ID == "buffered-event"
	}
	if !retained || a.state.Cursor != "new-buffered-cursor" || a.pendingState != nil {
		t.Fatal("pending submission discarded buffered evidence/cursor")
	}
	before, _ := json.Marshal(a.state)
	a.mu.Unlock()
	if err := a.queueCorrelationForView(context.Background(), view); err != nil {
		t.Fatal(err)
	}
	if err := a.commitCorrelationBatch(context.Background(), time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	a.mu.Lock()
	after, _ := json.Marshal(a.state)
	a.mu.Unlock()
	if string(before) != string(after) {
		t.Fatal("duplicate evaluation changed committed state")
	}
}

func TestCorrelationGroupReadyBeforeAlertPublicationStillWakes(t *testing.T) {
	a := pendingTestAgent(t)
	state, alert := makePendingObservation(t, a, "late-publication")
	// The completed view cannot see the still-private State transaction.
	if _, err := a.buildCurrentGroup(context.Background()); err != nil {
		t.Fatal(err)
	}
	a.StartGroupReadModels(context.Background())
	savePendingState(t, a, state)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if got := currentTestAlert(t, a, alert.ID); got.CorrelationState == "at_event" {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("State publication failed to wake pending evaluator after group-ready")
}

func TestCorrelationRestartUsesStableFactsNotProcessGeneration(t *testing.T) {
	a := pendingTestAgent(t)
	a.mu.Lock()
	a.readGeneration.Add(40)
	a.mu.Unlock()
	state, alert := makePendingObservation(t, a, "restart-pending")
	if err := a.saveInventory(a.inventory); err != nil {
		t.Fatal(err)
	}
	if err := a.vulnEngine.Save(a.vulnState); err != nil {
		t.Fatal(err)
	}
	savePendingState(t, a, state)
	oldEpoch := a.ReadModelEpoch()
	b, err := NewWithConfig(a.config, filepath.Dir(a.path), false, a.configPath)
	if err != nil {
		t.Fatal(err)
	}
	cleanupTestReadModels(t, b)
	if b.ReadModelEpoch() == oldEpoch || b.ReadModelGeneration() == alert.CorrelationBasis.OriginGeneration {
		t.Fatal("fixture did not exercise a new process epoch/generation")
	}
	if _, err := b.buildCurrentGroup(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := b.commitCorrelationBatch(context.Background(), time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if got := currentTestAlert(t, b, alert.ID); got.CorrelationState != "at_event" || len(got.RiskEvidence) != 1 {
		t.Fatal("restart treated in-memory generation as evidence identity", got.CorrelationState)
	}
}

func TestCorrelationPendingTerminalStatesDoNotClaimSafety(t *testing.T) {
	for _, scenario := range []string{"facts_changed", "event_stale", "no_positive", "deadline", "missing_event", "no_scan"} {
		t.Run(scenario, func(t *testing.T) {
			a := pendingTestAgent(t)
			state, alert := makePendingObservation(t, a, "terminal-"+scenario)
			expected := ""
			switch scenario {
			case "event_stale":
				state.Alerts[0].CorrelationBasis.AssetFresh = false
				expected = "current_recheck"
			case "deadline":
				state.Alerts[0].CorrelationDeadline = time.Now().Add(-time.Second)
				expected = "unresolved_timeout"
			case "missing_event":
				state.Events = nil
				expected = "incomplete"
			case "facts_changed":
				inv := a.inventory
				inv.RuntimeHostKey = "different-host"
				part, err := prepareGroupInventory(inv)
				if err != nil {
					t.Fatal(err)
				}
				a.mu.Lock()
				a.publishInventoryReadLocked(inv, part)
				a.mu.Unlock()
				expected = "unresolved_evidence_changed"
			case "no_positive":
				// Same basis, but no binding to an externally listening direct asset.
				state.Alerts[0].CorrelationBasis.Assets = nil
				expected = "completed_no_positive_match"
			case "no_scan":
				scan := a.vulnState
				scan.Completed = time.Time{}
				part, err := prepareGroupVulnerabilities(scan)
				if err != nil {
					t.Fatal(err)
				}
				a.mu.Lock()
				a.publishVulnerabilityReadLocked(scan, part)
				a.mu.Unlock()
				state.Alerts[0].CorrelationBasis.Completed = time.Time{}
				expected = "unresolved_no_scan"
			}
			savePendingState(t, a, state)
			if _, err := a.buildCurrentGroup(context.Background()); err != nil {
				t.Fatal(err)
			}
			if err := a.commitCorrelationBatch(context.Background(), time.Now().UTC()); err != nil {
				t.Fatal(err)
			}
			got := currentTestAlert(t, a, alert.ID)
			if got.CorrelationState != expected || got.CorrelationDetail == "" || a.state.Reviews[got.ID].Status != "" {
				t.Fatal("wrong terminal state or silent review closure", got.CorrelationState, expected)
			}
			if scenario == "missing_event" && a.state.CorrelationLoss.Count != 1 {
				t.Fatal("retention loss not visible")
			}
		})
	}
}

func TestCorrelationDeadlineDoesNotNeedAnySuccessfulGroupBuild(t *testing.T) {
	a := pendingTestAgent(t)
	state, alert := makePendingObservation(t, a, "failed-worker")
	state.Alerts[0].CorrelationDeadline = time.Now().Add(-time.Second)
	savePendingState(t, a, state)
	a.startCorrelationReadModels(context.Background())
	for end := time.Now().Add(time.Second); time.Now().Before(end); {
		if currentTestAlert(t, a, alert.ID).CorrelationState == "unresolved_timeout" {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("deadline depended on group completion")
}

func TestCorrelationLateDeltaCannotOverwriteAdministratorReview(t *testing.T) {
	a := pendingTestAgent(t)
	state, alert := makePendingObservation(t, a, "review-race")
	savePendingState(t, a, state)
	if _, err := a.buildCurrentGroup(context.Background()); err != nil {
		t.Fatal(err)
	}
	a.mu.Lock()
	changed := a.stateCopyLocked(a.effectiveCursorLocked())
	a.mu.Unlock()
	changed.Reviews[alert.ID] = AlertReview{Status: "resolved", Reason: "administrator checked", Time: time.Now()}
	savePendingState(t, a, changed)
	if err := a.commitCorrelationBatch(context.Background(), time.Now()); err != nil {
		t.Fatal(err)
	}
	got := currentTestAlert(t, a, alert.ID)
	if got.CorrelationState != "pending" || a.state.Reviews[alert.ID].Status != "resolved" {
		t.Fatal("late delta crossed review CAS")
	}
}

func TestCorrelationRiskUpgradeEscapesSystemSuppressionWithoutRewritingIt(t *testing.T) {
	a := pendingTestAgent(t)
	state, alert := makePendingObservation(t, a, "suppressed-pending")
	state.Reviews[alert.ID] = AlertReview{Status: "suppressed", Reason: "same-kind rule", Time: time.Now()}
	savePendingState(t, a, state)
	if _, err := a.buildCurrentGroup(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := a.commitCorrelationBatch(context.Background(), time.Now()); err != nil {
		t.Fatal(err)
	}
	if a.state.Reviews[alert.ID].Status != "suppressed" {
		t.Fatal("historical suppression overwritten")
	}
	upgrades := 0
	for _, candidate := range a.state.Alerts {
		if candidate.ID != alert.ID && len(candidate.RiskEvidence) > 0 && openReview(&a.state, candidate.ID) {
			upgrades++
		}
	}
	if upgrades != 1 {
		t.Fatal("late version risk hidden by suppression", upgrades)
	}
}

func TestCorrelationMissingEvidenceDoesNotInventSuppressionRiskUpgrade(t *testing.T) {
	a := pendingTestAgent(t)
	state, alert := makePendingObservation(t, a, "suppressed-missing-evidence")
	state.Reviews[alert.ID] = AlertReview{Status: "suppressed", Reason: "same-kind rule", Time: time.Now()}
	state.Events = nil
	savePendingState(t, a, state)
	if _, err := a.buildCurrentGroup(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := a.commitCorrelationBatch(context.Background(), time.Now()); err != nil {
		t.Fatal(err)
	}
	got := currentTestAlert(t, a, alert.ID)
	if got.CorrelationState != "incomplete" || len(got.RiskEvidence) != 0 || a.state.CorrelationLoss.Count != 1 {
		t.Fatal("missing evidence did not preserve an explicit incomplete result")
	}
	if len(a.state.Alerts) != 1 || a.state.Reviews[alert.ID].Status != "suppressed" {
		t.Fatal("unapplied risk delta invented a new risk escalation")
	}
}

func TestCorrelationStaleViewWaitsForNewEventBasis(t *testing.T) {
	a := pendingTestAgent(t)
	oldView := a.groupReads.published.Load()
	scan := a.vulnState
	scan.Completed = scan.Completed.Add(time.Second)
	part, err := prepareGroupVulnerabilities(scan)
	if err != nil {
		t.Fatal(err)
	}
	a.mu.Lock()
	a.publishVulnerabilityReadLocked(scan, part)
	state := a.stateCopyLocked(a.effectiveCursorLocked())
	event := Event{ID: "new-basis-event", Kind: "web_probe", Time: time.Now().UTC(), Source: "198.51.100.44", AssetIDs: []string{"fixture-web"}}
	a.addObservationLocked(&state, event, "medium")
	a.mu.Unlock()
	if len(state.Alerts) != 1 || state.Alerts[0].CorrelationState != "pending" {
		t.Fatal("new basis was not pending")
	}
	savePendingState(t, a, state)
	id := state.Alerts[0].ID
	if err := a.queueCorrelationForView(context.Background(), oldView); err != nil {
		t.Fatal(err)
	}
	if err := a.commitCorrelationBatch(context.Background(), time.Now()); err != nil {
		t.Fatal(err)
	}
	if got := currentTestAlert(t, a, id); got.CorrelationState != "pending" {
		t.Fatal("old published view prematurely ended new-basis wait", got.CorrelationState)
	}
	if _, err := a.buildCurrentGroup(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := a.commitCorrelationBatch(context.Background(), time.Now()); err != nil {
		t.Fatal(err)
	}
	if got := currentTestAlert(t, a, id); got.CorrelationState != "at_event" || len(got.RiskEvidence) != 1 {
		t.Fatal("matching new view failed to finish pending correlation", got.CorrelationState)
	}
}

func TestCorrelationHistoricalViewCannotSupplyCurrentRecheck(t *testing.T) {
	for _, freshAtEvent := range []bool{false, true} {
		t.Run(fmt.Sprint("fresh_at_event=", freshAtEvent), func(t *testing.T) {
			a := pendingTestAgent(t)
			oldView := a.groupReads.published.Load()
			state, alert := makePendingObservation(t, a, "historical-recheck")
			state.Alerts[0].CorrelationBasis.AssetFresh = freshAtEvent
			alert = state.Alerts[0]
			// The previous view still matches the event's canonical basis, but a
			// later scan has replaced the current evidence. Its historical positive
			// rows may prove at-event risk, never a current-only recheck.
			scan := a.vulnState
			scan.Findings = append([]vuln.Finding(nil), scan.Findings...)
			scan.Findings[0].Status = "not_affected"
			scan.Completed = scan.Completed.Add(time.Second)
			part, err := prepareGroupVulnerabilities(scan)
			if err != nil {
				t.Fatal(err)
			}
			a.mu.Lock()
			a.publishVulnerabilityReadLocked(scan, part)
			a.groupReads.published.Store(oldView)
			a.mu.Unlock()
			savePendingState(t, a, state)
			before := decideCorrelation(oldView, alert, time.Now().UTC())
			if len(before.rows) != 1 || !freshAtEvent && before.state != "current_recheck" || freshAtEvent && before.state != "at_event" {
				t.Fatal("fixture did not exercise comparable historical positive rows", before.state)
			}
			if err := a.queueCorrelationForView(context.Background(), oldView); err != nil {
				t.Fatal(err)
			}
			if !freshAtEvent {
				a.correlationReads.mu.Lock()
				queued := len(a.correlationReads.deltas)
				a.correlationReads.mu.Unlock()
				if queued != 0 {
					t.Fatal("noncurrent view queued a current-only recheck")
				}
			}
			if _, err := a.buildCurrentGroup(context.Background()); err != nil {
				t.Fatal(err)
			}
			if err := a.commitCorrelationBatch(context.Background(), time.Now().UTC()); err != nil {
				t.Fatal(err)
			}
			got := currentTestAlert(t, a, alert.ID)
			if freshAtEvent {
				if got.CorrelationState != "at_event" || len(got.RiskEvidence) != 1 {
					t.Fatal("valid historical at-event evidence was discarded", got.CorrelationState)
				}
			} else if got.CorrelationState != "unresolved_evidence_changed" || len(got.RiskEvidence) != 0 {
				t.Fatal("historical current-recheck rows overrode changed current evidence", got.CorrelationState)
			}
		})
	}
}

func TestCorrelationCurrentRecheckRevalidatesInputAtCommit(t *testing.T) {
	for _, newViewReady := range []bool{false, true} {
		for _, freshAtEvent := range []bool{false, true} {
			t.Run(fmt.Sprintf("new_view_ready=%t/fresh_at_event=%t", newViewReady, freshAtEvent), func(t *testing.T) {
				a := pendingTestAgent(t)
				state, alert := makePendingObservation(t, a, "commit-recheck")
				state.Alerts[0].CorrelationBasis.AssetFresh = freshAtEvent
				savePendingState(t, a, state)
				if _, err := a.buildCurrentGroup(context.Background()); err != nil {
					t.Fatal(err)
				}
				a.correlationReads.mu.Lock()
				queued := a.correlationReads.deltas[alert.ID]
				a.correlationReads.mu.Unlock()
				if len(queued.rows) != 1 || !freshAtEvent && queued.state != "current_recheck" || freshAtEvent && queued.state != "at_event" {
					t.Fatal("fixture did not queue a positive delta while its view was current", queued.state)
				}
				// Only the evidence input changes; the alert/review exact digest
				// remains unchanged, so the existing record CAS cannot detect this.
				scan := a.vulnState
				scan.Findings = append([]vuln.Finding(nil), scan.Findings...)
				scan.Findings[0].Status = "not_affected"
				scan.Completed = scan.Completed.Add(time.Second)
				part, err := prepareGroupVulnerabilities(scan)
				if err != nil {
					t.Fatal(err)
				}
				a.mu.Lock()
				a.publishVulnerabilityReadLocked(scan, part)
				a.mu.Unlock()
				if newViewReady {
					if _, err := a.buildCurrentGroup(context.Background()); err != nil {
						t.Fatal(err)
					}
				}
				if err := a.commitCorrelationBatch(context.Background(), time.Now().UTC()); err != nil {
					t.Fatal(err)
				}
				got := currentTestAlert(t, a, alert.ID)
				if freshAtEvent {
					if got.CorrelationState != "at_event" || len(got.RiskEvidence) != 1 {
						t.Fatal("commit-time input movement discarded valid historical at-event evidence", got.CorrelationState)
					}
					return
				}
				if got.CorrelationState != "pending" || len(got.RiskEvidence) != 0 {
					t.Fatal("stale queued current-recheck was committed", got.CorrelationState)
				}
				if newViewReady {
					// A lower-ranked current delta may have been suppressed by the old
					// queued row. Invalidation must allow this same view/state to retry.
					if err := a.queueCorrelationForView(context.Background(), a.groupReads.published.Load()); err != nil {
						t.Fatal(err)
					}
				} else if _, err := a.buildCurrentGroup(context.Background()); err != nil {
					t.Fatal(err)
				}
				if err := a.commitCorrelationBatch(context.Background(), time.Now().UTC()); err != nil {
					t.Fatal(err)
				}
				got = currentTestAlert(t, a, alert.ID)
				if got.CorrelationState != "unresolved_evidence_changed" || len(got.RiskEvidence) != 0 {
					t.Fatal("current evidence failed to resume after stale delta was discarded", got.CorrelationState)
				}
			})
		}
	}
}

func TestCorrelationReorderedCapturesKeepNewestRecordAndHistoricalProof(t *testing.T) {
	c := &correlationCoordinator{}
	newer := correlationDelta{id: "changed-review", expected: "new-record", basis: "basis", state: "unresolved_evidence_changed"}
	newAlert := correlationDelta{id: "new-alert", expected: "new-alert-record", basis: "basis", state: "at_event"}
	if !c.beginEvaluation("new-view", 2, true) {
		t.Fatal("new state was not evaluated")
	}
	c.mergeDeltas(2, []correlationDelta{newer, newAlert}, map[string]bool{"changed-review": true, "new-alert": true})
	if !c.beginEvaluation("historical-view", 1, false) || c.lastState != 2 || c.lastView != "new-view" {
		t.Fatal("old capture regressed the watermark or discarded historical view")
	}
	old := correlationDelta{id: newer.id, expected: "old-record", basis: "basis", state: "at_event"}
	c.mergeDeltas(1, []correlationDelta{old}, map[string]bool{old.id: true})
	if c.deltas[newer.id].expected != newer.expected || c.deltas[newAlert.id].expected != newAlert.expected {
		t.Fatal("old capture overwrote changed record or pruned newly arrived alert")
	}
	// Reordered old-view work is still useful when the immutable alert/review is
	// exactly the same: its original event basis may carry stronger evidence.
	proof := newer
	proof.state = "at_event"
	c.mergeDeltas(1, []correlationDelta{proof}, map[string]bool{proof.id: true})
	if got := c.deltas[proof.id]; got.state != "at_event" || got.stateGeneration != 2 {
		t.Fatal("comparable historical proof was lost or weakened its state watermark")
	}
	c.mergeDeltas(1, []correlationDelta{old}, map[string]bool{old.id: true})
	if c.deltas[proof.id].expected != newer.expected {
		t.Fatal("historical proof forgot newer record protection")
	}
}

func TestCorrelationWebSecurityAlertIsDurableBeforeEvaluation(t *testing.T) {
	a, root, name, now := checkpointWebAgent(t)
	cleanupTestReadModels(t, a)
	pkg := inventory.Package{Name: "nginx", Version: "1.0", Source: "nginx (1.0)"}
	a.inventory.Assets[0].Packages = []inventory.Package{pkg}
	a.inventory.Packages = []inventory.Package{pkg}
	a.vulnState = vuln.Snapshot{Version: 1, State: "ready", Completed: now, AssetEvidence: map[string]string{"web": inventory.EvidenceHash(a.inventory.Assets[0])}, Findings: []vuln.Finding{{ID: "web-risk", Vulnerability: "CVE-FIXTURE", Component: "nginx", Path: "ubuntu", Ecosystem: "ubuntu", Installed: "1.0", Status: "affected", Severity: "high", AssetIDs: []string{"web"}}}}
	publishTestReadModels(t, a)
	a.groupReads.published.Store(nil)
	appendCheckpointLog(t, name, checkpointAccess(now.Add(time.Second), "/health", 200))
	a.readWebLogsAt(context.Background(), root, now.Add(time.Second))
	if a.pendingState == nil || len(a.state.Alerts) != 0 {
		t.Fatal("fixture did not exercise buffered ordinary traffic")
	}
	appendCheckpointLog(t, name, checkpointAccess(now.Add(2*time.Second), "/../../etc/passwd", 404))
	a.readWebLogsAt(context.Background(), root, now.Add(2*time.Second))
	if a.pendingState != nil || len(a.state.Alerts) != 1 || a.state.Alerts[0].CorrelationState != "pending" {
		t.Fatal("security alert remained buffered instead of publishing durable pending state")
	}
	data, err := storage.ReadStateJSON(a.path, maxHostStateBytes)
	if err != nil {
		t.Fatal(err)
	}
	var disk State
	if err := json.Unmarshal(data, &disk); err != nil {
		t.Fatal(err)
	}
	if len(disk.Alerts) != 1 || disk.Alerts[0].CorrelationState != "pending" || checkpointRequests(disk) != 2 {
		t.Fatal("alert publication lost buffered traffic or preceded disk evidence")
	}
	if _, err := a.buildCurrentGroup(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := a.commitCorrelationBatch(context.Background(), time.Now()); err != nil {
		t.Fatal(err)
	}
	if got := currentTestAlert(t, a, disk.Alerts[0].ID); got.CorrelationState != "at_event" {
		t.Fatal("durable security observation did not receive correlation", got.CorrelationState)
	}
}

func TestCorrelationMergeKeepsBasisAndFirstDeadline(t *testing.T) {
	a := pendingTestAgent(t)
	state, first := makePendingObservation(t, a, "merge-first")
	second := first
	second.ID, second.Time = "merge-second", first.Time.Add(time.Minute)
	second.Evidence = []string{"merge-second-event"}
	basis := *first.CorrelationBasis
	basis.EventTime, basis.QueuedAt = second.Time, second.Time
	second.CorrelationBasis, second.CorrelationDeadline = &basis, second.Time.Add(correlationPendingLimit)
	mergeObservationAlert(&state, second)
	if len(state.Alerts) != 1 || state.Alerts[0].CorrelationDeadline != first.CorrelationDeadline || !reflect.DeepEqual(state.Alerts[0].CorrelationBasis, first.CorrelationBasis) {
		t.Fatal("merge changed original basis/deadline")
	}
	third := second
	changed := basis
	changed.CoreDigest += "-changed"
	third.CorrelationBasis, third.ID = &changed, "merge-third"
	mergeObservationAlert(&state, third)
	if len(state.Alerts) != 2 {
		t.Fatal("different basis was merged into pending")
	}
	third.ID, third.CorrelationState = "merge-complete", "at_event"
	mergeObservationAlert(&state, third)
	if len(state.Alerts) != 3 {
		t.Fatal("different correlation state was merged")
	}
}

func TestCorrelationRetentionLossRemainsVisibleAndBounded(t *testing.T) {
	now := time.Now().UTC()
	state := State{Reviews: map[string]AlertReview{}}
	for i := 0; i < 84; i++ {
		alert := Alert{ID: fmt.Sprintf("pending-%d", i), CorrelationState: "pending", CorrelationBasis: &CorrelationBasis{EventID: fmt.Sprintf("event-%d-0", i)}}
		for j := 0; j < 120; j++ {
			id := fmt.Sprintf("event-%d-%d", i, j)
			state.Events = append(state.Events, Event{ID: id, Time: now, Kind: "web_probe"})
			alert.Evidence = append(alert.Evidence, id)
		}
		state.Alerts = append(state.Alerts, alert)
	}
	trimEvents(&state)
	if len(state.Events) > maxHostEvents || state.CorrelationLoss.Count == 0 || len(state.CorrelationLoss.Examples) > 5 {
		t.Fatal("hard retention loss invisible or unbounded")
	}
	count := state.CorrelationLoss.Count
	trimEvents(&state)
	if state.CorrelationLoss.Count != count {
		t.Fatal("same incomplete alert counted twice")
	}
}

func TestCorrelationFailedPersistenceCannotPublishCompleted(t *testing.T) {
	a := pendingTestAgent(t)
	state, alert := makePendingObservation(t, a, "disk-failure")
	savePendingState(t, a, state)
	if _, err := a.buildCurrentGroup(context.Background()); err != nil {
		t.Fatal(err)
	}
	original := a.path
	a.path = filepath.Join(t.TempDir(), "directory-not-a-file")
	if err := os.Mkdir(a.path, 0700); err != nil {
		t.Fatal(err)
	}
	err := a.commitCorrelationBatch(context.Background(), time.Now())
	a.path = original
	if err == nil || currentTestAlert(t, a, alert.ID).CorrelationState != "pending" || a.status.StorageOK {
		t.Fatal("failed persistence published correlation success")
	}
}

func TestCorrelationOnlyCompletionInvalidatesAuthenticatedSSE(t *testing.T) {
	a := pendingTestAgent(t)
	state, alert := makePendingObservation(t, a, "sse-pending")
	savePendingState(t, a, state)
	if _, err := a.buildCurrentGroup(context.Background()); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(nil)
	token := strings.Repeat("synthetic-sse-token-", 3)
	server.Config.Handler = Handler(a, token, server.Listener.Addr().String(), nil)
	server.Start()
	defer server.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	request, _ := http.NewRequestWithContext(ctx, http.MethodGet, server.URL+"/api/v1/stream", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response, err := server.Client().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	reader := bufio.NewScanner(response.Body)
	readChange := func() {
		t.Helper()
		for reader.Scan() {
			if reader.Text() == "event: change" {
				return
			}
		}
		t.Fatalf("SSE did not expose update: %v", reader.Err())
	}
	readChange()
	a.mu.Lock()
	sequence, revision, assets, records := a.state.EventSequence, a.revision, a.assetRevision, a.status.Records
	a.mu.Unlock()
	if err := a.commitCorrelationBatch(context.Background(), time.Now()); err != nil {
		t.Fatal(err)
	}
	if currentTestAlert(t, a, alert.ID).CorrelationState != "at_event" {
		t.Fatal("correlation did not complete")
	}
	a.mu.Lock()
	unchanged := sequence == a.state.EventSequence && revision == a.revision && assets == a.assetRevision && records == a.status.Records
	a.mu.Unlock()
	if !unchanged {
		t.Fatal("fixture did not isolate read-model generation from legacy SSE fields")
	}
	readChange()
	if view := a.attention.Load(); view == nil || view.Counts.Pending != 0 || view.Counts.Open != 1 {
		t.Fatal("SSE completion not paired with current attention")
	}
}

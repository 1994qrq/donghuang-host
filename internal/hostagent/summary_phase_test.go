package hostagent

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"testing"
	"time"

	"donghuang/internal/inventory"
	"donghuang/internal/vuln"
)

func TestSummaryBusyReportsOnlyItsCurrentWorkerPhase(t *testing.T) {
	a := &Agent{}
	since := time.Now().Add(-time.Second).UnixNano()
	a.summaryReads.since.Store(since)
	trace := newSummaryTiming()
	trace.gate = &a.summaryReads
	trace.phase("vulnerability_groups")
	w := httptest.NewRecorder()
	a.summaryBusy(w, "busy")
	var body map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if w.Code != 503 || body["phase"] != "vulnerability_groups" || body["phase_since"] == "" || body["busy"] != true {
		t.Fatal(w.Code, body)
	}
	// A reply racing a completed/next worker must not pair another generation's
	// phase with the old worker timestamp.
	a.summaryReads.since.Store(since + 1)
	w = httptest.NewRecorder()
	a.summaryBusy(w, "busy")
	body = nil
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if _, exists := body["phase"]; exists {
		t.Fatal("mixed worker generation", body)
	}
}

func TestSummaryVulnerabilityDiagnosticsPreserveCountsAndCacheRules(t *testing.T) {
	now := time.Now().UTC()
	a := &Agent{inventory: inventory.Snapshot{CollectedAt: now}, vulnState: vuln.Snapshot{Completed: now, Findings: []vuln.Finding{
		{ID: "one", Vulnerability: "CVE-fixture-1", Status: "affected", Severity: "high"},
		{ID: "two", Vulnerability: "CVE-fixture-2", Status: "unknown", Severity: "medium"},
	}}}
	publishTestReadModels(t, a)
	cold := newSummaryTiming()
	a.mu.Lock()
	before := a.vulnerabilitySummaryLocked(cold)
	warm := newSummaryTiming()
	after := a.vulnerabilitySummaryLocked(warm)
	a.mu.Unlock()
	b, _ := json.Marshal(before)
	c, _ := json.Marshal(after)
	if string(b) != string(c) {
		t.Fatal("diagnostics changed summary", string(b), string(c))
	}
	if !cold.vulnerabilityMeasured || !cold.vulnerabilityCacheHit || !warm.vulnerabilityCacheHit || cold.vulnerabilityFindings != 2 || cold.vulnerabilityGroups != 2 || a.groupReads.coreBuilds.Load() != 1 {
		t.Fatal(cold, warm)
	}
	for _, name := range []string{"vuln_work_index", "vuln_group", "vuln_work_counts"} {
		if _, ok := cold.vulnerabilityParts[name]; !ok {
			t.Fatal("missing substage", name)
		}
		if _, ok := cold.parts[name]; ok {
			t.Fatal("substage mixed into whole-stage durations", name)
		}
	}
	a.mu.Lock()
	snapshot := a.inventory
	snapshot.CollectedAt = now.Add(time.Second)
	a.mu.Unlock()
	part, err := prepareGroupInventory(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	a.mu.Lock()
	a.publishInventoryReadLocked(snapshot, part)
	changed := newSummaryTiming()
	a.vulnerabilitySummaryLocked(changed)
	a.mu.Unlock()
	if changed.vulnerabilityCacheHit {
		t.Fatal("new collection reused old cache")
	}
	if _, err := a.buildCurrentGroup(context.Background()); err != nil {
		t.Fatal(err)
	}
	if a.groupReads.coreBuilds.Load() != 1 || a.groupReads.viewBuilds.Load() != 2 {
		t.Fatal("clock refresh rebuilt core", a.groupReads.coreBuilds.Load(), a.groupReads.viewBuilds.Load())
	}
	last := changed.last
	changed.duration("test", time.Now())
	if changed.last != last {
		t.Fatal("substage disturbed enclosing stage timing")
	}
	var none *summaryTiming
	none.phase("unused")
	none.duration("unused", time.Now())
}

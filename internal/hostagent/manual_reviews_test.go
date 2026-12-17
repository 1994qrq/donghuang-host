package hostagent

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"donghuang/internal/inventory"
	"donghuang/internal/vuln"
)

func manualReviewAgent(t *testing.T) *Agent {
	t.Helper()
	a := retestAgent(t)
	now := time.Now().UTC()
	a.inventory = inventory.Snapshot{RuntimeHostKey: "host-a", CollectedAt: now, AppEnvironments: []inventory.AppEnvironment{{ID: "env-a", Path: "/opt/app/node_modules", PositionState: "complete", Dependencies: []inventory.AppDependency{{ID: "install-a", Version: "1.2.8", State: "collected", EvidenceID: "metadata-a"}}}}}
	a.vulnState.Findings = []vuln.Finding{{ID: "finding-a", Vulnerability: "GHSA-test-a", Component: "minimist", Path: "osv", Ecosystem: "npm", Status: "unknown", ReasonCode: "app_disk_excluded", AppInstallationID: "install-a", AppInstallationPath: "/opt/app/node_modules/minimist", AppEnvironmentIDs: []string{"env-a"}, Installed: "1.2.8", DiskAssessment: "not_affected", RuntimeAssessment: "unverified", NeedsRevalidation: true, LastConfirmedStatus: "suspected", LastConfirmedAt: now.Add(-time.Hour), EvidenceIDs: []string{"metadata-a", "query-batch-a"}, References: []vuln.Reference{{URL: "https://api.osv.dev/v1/vulns/GHSA-test-a", SHA256: strings.Repeat("a", 64)}}}}
	a.vulnState.Completed = time.Time{} // Rebuild the read-only grouped view in tests.
	a.loadWorkReviews()
	publishTestReadModels(t, a)
	return a
}

func archiveForTest(t *testing.T, a *Agent) vulnerabilityWorkView {
	t.Helper()
	a.mu.Lock()
	v := a.workReviewViewLocked(a.vulnState.Findings[0], true)
	a.mu.Unlock()
	if !v.Eligible {
		t.Fatalf("not eligible: %+v", v)
	}
	v, err := a.reviewVulnerabilityWork(vulnerabilityWorkRequest{ID: "finding-a", Action: "archive", Binding: v.Binding, Revision: v.Revision, Reason: "已人工检查此安装，接管剩余运行核验", Confirmed: true}, a.revision)
	if err != nil || v.WorkState != "archived" {
		t.Fatalf("archive: %+v %v", v, err)
	}
	return v
}

func TestManualReviewOnlyChangesWorkQueueAndPersists(t *testing.T) {
	a := manualReviewAgent(t)
	before, _ := json.Marshal(a.vulnState)
	revision := a.revision
	v := archiveForTest(t, a)
	list, err := a.vulnerabilityList(httptest.NewRequest("GET", "/?work=pending", nil))
	if err != nil {
		t.Fatal(err)
	}
	c := list["counts"].(map[string]int)
	if list["total"] != 0 || c["actionable"] != 1 || c["manual_archived"] != 1 || c["unknown"] != 1 {
		t.Fatal(list)
	}
	all, _ := a.vulnerabilityList(httptest.NewRequest("GET", "/?status=actionable", nil))
	if all["total"] != 1 {
		t.Fatal("fact filter hid risk")
	}
	a.mu.Lock()
	summary := a.vulnerabilitySummaryLocked()
	a.mu.Unlock()
	if summary["unknown"] != 1 || summary["pending_work"] != 0 || len(summary["top"].([]map[string]any)) != 0 {
		t.Fatal(summary)
	}
	envs, _ := a.listAppEnvironments(httptest.NewRequest("GET", "/", nil))
	row := envs["items"].([]appEnvironmentItem)[0]
	if row.KnownRisks != 1 || row.PendingWork != 0 {
		t.Fatal(row)
	}
	a.loadWorkReviews()
	if a.workReviewError != "" || a.workReviewViewLocked(a.vulnState.Findings[0], true).WorkState != "archived" {
		t.Fatal("restart lost archive", a.workReviewError)
	}
	if _, err = a.reviewVulnerabilityWork(vulnerabilityWorkRequest{ID: "finding-a", Action: "reopen", Binding: v.Receipt.Binding, Revision: v.Revision, Reason: "继续核对", Confirmed: true}, revision); err != nil {
		t.Fatal(err)
	}
	if a.vulnerabilityWorkStateLocked(a.vulnState.Findings[0]) != "pending" || a.revision != revision {
		t.Fatal("wrong work/config revision")
	}
	after, _ := json.Marshal(a.vulnState)
	if !bytes.Equal(before, after) {
		t.Fatal("manual decision changed scanner facts")
	}
}

func TestManualReviewBindingAndRiskReappearance(t *testing.T) {
	a := manualReviewAgent(t)
	archiveForTest(t, a)
	f := &a.vulnState.Findings[0]
	f.LastSeen = time.Now()
	f.Priority = 90
	epss := 0.7
	f.EPSS = &epss
	f.EvidenceIDs = []string{"metadata-a", "different-query-batch"}
	a.inventory.CollectedAt = time.Now()
	if a.workReviewViewLocked(*f, false).WorkState != "archived" {
		t.Fatal("unchanged scan invalidated receipt")
	}
	saved := *f
	f.ReasonCode = "feed_unavailable"
	if v := a.workReviewViewLocked(*f, false); v.WorkState != "pending" || v.ReviewState != "paused" {
		t.Fatal(v)
	}
	*f = saved
	if a.workReviewViewLocked(*f, false).WorkState != "archived" {
		t.Fatal("source recovery lost matching receipt")
	}
	f.LastConfirmedAt = time.Now() // An observed renewed risk remains material after later exclusion.
	if a.workReviewViewLocked(*f, false).WorkState != "pending" {
		t.Fatal("old decision resurrected after renewed risk")
	}
	*f = saved
	a.inventory.AppEnvironments[0].Dependencies[0].EvidenceID = "new-content"
	f.EvidenceIDs = []string{"new-content"}
	if a.workReviewViewLocked(*f, false).WorkState != "pending" {
		t.Fatal("changed metadata reused receipt")
	}
}

func TestManualReviewRiskGuardsAndInstallationIsolation(t *testing.T) {
	mutations := map[string]func(*Agent){
		"known exploitation": func(a *Agent) { a.vulnState.Findings[0].KEV = true },
		"old runtime":        func(a *Agent) { a.vulnState.Findings[0].RuntimeStale = true },
		"missing detail":     func(a *Agent) { a.vulnState.Findings[0].References = nil },
		"stale inventory":    func(a *Agent) { a.inventory.CollectedAt = time.Now().Add(-time.Hour) },
		"active alert":       func(a *Agent) { a.state.Alerts = []Alert{{ID: "attack", FindingIDs: []string{"finding-a"}}} },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			a := manualReviewAgent(t)
			archiveForTest(t, a)
			mutate(a)
			if v := a.workReviewViewLocked(a.vulnState.Findings[0], false); v.WorkState != "pending" || v.Eligible {
				t.Fatal(v)
			}
		})
	}
	a := manualReviewAgent(t)
	archiveForTest(t, a)
	f := a.vulnState.Findings[0]
	f.ID = "other-finding"
	f.AppInstallationID = "install-b"
	if a.workReviewViewLocked(f, false).WorkState != "pending" {
		t.Fatal("another installation inherited archive")
	}
}

func TestManualReviewConflictReplayAndCorruptStore(t *testing.T) {
	a := manualReviewAgent(t)
	v := archiveForTest(t, a)
	r := vulnerabilityWorkRequest{ID: "finding-a", Action: "reopen", Binding: v.Receipt.Binding, Revision: v.Revision, Reason: "continue", Confirmed: true}
	if _, err := a.reviewVulnerabilityWork(r, a.revision+1); err == nil {
		t.Fatal("config conflict accepted")
	}
	r.Revision = 0
	if _, err := a.reviewVulnerabilityWork(r, a.revision); err == nil {
		t.Fatal("stale record revision accepted")
	}
	r.Revision = v.Revision
	a.status.Replay = true
	if _, err := a.reviewVulnerabilityWork(r, a.revision); err == nil {
		t.Fatal("replay wrote decision")
	}
	a.status.Replay = false
	bad := []byte("{broken")
	if err := os.WriteFile(a.workReviewPath(), bad, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := a.reviewVulnerabilityWork(r, a.revision); err == nil {
		t.Fatal("overwrote changed external store")
	}
	a.loadWorkReviews()
	if a.workReviewError == "" || a.workReviewViewLocked(a.vulnState.Findings[0], false).WorkState != "pending" {
		t.Fatal("corrupt store concealed risk")
	}
	b, _ := os.ReadFile(a.workReviewPath())
	if !bytes.Equal(b, bad) {
		t.Fatal("corrupt evidence overwritten")
	}
}

func TestManualReviewPostCommitSyncFailureReportsCommittedState(t *testing.T) {
	a := manualReviewAgent(t)
	v := a.workReviewViewLocked(a.vulnState.Findings[0], false)
	r := vulnerabilityWorkRequest{ID: "finding-a", Action: "archive", Binding: v.Binding, Reason: "已接管", Confirmed: true}
	saved, err := a.commitVulnerabilityWork(r, a.revision, func(string) error { return errors.New("injected directory sync failure") })
	if err != nil || saved.WorkState != "archived" || saved.Warning == "" || a.workReviewError != "" {
		t.Fatal(saved, err, a.workReviewError)
	}
	a.loadWorkReviews()
	if a.workReviewViewLocked(a.vulnState.Findings[0], false).WorkState != "archived" {
		t.Fatal("restart disagrees with committed response")
	}
}

func TestManualReviewCapacityCompactsHistoryAndStillReopens(t *testing.T) {
	a := manualReviewAgent(t)
	v := archiveForTest(t, a)
	for i := 0; i < 1999; i++ {
		r := *v.Receipt
		r.Revision = uint64(i + 2)
		r.Reason = strings.Repeat("<", 2048)
		r.InstallationPath = strings.Repeat("界", 512)
		r.Component = strings.Repeat("界", 128)
		a.workReviews.Receipts = append(a.workReviews.Receipts, r)
		a.workReviewLatest[r.ID] = r
	}
	b, _ := encodeWorkJSON(a.workReviews)
	if len(b) <= maxWorkReviewBytes {
		t.Fatal("fixture did not exercise byte pressure")
	}
	saved, err := a.reviewVulnerabilityWork(vulnerabilityWorkRequest{ID: "finding-a", Action: "reopen", Binding: v.Binding, Revision: 2000, Reason: "continue", Confirmed: true}, a.revision)
	if err != nil || saved.WorkState != "pending" || a.workReviewError != "" {
		t.Fatal(err, a.workReviewError)
	}
	a.loadWorkReviews()
	if a.workReviewError != "" || len(a.workReviews.Receipts) >= 2000 || a.workReviewViewLocked(a.vulnState.Findings[0], false).WorkState != "pending" {
		t.Fatal("compacted history did not preserve reopened state", a.workReviewError)
	}
}

func TestManualReviewMissingFreshnessPausesAndPrivacyKeepsReasonLocal(t *testing.T) {
	a := manualReviewAgent(t)
	archiveForTest(t, a)
	a.inventory.CollectedAt = time.Now().Add(-time.Hour)
	if v := a.workReviewViewLocked(a.vulnState.Findings[0], false); v.WorkState != "pending" || v.ReviewState != "paused" {
		t.Fatal(v)
	}
	a.inventory.CollectedAt = time.Now()
	if a.workReviewViewLocked(a.vulnState.Findings[0], false).WorkState != "archived" {
		t.Fatal("fresh evidence did not restore unchanged decision")
	}
	context := a.chatContextLocked(Conversation{Refs: []ChatRef{{Kind: "vulnerability", ID: "finding-a"}}}, newAliaser(nil, nil), time.Now())
	b, _ := json.Marshal(context)
	if bytes.Contains(b, []byte("已人工检查此安装")) {
		t.Fatal("owner review reason sent to model")
	}
	raw := a.workReviewViewLocked(a.vulnState.Findings[0], false)
	group := a.workReviewViewLocked(a.groupedVulnerabilitiesLocked().At(0), false)
	if raw.Binding != group.Binding || raw.WorkState != group.WorkState {
		t.Fatal(raw, group)
	}
}

func TestManualReviewThousandDecisionsShareRequestIndex(t *testing.T) {
	a := manualReviewAgent(t)
	base := a.vulnState.Findings[0]
	dep := a.inventory.AppEnvironments[0].Dependencies[0]
	a.vulnState.Findings = nil
	a.inventory.AppEnvironments[0].Dependencies = nil
	for i := 0; i < 1000; i++ {
		f := base
		d := dep
		f.ID = fmt.Sprintf("f-%d", i)
		d.ID = fmt.Sprintf("d-%d", i)
		f.AppInstallationID = d.ID
		a.vulnState.Findings = append(a.vulnState.Findings, f)
		a.inventory.AppEnvironments[0].Dependencies = append(a.inventory.AppEnvironments[0].Dependencies, d)
	}
	index := a.workReviewIndexLocked()
	for _, f := range a.vulnState.Findings {
		v := a.workReviewViewLocked(f, false, index)
		if !v.Eligible {
			t.Fatal(v)
		}
		a.workReviewLatest[f.ID] = vulnerabilityWorkReceipt{ID: f.ID, Revision: 1, Rules: workReviewRules, Action: "archive", Binding: v.Binding}
	}
	start := time.Now()
	publishTestReadModels(t, a)
	page, err := a.vulnerabilityList(httptest.NewRequest("GET", "/?work=archived", nil))
	if err != nil || page["total"] != 1000 {
		t.Fatal(err, page["total"])
	}
	t.Logf("1000 archived records, list+counts+page validation: %s", time.Since(start))
}

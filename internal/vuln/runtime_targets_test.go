package vuln

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"donghuang/internal/intelligence"
	"donghuang/internal/inventory"
)

func independentRuntimeFixture(host, target, version string, pid int) inventory.Snapshot {
	now := time.Now().UTC()
	scope := inventory.ExecutionScope{ID: "scope-" + host, Kind: "host", EvidenceID: "scope-evidence-" + host, RootIdentity: "root-" + host}
	p := inventory.Process{PID: pid, StartTicks: "100", Executable: "/opt/" + target + "/bin/php"}
	process, life := inventory.RuntimeProcessKey(p), inventory.RuntimeLivenessKey(p, "fixture-boot")
	build := inventory.RuntimeBuild{ID: "build-" + version, FileIdentity: "file-" + version, SHA256: strings.Repeat("a", 64), Version: version, VersionState: "corroborated", Method: "php-live-elf+scoped-metadata-v1", MetadataDigest: "metadata-" + version, CheckedAt: now}
	c := inventory.RuntimeComponent{ID: "component-" + host + "-" + target, SubjectKey: "subject-" + host + "-" + target, Persistent: true, Component: "php", Executable: p.Executable, ScopeClass: "host", ScopeIDs: []string{scope.ID}, ScopeEvidence: []inventory.ExecutionScope{scope}, Ownership: "unowned", Builds: []inventory.RuntimeBuild{build}, Instances: []inventory.RuntimeInstance{{ProcessKey: process, LivenessKey: life, BootID: "fixture-boot", PID: pid, StartTicks: p.StartTicks, ScopeID: scope.ID, BuildID: build.ID, CodeState: "current", MappingState: "current"}}, InstanceCount: 1, AssetIDs: []string{}, ListenerState: "complete", State: "consistent", EvidenceID: "component-evidence-" + host + "-" + target + "-" + version}
	return inventory.Snapshot{Status: "ready", CollectedAt: now, RuntimeHostKey: host, Assets: []inventory.Asset{}, RuntimeCollection: &inventory.RuntimeCollection{Method: "unit-fixture"}, RuntimeComponents: []inventory.RuntimeComponent{c}, PackageDBIdentity: "db-generation", ProcessInstances: []string{process}, ProcessLiveness: []string{life}, CollectionStatus: map[string]string{"processes": "complete", "runtime_maps": "complete", "source_runtime": "complete", "packages": "complete", "owners": "complete"}, ProcessSweep: &inventory.ProcessSweep{State: "complete", EvidenceID: "sweep", StartedAt: now, EndedAt: now, Clock: inventory.ProcessClock{Verified: true, BootID: "fixture-boot"}}}
}

func independentRuntimeScan(t *testing.T, s inventory.Snapshot, previous Snapshot) Snapshot {
	t.Helper()
	body := `{"format":"NVD_CVE","startIndex":0,"totalResults":1,"vulnerabilities":[{"cve":{"id":"CVE-2099-7311","descriptions":[{"lang":"en","value":"Harmless deterministic version-range fixture"}],"configurations":[{"operator":"OR","nodes":[{"operator":"OR","cpeMatch":[{"criteria":"cpe:2.3:a:php:php:*:*:*:*:*:*:*:*","vulnerable":true,"versionStartIncluding":"8.2.0","versionEndExcluding":"8.2.29"}]}]}]}}]}`
	f := &Fetcher{Dir: t.TempDir(), Client: &http.Client{Transport: runtimeTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host != "services.nvd.nist.gov" {
			t.Fatal("unexpected fixture source", r.URL.Host)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
	})}}
	findings, sources, coverage := f.RuntimePHP(context.Background(), s, previous.Findings)
	out := Snapshot{Version: 1, Findings: findings, Sources: sources, Coverage: coverage}
	finish(&out, previous, s)
	return out
}

func TestIndependentRuntimeWithoutListenerHasVersionAndTargetProof(t *testing.T) {
	s := independentRuntimeFixture("host-a", "cli", "8.2.28", 101)
	before := independentRuntimeScan(t, s, Empty())
	if len(before.Findings) != 1 || before.Findings[0].Status != "suspected" {
		t.Fatal(before.Findings)
	}
	f := before.Findings[0]
	if len(f.AssetIDs) != 0 || len(f.RuntimeComponentIDs) != 1 || len(f.RuntimeTargetKeys) != 1 || len(f.RuntimeObservations) != 1 || f.RuntimeObservations[0].LivenessKey == "" {
		t.Fatal(f)
	}
	if len(before.RuntimeEvidence) != 1 {
		t.Fatal("original local evidence not retained")
	}
	after := independentRuntimeScan(t, independentRuntimeFixture("host-a", "cli", "8.2.29", 202), before)
	if len(after.Findings) != 1 || after.Findings[0].Status != "not_affected" {
		t.Fatal(after.Findings)
	}
	if len(after.Findings[0].CoverageIDs) != 1 {
		t.Fatal("installation proof missing")
	}
	for _, c := range after.Coverage {
		if c.ID == after.Findings[0].CoverageIDs[0] && (c.State != "checked" || c.RuntimeProofVersion != 4 || len(c.RuntimeComponentIDs) != 1) {
			t.Fatal(c)
		}
	}
}

func TestRuntimeAbsenceReopensAndLaterFreshProofCanRecover(t *testing.T) {
	before := independentRuntimeScan(t, independentRuntimeFixture("host-a", "cli", "8.2.28", 101), Empty())
	missing := independentRuntimeFixture("host-a", "cli", "8.2.28", 101)
	missing.RuntimeComponents = []inventory.RuntimeComponent{}
	missing.ProcessInstances = []string{}
	missing.ProcessLiveness = []string{}
	gap := independentRuntimeScan(t, missing, before)
	if len(gap.Findings) != 1 || gap.Findings[0].Status != "unknown" || gap.Findings[0].ReasonCode != "runtime_target_absent" || gap.Findings[0].RuntimeScopeUnknown {
		t.Fatal(gap.Findings)
	}
	if len(gap.RuntimeEvidence) != 1 {
		t.Fatal("absence dropped original component evidence")
	}
	after := independentRuntimeScan(t, independentRuntimeFixture("host-a", "cli", "8.2.29", 202), gap)
	if len(after.Findings) != 1 || after.Findings[0].Status != "not_affected" {
		t.Fatal("temporary gap permanently poisoned a known subject", after.Findings)
	}
}

func TestRenamedOldProcessAndUnknownLivenessCannotCertifyRepair(t *testing.T) {
	before := independentRuntimeScan(t, independentRuntimeFixture("host-a", "cli", "8.2.28", 101), Empty())
	for _, scenario := range []string{"old_alive", "renamed", "liveness_unavailable"} {
		t.Run(scenario, func(t *testing.T) {
			next := independentRuntimeFixture("host-a", "cli", "8.2.29", 202)
			old := before.Findings[0].RuntimeObservations[0]
			if scenario == "old_alive" {
				next.ProcessInstances = append(next.ProcessInstances, old.Process)
			} else {
				next.ProcessInstances = append(next.ProcessInstances, "renamed-process-key")
			}
			next.ProcessLiveness = append(next.ProcessLiveness, old.LivenessKey)
			if scenario == "liveness_unavailable" {
				next.ProcessLiveness = nil
			}
			out := independentRuntimeScan(t, next, before)
			for _, f := range out.Findings {
				if f.Status == "not_affected" {
					t.Fatal("old process was treated as gone", scenario, f)
				}
			}
			if len(out.Findings) == 0 {
				t.Fatal("historical risk disappeared")
			}
		})
	}
}

func TestSameCVECannotSubstituteAnotherRuntimeAndHistoryStaysImmutable(t *testing.T) {
	before := independentRuntimeScan(t, independentRuntimeFixture("host-a", "first", "8.2.28", 101), Empty())
	original, _ := json.Marshal(before)
	out := independentRuntimeScan(t, independentRuntimeFixture("host-a", "second", "8.2.28", 202), before)
	after, _ := json.Marshal(before)
	if !bytes.Equal(original, after) {
		t.Fatal("previous runtime history was mutated")
	}
	if len(out.Findings) != 2 || len(out.RuntimeEvidence) != 2 {
		t.Fatal("same CVE hid absent installation", out.Findings)
	}
	for _, f := range out.Findings {
		if len(f.RuntimeComponentIDs) != 1 || len(f.RuntimeTargetKeys) != 1 || f.RuntimeSubjectKey == "" {
			t.Fatal("raw record mixed installation scopes", f)
		}
		if f.RuntimeSubjectKey == "subject-host-a-first" && f.Status != "unknown" {
			t.Fatal("missing installation inherited another installation's result", f)
		}
	}
	checked, unchecked := 0, 0
	for _, c := range out.Coverage {
		if c.ID != "" {
			if c.State == "checked" {
				checked++
			} else {
				unchecked++
			}
		}
	}
	if checked != 1 || unchecked != 1 {
		t.Fatal("each installation must have its own coverage receipt", checked, unchecked)
	}
	otherHost := independentRuntimeScan(t, independentRuntimeFixture("host-b", "first", "8.2.29", 202), before)
	found := false
	for _, f := range otherHost.Findings {
		if f.Status == "unknown" && f.ReasonCode == "runtime_host_identity_changed" {
			found = true
		}
	}
	if !found {
		t.Fatal("another host substituted an old installation", otherHost.Findings)
	}
}

func TestRuntimeInventoryOwnershipOverridesAssetLevelShortcut(t *testing.T) {
	s := independentRuntimeFixture("host-a", "cli", "8.2.28", 101)
	s.RuntimeComponents[0].AssetIDs = []string{"shared"}
	s.Assets = []inventory.Asset{{ID: "shared", Packages: []inventory.Package{{Name: "other-owned-service", Version: "1"}}}}
	out := independentRuntimeScan(t, s, Empty())
	if len(out.Findings) != 1 || out.Findings[0].Status != "suspected" {
		t.Fatal("another process package hid unowned PHP", out.Findings)
	}
	for _, ownership := range []string{"package", "unknown"} {
		s.RuntimeComponents[0].Ownership = ownership
		f := &Fetcher{Dir: t.TempDir(), Client: &http.Client{Transport: runtimeTransport(func(*http.Request) (*http.Response, error) {
			t.Fatal("non-source identity queried upstream")
			return nil, nil
		})}}
		findings, _, coverage := f.RuntimePHP(context.Background(), s)
		if len(findings) != 0 || ownership == "unknown" && (len(coverage) != 1 || coverage[0].State != "unchecked") {
			t.Fatal(ownership, findings, coverage)
		}
	}
}

func TestRuntimeMethodChangeDoesNotBecomePositiveExclusion(t *testing.T) {
	before := independentRuntimeScan(t, independentRuntimeFixture("host-a", "cli", "8.2.28", 101), Empty())
	s := independentRuntimeFixture("host-a", "cli", "8.2.29", 202)
	s.RuntimeComponents[0].Builds[0].Method = "unverified-future-method"
	out := independentRuntimeScan(t, s, before)
	if len(out.Findings) != 1 || out.Findings[0].Status != "unknown" {
		t.Fatal(out.Findings)
	}
}

func combineRuntimeFixtures(a, b inventory.Snapshot) inventory.Snapshot {
	a.RuntimeComponents = append(a.RuntimeComponents, b.RuntimeComponents...)
	a.ProcessInstances = append(a.ProcessInstances, b.ProcessInstances...)
	a.ProcessLiveness = append(a.ProcessLiveness, b.ProcessLiveness...)
	a.Assets = append(a.Assets, b.Assets...)
	a.ProcessSweep.EndedAt = time.Now().UTC()
	return a
}

func TestMissingMemberMergeRetainsOldLivenessAcrossThreeRounds(t *testing.T) {
	first := independentRuntimeScan(t, independentRuntimeFixture("host-a", "first", "8.2.28", 101), Empty())
	old := first.Findings[0].RuntimeObservations[0]
	secondInventory := independentRuntimeFixture("host-a", "second", "8.2.28", 202)
	secondInventory.ProcessLiveness = append(secondInventory.ProcessLiveness, old.LivenessKey)
	secondInventory.ProcessInstances = append(secondInventory.ProcessInstances, "renamed-old-process")
	second := independentRuntimeScan(t, secondInventory, first)
	thirdInventory := combineRuntimeFixtures(independentRuntimeFixture("host-a", "first", "8.2.29", 303), independentRuntimeFixture("host-a", "second", "8.2.29", 404))
	thirdInventory.ProcessLiveness = append(thirdInventory.ProcessLiveness, old.LivenessKey)
	thirdInventory.ProcessInstances = append(thirdInventory.ProcessInstances, "renamed-old-process")
	third := independentRuntimeScan(t, thirdInventory, second)
	for _, f := range third.Findings {
		if f.Status == "not_affected" && containsString(f.RuntimeComponentIDs, "component-host-a-first") {
			t.Fatal("merge forgot the still-living original process", f)
		}
		if containsString(f.RuntimeComponentIDs, "component-host-a-second") && f.Status != "not_affected" {
			t.Fatal("original installation tainted the healthy second installation", f)
		}
	}
}

func TestMissingMemberKeepsOriginalButNotRepeatedHealthyEvidence(t *testing.T) {
	firstInventory := independentRuntimeFixture("host-a", "first", "8.2.28", 101)
	firstInventory.RuntimeComponents[0].AssetIDs = []string{"original-socket"}
	previous := independentRuntimeScan(t, firstInventory, Empty())
	originalID := firstInventory.RuntimeComponents[0].EvidenceID
	for round := 1; round <= 6; round++ {
		s := independentRuntimeFixture("host-a", "second", "8.2.28", 202)
		s.RuntimeComponents[0].EvidenceID = fmt.Sprintf("healthy-evidence-%d", round)
		s.RuntimeComponents[0].AssetIDs = []string{fmt.Sprintf("healthy-socket-%d", round)}
		out := independentRuntimeScan(t, s, previous)
		if len(out.RuntimeEvidence) != 2 {
			t.Fatalf("round %d accumulated superseded healthy evidence: %d", round, len(out.RuntimeEvidence))
		}
		if _, ok := out.RuntimeEvidence[originalID]; !ok {
			t.Fatal("original uncovered evidence was discarded")
		}
		if len(out.Findings) != 2 || len(out.Findings[0].AssetIDs)+len(out.Findings[1].AssetIDs) != 2 {
			t.Fatal("healthy old socket references accumulated", out.Findings)
		}
		previous = out
	}
}

// Imported/abnormal pre-v3 records can still reach the partial merge path. Keep
// the original missing-member regression independent of the v3 producer IDs.
func TestPartialRuntimeMergePreservesMissingObligationAndBoundsEvidence(t *testing.T) {
	a := independentRuntimeFixture("host-a", "first", "8.2.28", 101)
	a.RuntimeComponents[0].AssetIDs = []string{"original-socket"}
	previous := independentRuntimeScan(t, a, Empty())
	old := previous.Findings[0]
	for round := 1; round <= 6; round++ {
		b := independentRuntimeFixture("host-a", "second", "8.2.28", 202)
		b.RuntimeComponents[0].EvidenceID = fmt.Sprintf("current-evidence-%d", round)
		b.RuntimeComponents[0].AssetIDs = []string{fmt.Sprintf("current-socket-%d", round)}
		currentScan := independentRuntimeScan(t, b, Empty())
		current := currentScan.Findings[0]
		current.ID = old.ID // A reused legacy ID must not erase the original A.
		before, _ := json.Marshal(old)
		mergeMissingRuntimeMember(&current, old, previous, b)
		after, _ := json.Marshal(old)
		if !bytes.Equal(before, after) || len(current.PendingRuntimeProcesses) != 1 || current.PendingRuntimeProcesses[0].LivenessKey != a.ProcessLiveness[0] {
			t.Fatal("merge mutated history or dropped the original process obligation", current)
		}
		currentScan.Findings = []Finding{current}
		retainRuntimeEvidence(&currentScan, previous, b)
		if len(currentScan.RuntimeEvidence) != 2 || len(current.AssetIDs) != 2 {
			t.Fatalf("round %d: superseded healthy evidence accumulated", round)
		}
		previous, old = currentScan, current
	}
}

func TestRuntimePerSubjectGroupingKeepsProofsAndGapsSeparate(t *testing.T) {
	a := independentRuntimeFixture("host-a", "first", "8.2.28", 101)
	b := independentRuntimeFixture("host-a", "second", "8.2.28", 202)
	before := independentRuntimeScan(t, combineRuntimeFixtures(a, b), Empty())
	a = independentRuntimeFixture("host-a", "first", "8.2.29", 303)
	b = independentRuntimeFixture("host-a", "second", "8.2.29", 404)
	s := combineRuntimeFixtures(a, b)
	after := independentRuntimeScan(t, s, before)
	groups := GroupFindings(after.Findings, s, after.Coverage)
	if len(groups) != 1 || groups[0].Status != "not_affected" || len(groups[0].RuntimeMembers) != 2 || groups[0].RuntimeSubjectKey != "" {
		t.Fatal("complete independent proofs were not grouped correctly", groups)
	}
	for _, member := range after.Findings {
		if member.ID == groups[0].ID || len(member.RuntimeTargetKeys) != 1 {
			t.Fatal("display and raw identities collided", member)
		}
	}
	if GroupFindings(after.Findings, s)[0].Status != "unknown" {
		t.Fatal("no coverage receipts still produced global all-clear")
	}
	wrong := append([]Coverage{}, after.Coverage...)
	for i := range wrong {
		if wrong[i].ID != "" {
			wrong[i].TargetKeys = []string{"unrelated-installation"}
		}
	}
	if GroupFindings(after.Findings, s, wrong)[0].Status != "unknown" {
		t.Fatal("another installation's receipt produced all-clear")
	}
	gap := independentRuntimeFixture("host-a", "third", "", 505).RuntimeComponents[0]
	gap.State, gap.Ownership = "unknown", "unknown"
	s.RuntimeComponents = append(s.RuntimeComponents, gap)
	group := GroupFindings(after.Findings, s, after.Coverage)[0]
	if group.Status != "unknown" || len(group.UnassessedRuntimeIDs) != 1 || len(group.RuntimeMembers) != 2 {
		t.Fatal("unknown component became a fabricated CVE or was treated as covered", group)
	}
}

func TestLegacyRuntimeConclusionCannotTransferToNewSubjects(t *testing.T) {
	s := independentRuntimeFixture("host-a", "first", "8.2.28", 101)
	old := independentRuntimeScan(t, s, Empty())
	old.Findings[0].ID = "legacy-v2"
	old.Findings[0].RuntimeSubjectKey = ""
	bound := BindPreviousTargets(old, s)
	if bound.Findings[0].Status != "unknown" || bound.Findings[0].LegacyRuntime == nil || bound.Findings[0].LegacyRuntime.Status != "suspected" || old.Findings[0].Status != "suspected" {
		t.Fatal("legacy conclusion was lost or changed in-place", bound.Findings)
	}
	next := independentRuntimeScan(t, independentRuntimeFixture("host-a", "first", "8.2.29", 202), bound)
	if len(next.Findings) != 2 {
		t.Fatal("legacy record was silently assigned to a new subject", next.Findings)
	}
	for _, f := range next.Findings {
		if f.ID == "legacy-v2" && (f.Status != "unknown" || f.LegacyRuntime == nil) {
			t.Fatal("legacy record inherited new proof", f)
		}
	}
}

func TestRetainedStaleRuntimeKeepsOriginalProcessEvidence(t *testing.T) {
	before := independentRuntimeScan(t, independentRuntimeFixture("host-a", "cli", "8.2.28", 101), Empty())
	want, _ := json.Marshal(before.Findings[0].RuntimeObservations)
	s := independentRuntimeFixture("host-a", "cli", "8.2.29", 202)
	s.RuntimeComponents[0].State = "stale"
	s.RuntimeComponents[0].Builds[0].VersionState = "hint"
	out := independentRuntimeScan(t, s, before)
	if len(out.Findings) != 1 || out.Findings[0].Status != "unknown" {
		t.Fatal(out.Findings)
	}
	got, _ := json.Marshal(out.Findings[0].RuntimeObservations)
	if !bytes.Equal(want, got) {
		t.Fatalf("retained record replaced original process evidence: %s -> %s", want, got)
	}
	old := before.Findings[0]
	old.RuntimeSubjectKey, old.ID = "", "legacy-v2"
	bound := BindPreviousTargets(Snapshot{Findings: []Finding{old}}, s)
	attachCoverage(&bound, s)
	got, _ = json.Marshal(bound.Findings[0].RuntimeObservations)
	if !bytes.Equal(want, got) {
		t.Fatal("legacy history was populated from today's process")
	}
}

func TestIncompleteRuntimeFeedKeepsRecoverableLocalObservation(t *testing.T) {
	s := independentRuntimeFixture("host-a", "cli", "8.2.28", 101)
	groups, _ := phpRuntimeGroups(s)
	rows := bindRuntimeGroup(Finding{Vulnerability: "CVE-2099-7311", Component: "php", Ecosystem: "upstream", Path: "upstream_runtime", Installed: "8.2.28", Status: "unknown", ReasonCode: "feed_unavailable"}, groups["8.2.28"], s)
	if len(rows) != 1 || len(rows[0].RuntimeObservations) != 1 {
		t.Fatal("partial feed erased independent local observations", rows)
	}
	bound := BindPreviousTargets(Snapshot{Findings: rows}, s)
	if bound.Findings[0].RuntimeScopeUnknown {
		t.Fatal("known installation permanently became unscoped")
	}
	next := independentRuntimeScan(t, independentRuntimeFixture("host-a", "cli", "8.2.29", 202), bound)
	if len(next.Findings) != 1 || next.Findings[0].Status != "not_affected" {
		t.Fatal("source recovery failed", next.Findings)
	}
}

func independentRuntimeFullScan(t *testing.T, s inventory.Snapshot, before Snapshot) Snapshot {
	t.Helper()
	e := New(t.TempDir())
	defer e.Close()
	e.Fetcher.Client = &http.Client{Transport: runtimeTransport(func(r *http.Request) (*http.Response, error) {
		body := `{}`
		if r.URL.Host == "services.nvd.nist.gov" {
			body = `{"format":"NVD_CVE","startIndex":0,"totalResults":1,"vulnerabilities":[{"cve":{"id":"CVE-2099-7311","configurations":[{"operator":"OR","nodes":[{"operator":"OR","cpeMatch":[{"criteria":"cpe:2.3:a:php:php:*:*:*:*:*:*:*:*","vulnerable":true,"versionStartIncluding":"8.2.0","versionEndExcluding":"8.2.29"}]}]}]}}]}`
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
	})}
	return e.Scan(context.Background(), s, before, Options{Enabled: true, Online: true, IntervalMinutes: 360}, intelligence.Provider{}, false, nil, func(string) {})
}

func TestFullEngineRuntimeGapDoesNotResurrectAnotherInstallationsOldVersion(t *testing.T) {
	before := independentRuntimeScan(t, combineRuntimeFixtures(independentRuntimeFixture("host-a", "first", "8.2.28", 101), independentRuntimeFixture("host-a", "second", "8.2.28", 202)), Empty())
	a := independentRuntimeFixture("host-a", "first", "8.2.28", 101)
	a.RuntimeComponents[0].Builds[0].VersionState = "hint"
	a.RuntimeComponents[0].State = "stale"
	s := combineRuntimeFixtures(a, independentRuntimeFixture("host-a", "second", "8.2.29", 404))
	out := independentRuntimeFullScan(t, s, before)
	counts := map[string]int{}
	for _, f := range out.Findings {
		if f.Path != "upstream_runtime" {
			continue
		}
		counts[f.RuntimeSubjectKey]++
		if f.RuntimeSubjectKey == "subject-host-a-second" && (f.Status != "not_affected" || f.Installed != "8.2.29") {
			t.Fatal("A's coverage gap resurrected B's superseded record", f)
		}
	}
	if counts["subject-host-a-first"] != 1 || counts["subject-host-a-second"] != 1 {
		t.Fatal(counts)
	}
}

func TestVerifiedRuntimeExitDoesNotCreateANewRiskButLiveGapsRecover(t *testing.T) {
	old := independentRuntimeScan(t, independentRuntimeFixture("host-a", "cli", "8.2.28", 101), Empty())
	s := independentRuntimeFixture("host-a", "cli", "8.2.29", 202)
	verified := independentRuntimeFullScan(t, s, old)
	if len(verified.Findings) != 1 || verified.Findings[0].Status != "not_affected" {
		t.Fatal(verified.Findings)
	}
	absent := s
	absent.RuntimeComponents = []inventory.RuntimeComponent{}
	absent.ProcessInstances, absent.ProcessLiveness = []string{}, []string{}
	out := independentRuntimeFullScan(t, absent, verified)
	if len(out.Findings) != 0 {
		t.Fatal("an exited, already verified installation became a new unknown risk", out.Findings)
	}
	s.RuntimeComponents[0].Builds[0].VersionState = "hint"
	gap := independentRuntimeFullScan(t, s, verified)
	if len(gap.Findings) != 1 || gap.Findings[0].Status != "unknown" {
		t.Fatal("live unresolved installation was silently dropped", gap.Findings)
	}
	s.RuntimeComponents[0].Builds[0].VersionState = "corroborated"
	recovered := independentRuntimeFullScan(t, s, gap)
	if len(recovered.Findings) != 1 || recovered.Findings[0].Status != "not_affected" {
		t.Fatal("temporary uncertainty could not recover", recovered.Findings)
	}
}

func TestIncompleteRuntimeIdentityIsCoverageGapNotUnscopedFinding(t *testing.T) {
	for _, missing := range []string{"host", "process", "liveness", "boot", "orphan_build"} {
		t.Run(missing, func(t *testing.T) {
			s := independentRuntimeFixture("host-a", "cli", "8.2.28", 101)
			switch missing {
			case "host":
				s.RuntimeHostKey = ""
			case "process":
				s.RuntimeComponents[0].Instances[0].ProcessKey = ""
			case "liveness":
				s.RuntimeComponents[0].Instances[0].LivenessKey = ""
			case "boot":
				s.RuntimeComponents[0].Instances[0].BootID = ""
			case "orphan_build":
				s.RuntimeComponents[0].Instances[0].BuildID = "unverified-build"
			}
			groups, gaps := phpRuntimeGroups(s)
			if len(groups) != 0 || len(gaps) != 1 || gaps[0].State != "unchecked" {
				t.Fatal(groups, gaps)
			}
		})
	}
}

func TestRuntimeReceiptBindingSurvivesSnapshotJSON(t *testing.T) {
	before := independentRuntimeScan(t, independentRuntimeFixture("host-a", "cli", "8.2.28", 101), Empty())
	s := independentRuntimeFixture("host-a", "cli", "8.2.29", 202)
	after := independentRuntimeScan(t, s, before)
	b, err := json.Marshal(after)
	if err != nil {
		t.Fatal(err)
	}
	var restored Snapshot
	if err := json.Unmarshal(b, &restored); err != nil {
		t.Fatal(err)
	}
	if GroupFindings(restored.Findings, s, restored.Coverage)[0].Status != "not_affected" {
		t.Fatal("persisted runtime receipt no longer matches")
	}
}

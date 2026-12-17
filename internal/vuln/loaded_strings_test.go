package vuln

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

func loadedStringsFixture() Snapshot {
	at := time.Date(2026, 11, 16, 1, 2, 3, 456, time.UTC)
	reference := Reference{URL: "https://example.invalid/advisory", Title: "shared title", Published: "raw publication text", Updated: "raw update text", Retrieved: at, SHA256: "shared source digest", Excerpt: strings.Repeat("quoted advisory text ", 16), RecordKey: "record-key"}
	finding := Finding{
		ID: "first", Vulnerability: "CVE-2099-0001", Aliases: []string{"alias"},
		Component: "component", Architecture: "arch", SourcePackage: "source-package", SourceVersion: "source-version",
		DirectAssetIDs: []string{"asset"}, IndirectAssetIDs: []string{}, AssetIDs: []string{"asset"},
		MemberIDs: []string{"member"}, ReasonCodes: []string{"reason-code"}, NextAction: "next-action",
		Ecosystem: "ecosystem", Installed: "installed", Fixed: "fixed", Status: "unknown", Severity: "high", Priority: 75,
		Summary: "shared summary", Reason: "shared reason", ReasonCode: "reason-code", SourceVerification: "source-verification", SourceConflictKind: "source-conflict",
		AppInstallationID: "application-id", AppEnvironmentIDs: []string{"environment"}, AppRootEnvironmentIDs: []string{}, AppInstallationPath: "/fixture/app", AppOrigin: "app-origin",
		DiskAssessment: "disk-assessment", RuntimeAssessment: "runtime-assessment", Path: "source-path", RuntimeComponentIDs: []string{"runtime"}, RuntimeHostKey: "host-key", RuntimeSubjectKey: "subject-key",
		LegacyRuntime:        &LegacyRuntimeConclusion{Status: "suspected", Reason: "legacy-reason", RecordedAt: at},
		RuntimeMembers:       []RuntimeMemberAssessment{{ID: "runtime-member", SubjectKey: "subject-key", ComponentIDs: []string{"runtime"}, Version: "member-version", Status: "affected", Reason: "member-reason"}},
		UnassessedRuntimeIDs: []string{"unchecked"}, EvidenceIDs: []string{"evidence"}, References: []Reference{reference},
		Conditions:  []Condition{{Description: "condition-description", Status: "condition-status", EvidenceIDs: []string{"condition-evidence"}}},
		Packages:    []PackageAssessment{{ID: "package-id", Name: "package-name", Installed: "package-installed", Fixed: "package-fixed", Status: "package-status", Reason: "package-reason", RuntimeDisposition: "package-runtime"}},
		Remediation: "shared remediation", Command: "shared command", Mitigation: "mitigation", DetectionCandidate: "candidate", KEV: true, RuntimeStale: true,
		RuntimeProcesses: []string{"process"}, FirstSeen: at, LastSeen: at, PreviousStatus: "previous-status", Model: "model", CoverageIDs: []string{"coverage"}, RuntimeTargetKeys: []string{"target"}, RuntimeScopeUnknown: true,
		PendingRuntimeProcesses: []RuntimeObservation{{Process: "pending-process", LivenessKey: "pending-liveness", Version: "pending-version", TargetKey: "pending-target", BootID: "pending-boot", Method: "pending-method", BinarySHA256: "pending-digest"}},
		RuntimeObservations:     []RuntimeObservation{{Process: "observed-process", Version: "observed-version"}},
		RecordKind:              "record-kind", SubjectKind: "subject-kind", RuntimeDisposition: "runtime-disposition", OriginHashes: []string{"origin-hash"}, LastConfirmedStatus: "confirmed-status", LastConfirmedAt: at, NeedsRevalidation: true, PendingKernelVersion: "kernel-version", KernelRestartReady: true, HostSubjectKey: "host-subject",
	}
	second := finding
	second.ID = "second"
	return Snapshot{
		Version: 1, State: "ready", Detail: "original detail", Started: at, Completed: at, InventoryTime: at,
		CollectionStatus: map[string]string{"packages": "complete"}, Fingerprint: "fingerprint", AssetEvidence: map[string]string{"asset": "asset-digest"}, RuntimeHostKey: "host-key",
		Findings: []Finding{finding, second}, Sources: []Source{{ID: "source-id", URL: reference.URL, State: "source-state", Detail: "source-detail", Retrieved: at, Published: at, Checked: at, SHA256: reference.SHA256, Imported: true, Records: 2}},
		Warnings: []string{"warning", "warning"},
		Coverage: []Coverage{{Kind: "coverage-kind", ReasonCode: "coverage-reason", ScopeEvidenceIDs: []string{"scope-evidence"}, AdvisoryIDs: []string{"advisory"}, Facts: map[string]string{"fact": "fact-value"}, ID: "coverage", Vulnerability: finding.Vulnerability, Conclusion: "coverage-conclusion", FixedVersion: "coverage-fixed", References: []Reference{reference}, Path: "coverage-path", Ecosystem: "coverage-ecosystem", CollectedAt: at, EvidenceIDs: []string{"evidence"}, SourceHashes: []string{"source-hash"}, TargetKeys: []string{"target"}, Component: "coverage-component", Architecture: "coverage-arch", Version: "coverage-version", AssetIDs: []string{"asset"}, RuntimeComponentIDs: []string{"runtime"}, State: "coverage-state", Detail: "coverage-detail"}},
		Packages: 2, Dependencies: 3, AICalls: 4, AIPending: 5, AIPendingBatches: 6, AIEstimatedMinutes: 7, AIState: "original-ai-state",
	}
}

func independentlyDecodeLoadedStrings(t *testing.T, data []byte) Snapshot {
	t.Helper()
	var snapshot Snapshot
	if err := json.Unmarshal(data, &snapshot); err != nil {
		t.Fatal(err)
	}
	return snapshot
}

func TestInternLoadedSnapshotStringsPreservesIndependentDecode(t *testing.T) {
	for name, fixture := range map[string]Snapshot{"rich": loadedStringsFixture(), "nil_slices": {Version: 1}, "empty_slices": Empty()} {
		t.Run(name, func(t *testing.T) {
			data, err := json.Marshal(fixture)
			if err != nil {
				t.Fatal(err)
			}
			want := independentlyDecodeLoadedStrings(t, data)
			got := independentlyDecodeLoadedStrings(t, data)
			internLoadedSnapshotStrings(&got)
			if !reflect.DeepEqual(got, want) {
				t.Fatal("interning changed decoded fields, nil values, references or times")
			}
			after, err := json.Marshal(got)
			if err != nil || !bytes.Equal(after, data) {
				t.Fatal("interning changed the complete serialized snapshot")
			}
		})
	}
}

func TestLoadedStringPoolCoversKnownRepeatedFields(t *testing.T) {
	snapshot := loadedStringsFixture()
	pool := loadedStringPool{entryLimit: loadedStringEntryLimit, byteLimit: loadedStringByteLimit}
	pool.snapshot(&snapshot)
	for _, value := range []string{
		"shared reason", "shared remediation", "shared command", "shared summary", "https://example.invalid/advisory", "shared title", "shared source digest", "record-key", strings.Repeat("quoted advisory text ", 16),
		"origin-hash", "evidence", "coverage", "host-subject", "source-package", "reason-code", "condition-description", "condition-status", "condition-evidence",
		"package-reason", "package-installed", "member-reason", "member-version", "legacy-reason", "source-detail", "coverage-detail", "coverage-reason", "source-hash", "fact-value", "warning",
	} {
		if stored, ok := pool.values[value]; !ok || stored != value {
			t.Errorf("common field was not visited: %q", value)
		}
	}
	if len(pool.values) > loadedStringEntryLimit || pool.bytes > loadedStringByteLimit {
		t.Fatal("pool exceeded its optimization budget")
	}
}

func TestLoadedStringPoolBoundsNeverChangeValues(t *testing.T) {
	for _, limits := range [][2]int{{2, 100}, {100, 8}, {0, 100}, {100, 0}} {
		pool := loadedStringPool{entryLimit: limits[0], byteLimit: limits[1]}
		for _, value := range []string{"", "aa", "bbbbbb", "aa", "cccc", strings.Repeat("large", 100), "bbbbbb"} {
			if got := pool.text(value); got != value {
				t.Fatal("a full pool altered an input value")
			}
		}
		if len(pool.values) > limits[0] || pool.bytes > limits[1] {
			t.Fatal("entry or byte budget exceeded")
		}
		// Even when insertion is exhausted, existing entries remain reusable.
		before := len(pool.values)
		if got := pool.text("aa"); got != "aa" || len(pool.values) != before {
			t.Fatal("reusing an existing entry grew the exhausted pool")
		}
	}
}

func TestLoadedStringPoolsHaveIndependentLifetimes(t *testing.T) {
	first := loadedStringPool{entryLimit: 10, byteLimit: 100}
	first.text("only-first")
	second := loadedStringPool{entryLimit: 10, byteLimit: 100}
	if second.values != nil || second.bytes != 0 {
		t.Fatal("a new load inherited another load's pool")
	}
	second.text("only-second")
	if _, ok := first.values["only-second"]; ok {
		t.Fatal("independent pools shared their dictionaries")
	}
	if _, ok := second.values["only-first"]; ok {
		t.Fatal("a later pool retained a previous load's dictionary")
	}
}

func TestLoadInterningValidCorruptAndIndependentSnapshots(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "snapshot.json")
	data, err := json.Marshal(loadedStringsFixture())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	engine := New(dir)
	defer engine.Close()
	first, err := engine.Load()
	if err != nil {
		t.Fatal(err)
	}
	second, err := engine.Load()
	if err != nil {
		t.Fatal(err)
	}
	want := independentlyDecodeLoadedStrings(t, data)
	if !reflect.DeepEqual(first, want) || !reflect.DeepEqual(second, want) {
		t.Fatal("Load changed a valid snapshot")
	}
	first.Findings[0].Reason = "changed first only"
	first.Findings[0].References[0].Excerpt = "changed first reference"
	first.Findings[0].EvidenceIDs[0] = "changed first evidence"
	first.Coverage[0].Facts["fact"] = "changed first fact"
	if !reflect.DeepEqual(second, want) {
		t.Fatal("one loaded snapshot changed another load's data")
	}
	onDisk, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(onDisk, data) {
		t.Fatal("Load changed the input file")
	}
	for _, broken := range []string{`{"version":1,"findings":[`, `{"version":2,"findings":[]}`, `{"version":1} trailing`} {
		if err := os.WriteFile(path, []byte(broken), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := engine.Load(); err == nil {
			t.Fatal("damaged snapshot was accepted")
		}
	}
	// Recovery still clears the established history error and preserves the
	// existing running-to-interrupted normalization after successful decoding.
	running := loadedStringsFixture()
	running.State = "running"
	data, err = json.Marshal(running)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	recovered, err := engine.Load()
	if err != nil || recovered.State != "interrupted" || engine.historyReadErr != nil {
		t.Fatal("valid recovery or running-state normalization changed")
	}
	if !reflect.DeepEqual(recovered.Findings, independentlyDecodeLoadedStrings(t, data).Findings) {
		t.Fatal("state normalization changed original findings")
	}
}

func TestLoadInterningConcurrentIndependentEngines(t *testing.T) {
	dir := t.TempDir()
	data, err := json.Marshal(loadedStringsFixture())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "snapshot.json"), data, 0600); err != nil {
		t.Fatal(err)
	}
	want := independentlyDecodeLoadedStrings(t, data)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			engine := New(dir)
			defer engine.Close()
			got, err := engine.Load()
			if err != nil || !reflect.DeepEqual(got, want) {
				t.Error("concurrent independent Load changed data or failed")
				return
			}
			got.Findings[0].Reason = "local mutation"
			got.Findings[0].References[0].Excerpt = "local excerpt"
			got.Coverage[0].Facts["fact"] = "local fact"
		}()
	}
	wg.Wait()
}

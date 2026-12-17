package hostagent

import (
	"bytes"
	"donghuang/internal/inventory"
	"donghuang/internal/vuln"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

func runtimeAPIAgent(t *testing.T) *Agent {
	t.Helper()
	a := retestAgent(t)
	component := inventory.RuntimeComponent{ID: "runtime-one", SubjectKey: "subject-one", Persistent: true, Component: "php", Executable: "/opt/fixture/bin/php", ScopeClass: "host", Ownership: "unowned", State: "consistent", ListenerState: "complete", InstanceCount: 1, AssetIDs: []string{}, Builds: []inventory.RuntimeBuild{{ID: "build", Version: "8.2.29", VersionState: "corroborated", Method: "php-live-elf+scoped-metadata-v1"}}, EvidenceID: "current-evidence"}
	a.inventory = inventory.Snapshot{Status: "ready", CollectedAt: time.Now(), RuntimeCollection: &inventory.RuntimeCollection{}, RuntimeComponents: []inventory.RuntimeComponent{component}, Assets: []inventory.Asset{}, CollectionStatus: map[string]string{"source_runtime": "complete"}}
	a.inventoryState = "ready"
	historical := component
	historical.EvidenceID = "original-evidence"
	a.vulnState = vuln.Snapshot{Version: 1, State: "partial", Completed: time.Now(), Findings: []vuln.Finding{{ID: "runtime-finding", Vulnerability: "CVE-2099-7311", Path: "upstream_runtime", Component: "php", Ecosystem: "upstream", Installed: "8.2.28", Status: "unknown", Severity: "high", Priority: 40, NeedsRevalidation: true, RuntimeComponentIDs: []string{component.ID}, EvidenceIDs: []string{historical.EvidenceID}, References: []vuln.Reference{{Excerpt: "ORIGINAL_REFERENCE_MUST_STAY_IN_DETAIL"}}}, {ID: "other-finding", Vulnerability: "CVE-2099-7312", Status: "suspected", RuntimeComponentIDs: []string{"runtime-other"}}}, Coverage: []vuln.Coverage{{Kind: "runtime_query", Component: "php", State: "checked", Detail: "query completed using this exact runtime evidence", RuntimeComponentIDs: []string{component.ID}, EvidenceIDs: []string{component.EvidenceID}}}, RuntimeEvidence: map[string]inventory.RuntimeComponent{historical.EvidenceID: historical}}
	publishTestReadModels(t, a)
	return a
}

func TestRuntimeSourceSummaryKeepsOfficialFailuresAndPackageGapsVisible(t *testing.T) {
	c := inventory.RuntimeComponent{ID: "node-one", EvidenceID: "current", Ownership: "unowned"}
	s := vuln.Snapshot{Coverage: []vuln.Coverage{{Kind: "runtime_query", RuntimeComponentIDs: []string{c.ID}, EvidenceIDs: []string{c.EvidenceID}, State: "checked", Detail: "NVD ready"}, {Kind: "runtime_official_query", RuntimeComponentIDs: []string{c.ID}, EvidenceIDs: []string{c.EvidenceID}, State: "unchecked", Detail: "official unavailable"}}}
	state, detail := runtimeQueryState(c, s)
	if state != "unchecked" || !strings.Contains(detail, "official unavailable") {
		t.Fatal(state, detail)
	}
	s.Coverage[1].State, s.Coverage[1].ReasonCode = "checked", "checked_branch_gaps"
	if state, _ = runtimeQueryState(c, s); state != "checked_with_gaps" {
		t.Fatal("catalog gaps confused with failed source", state)
	}
	c.Ownership, c.OwnershipGap = "package", "package_content_origin_unverified"
	if state, _ = runtimeQueryState(c, s); state != "unchecked" {
		t.Fatal("package registration masked gap", state)
	}
}

func TestRuntimeAPISeparatesNoListenerUnknownAndStaleQuery(t *testing.T) {
	a := runtimeAPIAgent(t)
	before, _ := json.Marshal(a.inventory)
	page, err := a.listRuntimes(httptest.NewRequest("GET", "/api/v1/runtimes", nil))
	if err != nil {
		t.Fatal(err)
	}
	items := page["items"].([]runtimeInventoryItem)
	if len(items) != 1 || items[0].AssetCount != 0 || items[0].QueryState != "checked" || items[0].KnownRisks != 1 {
		t.Fatal(items)
	}
	if page["counts"].(map[string]int)["without_listeners"] != 1 {
		t.Fatal(page)
	}
	a.inventory.RuntimeComponents[0].ListenerState = "partial"
	a.inventory.RuntimeComponents[0].EvidenceID = "changed-evidence"
	page, err = a.listRuntimes(httptest.NewRequest("GET", "/api/v1/runtimes", nil))
	if err != nil {
		t.Fatal(err)
	}
	items = page["items"].([]runtimeInventoryItem)
	if items[0].QueryState != "stale" || page["counts"].(map[string]int)["without_listeners"] != 0 || page["counts"].(map[string]int)["listener_unknown"] != 1 {
		t.Fatal(page)
	}
	a.inventory.RuntimeComponents[0].ListenerState = "complete"
	a.inventory.RuntimeComponents[0].EvidenceID = "current-evidence"
	after, _ := json.Marshal(a.inventory)
	if !bytes.Equal(before, after) {
		t.Fatal("API mutated published runtime evidence")
	}
	detail, ok := a.runtimeDetail("runtime-one")
	if !ok || len(detail["direct_actions"].([]string)) != 0 || len(detail["assets"].([]runtimeLinkedAsset)) != 0 {
		t.Fatal(detail)
	}
	encoded, _ := json.Marshal(detail)
	if bytes.Contains(encoded, []byte("ORIGINAL_REFERENCE_MUST_STAY_IN_DETAIL")) {
		t.Fatal("runtime summary copied full vulnerability excerpts")
	}
}

func TestRuntimeAPIFiltersFindingsAndMarksHistoricalEvidence(t *testing.T) {
	a := runtimeAPIAgent(t)
	page, err := a.vulnerabilityList(httptest.NewRequest("GET", "/api/v1/vulnerabilities?runtime_id=runtime-one", nil))
	if err != nil {
		t.Fatal(err)
	}
	items := page["items"].([]vuln.Finding)
	if len(items) != 1 || items[0].ID != "runtime-finding" {
		t.Fatal(items)
	}
	w := httptest.NewRecorder()
	a.serveVulnerabilities(w, httptest.NewRequest("GET", "/api/v1/vulnerabilities/runtime-finding", nil), "vulnerabilities/runtime-finding")
	var detail struct {
		RuntimeEvidence []runtimeEvidenceLink `json:"runtime_evidence"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &detail) != nil || len(detail.RuntimeEvidence) != 1 || !detail.RuntimeEvidence[0].Historical || !detail.RuntimeEvidence[0].CurrentAvailable {
		t.Fatal(w.Body.String())
	}
}

func TestRuntimeEndpointsRequireAuthAndOfferNoMutation(t *testing.T) {
	a := runtimeAPIAgent(t)
	token := strings.Repeat("r", 48)
	h := Handler(a, token, "127.0.0.1:18999", fstest.MapFS{"index.html": {Data: []byte("fixture")}})
	for _, tc := range []struct {
		method, path string
		auth         bool
		code         int
	}{
		{"GET", "/api/v1/runtimes", false, 401}, {"GET", "/api/v1/runtimes", true, 200}, {"GET", "/api/v1/runtimes/runtime-one", true, 200}, {"POST", "/api/v1/runtimes/runtime-one", true, 404},
	} {
		r := httptest.NewRequest(tc.method, "http://127.0.0.1:18999"+tc.path, nil)
		if tc.auth {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tc.code {
			t.Fatal(tc, w.Code, w.Body.String())
		}
	}
}

func TestRuntimeRawEntryAndRetestRemainScopedToOneInstallation(t *testing.T) {
	a := runtimeAPIAgent(t)
	a.inventory.RuntimeComponents = nil
	now := time.Now().UTC()
	first := vuln.Finding{ID: "raw-first", Vulnerability: "CVE-2099-7311", Component: "php", Ecosystem: "upstream", Path: "upstream_runtime", Status: "suspected", RuntimeSubjectKey: "subject-first", RuntimeComponentIDs: []string{"runtime-first"}, RuntimeTargetKeys: []string{"subject-first"}, RuntimeObservations: []vuln.RuntimeObservation{{Process: "first", LivenessKey: "first-live", BootID: "boot", Method: "php-live-elf+scoped-metadata-v1"}}}
	second := first
	second.ID, second.RuntimeSubjectKey = "raw-second", "subject-second"
	second.RuntimeComponentIDs, second.RuntimeTargetKeys = []string{"runtime-second"}, []string{"subject-second"}
	second.RuntimeObservations = []vuln.RuntimeObservation{{Process: "second", LivenessKey: "second-live", BootID: "boot", Method: "php-live-elf+scoped-metadata-v1"}}
	second.Status, second.Reason = "unknown", "selected installation still needs evidence"
	a.vulnState = vuln.Snapshot{Findings: []vuln.Finding{first, second}, State: "ready", InventoryTime: now, Completed: now}
	publishTestReadModels(t, a)
	page, err := a.vulnerabilityList(httptest.NewRequest("GET", "/api/v1/vulnerabilities?runtime_id=runtime-second", nil))
	if err != nil {
		t.Fatal(err)
	}
	items := page["items"].([]vuln.Finding)
	if len(items) != 1 || items[0].ID != second.ID || len(items[0].RuntimeComponentIDs) != 1 {
		t.Fatal(page)
	}
	selected, ok := a.findingLocked(items[0].ID)
	if !ok || selected.ID != second.ID {
		t.Fatal("raw action lookup widened scope", selected)
	}
	baseline := a.retestBaselineLocked(selected)
	if len(baseline) != 1 || len(baseline[0].TargetKeys) != 1 || baseline[0].TargetKeys[0] != "subject-second" {
		t.Fatal(baseline)
	}
	r := Retest{FindingID: second.ID, Vulnerability: second.Vulnerability, Component: "php", Requested: now.Add(-time.Minute), ProofVersion: 3, Baseline: baseline}
	verdict := evaluateRetest(r, a.vulnState)
	if len(verdict.Members) != 1 || verdict.Members[0].Key != vuln.MemberKey(second) || verdict.Outcome != "unsure" {
		t.Fatal("retest silently added a different installation", verdict)
	}
	group := a.groupedVulnerabilitiesLocked().At(0)
	if len(a.retestBaselineLocked(group)) != 2 {
		t.Fatal("explicit group entry lost members")
	}
	a.inventory.RuntimeComponents = append(a.inventory.RuntimeComponents, inventory.RuntimeComponent{ID: "gap", SubjectKey: "gap-subject", Persistent: true, Component: "php", Ownership: "unknown"})
	publishTestReadModels(t, a)
	if len(a.retestBaselineLocked(a.groupedVulnerabilitiesLocked().At(0))) != 3 {
		t.Fatal("group request silently ignored an unassessed installation")
	}
	second.MemberIDs = []string{first.ID}
	if len(a.retestBaselineLocked(second)) != 1 {
		t.Fatal("raw request trusted presentation member IDs")
	}
}

func TestRuntimeChatEntryDoesNotReintroduceGlobalGroup(t *testing.T) {
	a := runtimeAPIAgent(t)
	a.inventory.Assets = []inventory.Asset{{ID: "shared-listener", ObservedType: "php"}}
	first := vuln.Finding{ID: "raw-first", Vulnerability: "CVE-2099-7311", Component: "php", Ecosystem: "upstream", Path: "upstream_runtime", Status: "suspected", RuntimeSubjectKey: "first", RuntimeComponentIDs: []string{"first"}, AssetIDs: []string{"shared-listener"}}
	second := first
	second.ID, second.RuntimeSubjectKey, second.RuntimeComponentIDs = "raw-second", "second", []string{"second"}
	a.vulnState.Findings = []vuln.Finding{first, second}
	_, refs, err := a.subjectRefsLocked(ChatSubject{Kind: "vulnerability", ID: second.ID})
	if err != nil {
		t.Fatal(err)
	}
	for _, ref := range refs {
		if ref.Kind == "vulnerability" && ref.ID != second.ID {
			t.Fatal("raw conversation reintroduced mixed installation scope", refs)
		}
	}
}

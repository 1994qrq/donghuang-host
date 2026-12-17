package hostagent

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"testing"
	"time"

	"donghuang/internal/inventory"
	"donghuang/internal/vuln"
)

func TestApplicationEnvironmentAPIIsPagedImmutableAndHasNoDirectActions(t *testing.T) {
	a := retestAgent(t)
	environment := inventory.AppEnvironment{ID: "env-one", Path: "/opt/app/node_modules", Ecosystem: "npm", PositionState: "complete", SearchPathState: "unverified", EvidenceID: "environment-proof", Dependencies: []inventory.AppDependency{{ID: "install-a", Name: "a", NormalizedName: "a", Version: "1.0.0", State: "collected", EvidenceID: "metadata-a"}, {ID: "install-b", Name: "b", NormalizedName: "b", Version: "2.0.0", State: "collected", EvidenceID: "metadata-b"}}, Associations: []inventory.AppAssociation{{ProcessKey: "background", Kind: "launch_path_candidate", PID: 100}}}
	a.inventory = inventory.Snapshot{CollectedAt: time.Now(), AppCollection: &inventory.AppCollection{Version: 1, State: "complete"}, AppEnvironments: []inventory.AppEnvironment{environment}}
	a.vulnState = vuln.Snapshot{Findings: []vuln.Finding{{ID: "finding-a", AppInstallationID: "install-a", AppEnvironmentIDs: []string{"env-one"}, Status: "suspected"}}, Coverage: []vuln.Coverage{{Kind: "application_query", ScopeKey: "install-a", State: "checked", EvidenceIDs: []string{"metadata-a"}}}}
	before, _ := json.Marshal(a.inventory)
	page, err := a.listAppEnvironments(httptest.NewRequest("GET", "/api/v1/app-environments?q=1.0.0", nil))
	if err != nil {
		t.Fatal(err)
	}
	rows := page["items"].([]appEnvironmentItem)
	if len(rows) != 1 || rows[0].KnownRisks != 1 || rows[0].Processes != 1 || rows[0].CandidateAssets != 0 || rows[0].QueryState != "partial" || rows[0].Queried != 1 {
		t.Fatal(rows)
	}
	detail, ok, err := a.appEnvironmentDetail(httptest.NewRequest("GET", "/api/v1/app-environments/env-one?page=2&limit=1", nil), "env-one")
	if err != nil || !ok {
		t.Fatal(err, ok)
	}
	deps := detail["items"].([]inventory.AppDependency)
	if len(deps) != 1 || deps[0].ID != "install-b" || len(detail["direct_actions"].([]string)) != 0 {
		t.Fatal(detail)
	}
	if len(detail["environment"].(inventory.AppEnvironment).Dependencies) != 0 {
		t.Fatal("detail repeated unpaged dependencies")
	}
	after, _ := json.Marshal(a.inventory)
	if !bytes.Equal(before, after) {
		t.Fatal("API mutated inventory")
	}
	a.inventory.AppEnvironments[0].Dependencies[0].EvidenceID = "changed"
	page, err = a.listAppEnvironments(httptest.NewRequest("GET", "/api/v1/app-environments", nil))
	if err != nil {
		t.Fatal(err)
	}
	if page["items"].([]appEnvironmentItem)[0].QueryState == "checked" {
		t.Fatal("old query applied to changed metadata")
	}
}

func TestApplicationChatDoesNotBorrowOtherInstallationTargets(t *testing.T) {
	a := manualReviewAgent(t)
	f := a.vulnState.Findings[0]
	other := f
	other.ID = "other"
	other.AppInstallationID = "other-install"
	other.AssetIDs = []string{"web"}
	a.vulnState.Findings = append(a.vulnState.Findings, other)
	publishTestReadModels(t, a)
	a.mu.Lock()
	defer a.mu.Unlock()
	subject, refs, err := a.subjectRefsLocked(ChatSubject{Kind: "vulnerability", ID: f.ID})
	if err != nil || len(refs) != 1 || refs[0].ID != f.ID {
		t.Fatal(subject, refs, err)
	}
	z := newAliaser(nil, nil)
	context := a.chatContextLocked(Conversation{Subject: subject, Refs: refs}, z, time.Now())
	subjects := context["subjects"].([]map[string]any)
	if subjects[0]["installation_id"] != "install-a" || subjects[0]["runtime_assessment"] != "unverified" || len(context["allowed_actions"].([]map[string]any)) != 0 {
		t.Fatal(context)
	}
}

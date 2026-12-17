package hostagent

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func changeHistoryRead(t *testing.T, agent *Agent, query string) ([]changeRecord, int) {
	t.Helper()
	writer := httptest.NewRecorder()
	agent.serveV1(writer, httptest.NewRequest("GET", "/api/v1/changes?"+query, nil), nil)
	var page struct {
		Items []changeRecord `json:"items"`
		Total int            `json:"total"`
	}
	if writer.Code != 200 || json.Unmarshal(writer.Body.Bytes(), &page) != nil || page.Items == nil {
		t.Fatalf("unexpected history response %d %s", writer.Code, writer.Body.String())
	}
	return page.Items, page.Total
}

func TestHistoryBindsReleaseToOriginalAndPreservesItAfterReplacement(t *testing.T) {
	agent, runner, request := portAgent(t)
	request.Permanent, request.TTL = true, 0
	first := lifecycleConfirm(t, agent, request, runner)
	rows, _ := changeHistoryRead(t, agent, "")
	if len(rows) != 1 || rows[0].Recovery == nil || rows[0].Recovery.RecoveryOf != first.ID || rows[0].Current != "configured" {
		t.Fatal(rows)
	}
	release := lifecycleConfirm(t, agent, ActionRequest{Kind: "release_port", RestrictionID: first.RestrictionID}, runner)
	second := lifecycleConfirm(t, agent, request, runner)
	rows, total := changeHistoryRead(t, agent, "origin=manual")
	byID := map[string]changeRecord{}
	for _, row := range rows {
		byID[row.ID] = row
	}
	if total != 3 || byID[first.ID].Current != "released" || byID[first.ID].Related != release.ID || byID[first.ID].Result != "applied" || byID[first.ID].Recovery != nil || byID[release.ID].Related != first.ID || byID[second.ID].Recovery == nil || byID[second.ID].Recovery.RecoveryOf != second.ID {
		t.Fatal(rows)
	}
	policies := agent.portPolicyViews(time.Now())
	if len(policies) != 1 || len(policies[0].ManagementSources) != len(agent.config.ManagementAllowlist) || policies[0].ID != second.ID {
		t.Fatal(policies)
	}
}

func TestHistorySeparatesExecutedActionsFromReviewAndRuleReuse(t *testing.T) {
	agent, _ := actionAgent(t)
	now := time.Now().UTC()
	agent.state.Actions = []ActionReceipt{
		{ID: "review", Kind: "emergency_review", Origin: "ai", Status: "applied"},
		{ID: "triage", Kind: "resolve", Origin: "manual", Status: "applied"},
		{ID: "confirmed", Kind: "block", Origin: "manual", Status: "failed", ConversationID: "chat", SuggestionID: "suggestion"},
		{ID: "auto", Kind: "kill_process", Origin: "autonomous", Status: "uncertain", PID: 123},
	}
	agent.state.Alerts = []Alert{{ID: "reused", Kind: "ssh_bruteforce", Action: "blocked", ActionReused: true}, {ID: "actual", Kind: "web_probe", Action: "blocked", Time: now, Expires: now.Add(-time.Minute)}}
	rows, total := changeHistoryRead(t, agent, "")
	if total != 3 {
		t.Fatal(rows)
	}
	for query, id := range map[string]string{"origin=confirmed_ai": "confirmed", "origin=autonomous": "auto", "origin=rule": "actual"} {
		filtered, _ := changeHistoryRead(t, agent, query)
		if len(filtered) != 1 || filtered[0].ID != id || filtered[0].Recovery != nil {
			t.Fatal(query, filtered)
		}
	}
}

func TestHistoryRepairArchiveShowsPartialExecutionButNotPreviewOrPayload(t *testing.T) {
	agent, _ := actionAgent(t)
	agent.sensorRoot = t.TempDir()
	if err := os.MkdirAll(agent.repairArchive(), 0700); err != nil {
		t.Fatal(err)
	}
	for index, op := range []string{"execute", "inspect", "autonomous"} {
		id := strings.Repeat([]string{"a", "b", "c"}[index], 32)
		plan := `{"title":"更新配置","workspace":"/srv/app","changes":[{"content":"do-not-return-body"}],"conversation_id":"chat","suggestion_id":"suggestion"}`
		if err := agent.writeRepair(repairRequest{ID: id, Operation: op, Created: time.Now(), PlanJSON: plan}); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(filepath.Join(agent.repairSpool(), id), filepath.Join(agent.repairArchive(), id)); err != nil {
			t.Fatal(err)
		}
		dir := filepath.Join(agent.repairStatusDir(), "jobs", id)
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		receipt := `{"state":"failed","mutation_started":false,"result_known":true,"effect":"not_started"}`
		if index == 2 {
			receipt = `{"state":"failed","recovery_partial":true,"automatically_restored":true,"backup_id":"backup-evidence"}`
		}
		if err := os.WriteFile(filepath.Join(dir, "receipt.json"), []byte(receipt), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if rows, total := changeHistoryRead(t, agent, "section=repairs"); len(rows) != 0 || total != 0 {
		t.Fatal(rows)
	}
	rows, total := changeHistoryRead(t, agent, "section=archive")
	if total != 3 || len(rows) != 2 || rows[0].Result != "not_started" || rows[0].Origin != "confirmed_ai" || rows[1].Result != "partial" || rows[1].Origin != "autonomous" || rows[1].BackupID != "backup-evidence" {
		t.Fatal(rows)
	}
	raw, _ := json.Marshal(rows)
	if strings.Contains(string(raw), "do-not-return-body") {
		t.Fatal("change feed included file content")
	}
	rows, total = changeHistoryRead(t, agent, "section=archive&page=2&limit=1")
	if total != 3 || len(rows) != 0 {
		t.Fatal("preview shown as an execution", rows)
	}
}

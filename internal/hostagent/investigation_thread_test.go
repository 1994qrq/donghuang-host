package hostagent

import (
	"encoding/json"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"donghuang/internal/inventory"
	"donghuang/internal/vuln"
)

func TestInvestigationFollowupAtCapacityIsPassiveConcurrentAndLinked(t *testing.T) {
	c, model := singleOutputChat(t)
	now := time.Now().UTC()
	parent := Conversation{ID: "old", AutonomyMode: hostAllIn, AutonomyTask: "vulnerability:example:18", Created: now, Updated: now, Subject: ChatRef{Kind: "alert", ID: "al-1"}, Refs: []ChatRef{{Kind: "alert", ID: "al-1"}}, Title: "自主调查 · 示例", Messages: []ChatMessage{{Role: "assistant", Text: "当时只核对了包清单", Suggestions: []ChatSuggestion{{ID: "rec", Title: "文字建议", Status: "open"}}}}}
	c.a.autonomy.Cases = []autonomyCase{{ID: "case", ConversationID: "old", TaskID: parent.AutonomyTask, State: "incomplete", EvidenceGap: "not_collected", Detail: "未采集"}}
	c.a.chatMu.Lock()
	for i := 0; i < maxConversations; i++ {
		c.a.chats = append(c.a.chats, Conversation{ID: "operator-" + itoa(i), Title: "人工", Updated: now.Add(-2 * time.Hour)})
	}
	for i := 0; i < maxConversations-1; i++ {
		c.a.chats = append(c.a.chats, Conversation{ID: itoa(i), AutonomyTask: "vulnerability:example:9", Updated: now.Add(-time.Hour)})
	}
	c.a.chats = append(c.a.chats, parent)
	c.a.chatMu.Unlock()
	const q = `{"text":"240.0.0.142 上一次改了什么？","request_id":"retry-post"}`
	var wg sync.WaitGroup
	ids := make(chan string, 2)
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			code, res := c.call("POST", "/api/v1/conversations/old/followup", q)
			if code != http.StatusOK {
				t.Errorf("followup %d %v", code, res)
				return
			}
			ids <- res["id"].(string)
		}()
	}
	wg.Wait()
	close(ids)
	id := ""
	for v := range ids {
		if id != "" && id != v {
			t.Fatal("duplicate thread")
		}
		id = v
	}
	if id == "" {
		t.FailNow()
	}
	child := c.settled(id)
	if child["read_only"] != true || child["parent_investigation"] != "old" || child["autonomy_task"] != nil || len(child["messages"].([]any)) != 2 {
		t.Fatal(child)
	}
	if got := child["messages"].([]any)[1].(map[string]any); got["suggestions"] != nil {
		t.Fatal(got)
	}
	model.mu.Lock()
	calls := len(model.inputs)
	model.mu.Unlock()
	payload := model.last()
	if calls != 1 || strings.Contains(payload, "240.0.0.142") || strings.Contains(payload, "autonomy_authorization") || strings.Contains(payload, "repair_execution") || !strings.Contains(payload, "当时只核对了包清单") {
		t.Fatal("missing redaction, context, or request deduplication", calls)
	}
	_, original := c.call("GET", "/api/v1/conversations/old", "")
	if original["followup_id"] != id || len(original["messages"].([]any)) != 1 || original["outcome"].(map[string]any)["state"] != "incomplete" {
		t.Fatal(original)
	}
	_, list := c.call("GET", "/api/v1/conversations", "")
	for _, item := range list["items"].([]any) {
		row := item.(map[string]any)
		if row["id"] == "old" && (row["open_suggestions"] != float64(0) || row["investigation_group"] != "vulnerability:example") {
			t.Fatal(row)
		}
	}
	for _, tc := range []struct{ path, body string }{{"/api/v1/conversations/old/suggestions/rec", `{"status":"adopted"}`}, {"/api/v1/actions/preview", `{"kind":"block","conversation_id":"old","suggestion_id":"rec"}`}} {
		status, _ := c.call("POST", tc.path, tc.body)
		if status == 200 || status == 202 {
			t.Fatal(tc.path)
		}
	}
	c.a.chatMu.Lock()
	c.a.loadChats()
	c.a.chatMu.Unlock()
	status, retry := c.call("POST", "/api/v1/conversations/old/followup", q)
	if status != 200 || retry["id"] != id {
		t.Fatal(status, retry)
	}
	model.mu.Lock()
	defer model.mu.Unlock()
	if len(model.inputs) != 1 {
		t.Fatal("restarted client replayed model call")
	}
}

func TestComponentInvestigationNaturalRepeatAndUnselectedChange(t *testing.T) {
	a, p, c := hostAllInTestAgent(t)
	srv, m := fakeChatModel(t, map[string]any{"analysis": "已核对当前版本，无已验证的修复。", "suggestions": []any{}})
	a.config.AI = modelConfig(srv.URL + "/v1/chat/completions").AI
	a.config.AI.Routes.Analysis = []string{"spare"}
	if err := a.SetModelKey("spare", "isolated-fake-key"); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	a.inventory.Status = "ready"
	a.inventory.CollectedAt = now
	a.inventory.Packages = []inventory.Package{{Name: "example", Architecture: "x86_64", Version: "1"}}
	for i := 0; i < 29; i++ {
		a.vulnState.Findings = append(a.vulnState.Findings, vuln.Finding{ID: itoa(100 + i), Vulnerability: "issue" + itoa(i), SourcePackage: "src", Component: "example", Installed: "1", Status: "affected", Severity: "high", Ecosystem: "alinux"})
		if i%4 == 0 {
			// These remain applicable while affected, but fall outside the high-risk
			// unknown set during an outage, matching the changing production counts.
			a.vulnState.Findings[len(a.vulnState.Findings)-1].Severity = "unknown"
		}
	}
	setup := func(at time.Time) {
		a.reconcileAutonomyTasksLocked(at)
		for i := range a.autonomy.Tasks {
			if a.autonomy.Tasks[i].Kind != "vulnerability" {
				a.autonomy.Tasks[i].NextDue = at.Add(7 * 24 * time.Hour)
			}
		}
	}
	count := func() int { m.mu.Lock(); defer m.mu.Unlock(); return len(m.inputs) }
	wait := func() {
		t.Helper()
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); {
			a.chatMu.Lock()
			n := a.chatRunning
			a.chatMu.Unlock()
			if n == 0 {
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatal("model did not finish")
	}
	setup(now)
	a.scheduleHostAutonomyLocked(c, p, now, false)
	wait()
	if count() != 1 || len(a.autonomy.Cases) != 1 {
		t.Fatal("did not use one real model endpoint", count(), a.autonomy.Cases)
	}
	x := &a.autonomy.Cases[0]
	a.consumeAutonomyReply(x, c, p, time.Now().UTC())
	if x.State != "incomplete" || x.EvidenceGap != "inventory_only" {
		t.Fatal(x.State, x.Detail)
	}
	var sent map[string]any
	if json.Unmarshal([]byte(m.last()), &sent) != nil {
		t.Fatal("model input invalid")
	}
	results := sent["investigation"].(map[string]any)["results"].([]any)
	if len(results) != 1 {
		t.Fatal("first answer did not get native package facts", results)
	}
	a.syncAutonomyTaskResultsLocked(now, c.Interval)
	if a.saveAutonomyLocked() != nil {
		t.Fatal("save")
	}
	a.autonomy = autonomyStore{}
	a.loadAutonomy()
	a.autonomyTaskInputs = nil
	slices.Reverse(a.vulnState.Findings)
	for i := range a.vulnState.Findings {
		a.vulnState.Findings[i].LastSeen = now.Add(time.Hour)
	}
	a.vulnEvidenceGeneration++
	at := now.Add(48 * time.Hour)
	setup(at)
	a.scheduleHostAutonomyLocked(c, p, at, false)
	wait()
	if count() != 1 || len(a.autonomy.Cases) != 1 {
		t.Fatal("reordered identical scan after restart consumed model call", count())
	}
	// A source outage/restoration used to overwrite the inspected fingerprint
	// with a temporary unknown result, then start the same investigation again.
	for cycle := 0; cycle < 3; cycle++ {
		at = at.Add(time.Hour)
		for i := range a.vulnState.Findings {
			a.vulnState.Findings[i].Status, a.vulnState.Findings[i].ReasonCode = "unknown", "feed_unavailable"
		}
		a.vulnEvidenceGeneration++
		setup(at)
		a.scheduleHostAutonomyLocked(c, p, at, false)
		if count() != 1 || len(a.autonomy.Cases) != 1 {
			t.Fatal("source outage called the model", cycle, count())
		}
		if a.saveAutonomyLocked() != nil {
			t.Fatal("save source gap")
		}
		a.autonomy = autonomyStore{}
		a.loadAutonomy()
		a.autonomyTaskInputs = nil
		at = at.Add(time.Hour)
		for i := range a.vulnState.Findings {
			a.vulnState.Findings[i].Status, a.vulnState.Findings[i].ReasonCode = "affected", ""
		}
		a.vulnEvidenceGeneration++
		setup(at)
		a.scheduleHostAutonomyLocked(c, p, at, false)
		if count() != 1 || len(a.autonomy.Cases) != 1 {
			t.Fatal("restored identical evidence called the model", cycle, count())
		}
	}
	// ID 128 was outside the prior eight. Its new fix must still open a case.
	a.vulnState.Findings[0].Fixed = "2"
	a.vulnEvidenceGeneration++
	at = at.Add(time.Minute)
	setup(at)
	a.scheduleHostAutonomyLocked(c, p, at, false)
	wait()
	if count() != 2 || len(a.autonomy.Cases) != 2 {
		t.Fatal("material non-sample change missed", count())
	}
	// Evidence changes while the reply is outstanding; never hand it to an executor.
	a.vulnState.Findings[0].Fixed = "3"
	a.vulnEvidenceGeneration++
	setup(at.Add(time.Second))
	last := &a.autonomy.Cases[1]
	a.consumeAutonomyReply(last, c, p, time.Now().UTC())
	if last.State != "superseded" || last.JobID != "" {
		t.Fatal(last)
	}
}

func TestComponentTechnicalRetryIsBoundedAndEvidenceGapsDoNotRetry(t *testing.T) {
	now := time.Now().UTC()
	for _, technical := range []bool{true, false} {
		task := autonomyTask{ID: "vulnerability:test:component", Component: &componentScope{Total: 1}, Fingerprint: "same", Kind: "vulnerability", LastCaseID: "c"}
		a := &Agent{}
		a.autonomy.Cases = []autonomyCase{{ID: "c", State: "failed", TechnicalFailure: technical, TaskFingerprint: "same"}}
		a.autonomy.Tasks = []autonomyTask{task}
		for i := 0; i < 3; i++ {
			a.autonomy.Tasks[0].State = "investigating"
			a.syncAutonomyTaskResultsLocked(now, 300)
			got := a.autonomy.Tasks[0]
			if eligibleAutonomyTask(got, now) || eligibleAutonomyTask(got, now.Add(24*time.Hour)) != (technical && i < 2) {
				t.Fatal(i, technical, got)
			}
		}
	}
}

func TestComponentAdviceContinuesOnceIntoAuthorizedPackageQueue(t *testing.T) {
	a, p, c := hostAllInTestAgent(t)
	srv, m := fakeChatModel(t, map[string]any{"analysis": "仅提交候选计划，结果以执行器回执为准。", "suggestions": []map[string]any{{"title": "维护软件包", "repair_plan": RepairPlan{Title: "升级示例包", RollbackBoundary: "不承诺版本降级", PackageAction: &RepairPackageAction{Operation: "upgrade", Manager: "auto", Packages: []RepairPackage{{Name: "expat", InstalledVersion: "1.0"}}}}}}})
	m.script = []string{`{"analysis":"安装清单已核对；考虑升级。","suggestions":[{"title":"升级组件","detail":"目前仅为建议。"}]}`}
	a.config.AI = modelConfig(srv.URL + "/v1/chat/completions").AI
	a.config.AI.Routes.Analysis = []string{"spare"}
	if err := a.SetModelKey("spare", "fixture-test-secret"); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	a.inventory.Status = "ready"
	a.inventory.CollectedAt = now
	a.inventory.Packages = []inventory.Package{{Name: "expat", Version: "1.0", Architecture: "amd64"}}
	a.vulnState.Findings = []vuln.Finding{{ID: "fixture", Vulnerability: "fixture", Component: "expat", SourcePackage: "expat", Ecosystem: "debian", Status: "affected", Severity: "high", Installed: "1.0", Fixed: "1.1"}}
	a.reconcileAutonomyTasksLocked(now)
	a.scheduleHostAutonomyLocked(c, p, now, false)
	if len(a.autonomy.Cases) != 1 {
		t.Fatal(a.autonomy.Status)
	}
	x := &a.autonomy.Cases[0]
	wait := func() {
		t.Helper()
		for until := time.Now().Add(3 * time.Second); time.Now().Before(until); {
			a.chatMu.Lock()
			n := a.chatRunning
			a.chatMu.Unlock()
			if n == 0 {
				return
			}
			time.Sleep(time.Millisecond * 5)
		}
		t.Fatal("no reply")
	}
	wait()
	a.consumeAutonomyReply(x, c, p, time.Now().UTC())
	if x.Revisions != 1 || x.State != "investigating" {
		t.Fatal(x.State, x.Detail)
	}
	wait()
	a.consumeAutonomyReply(x, c, p, time.Now().UTC())
	if x.State != "submitted" || x.JobID == "" {
		t.Fatal(x.State, x.Detail)
	}
	job, _, err := a.readRepair(x.JobID)
	if err != nil || job.Operation != "autonomous" {
		t.Fatal(err, job.Operation)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.inputs) != 2 {
		t.Fatalf("expected exactly one follow-through, got %d calls", len(m.inputs))
	}
}

func TestChatCapacityOnlyRefusesNewAdmission(t *testing.T) {
	c, _ := singleOutputChat(t)
	a := c.a
	for i := 0; i < maxConversations; i++ {
		a.chats = append(a.chats, Conversation{ID: itoa(i), AutonomyMode: hostAllIn, Pending: true})
	}
	a.chats = append(a.chats, Conversation{ID: "new", AutonomyMode: hostAllIn, Pending: true})
	if err := a.saveChatListLocked(true); err == nil {
		t.Fatal("admitted too many live cases")
	}
	a.chats = a.chats[:maxConversations]
	a.chats[0].Messages = []ChatMessage{{Role: "assistant", Text: "completed"}}
	if err := a.persistChatsLocked(); err != nil {
		t.Fatal(err)
	}
	a.loadChats()
	if a.chatIndexLocked("0") < 0 || len(a.chats) != maxConversations {
		t.Fatal("lost in-flight chat")
	}
}

func TestComponentFullAutomaticHistoryWaitsWithoutChargingAnyCase(t *testing.T) {
	a, p, c := hostAllInTestAgent(t)
	now := time.Now().UTC()
	a.autonomy.Tasks = []autonomyTask{{ID: "vulnerability:pkg:component", Kind: "vulnerability", State: "queued", Component: &componentScope{Total: 1}}}
	for i := 0; i < maxConversations; i++ {
		a.chats = append(a.chats, Conversation{ID: itoa(i), AutonomyMode: hostAllIn, Pending: true})
	}
	a.scheduleHostAutonomyLocked(c, p, now, false)
	if len(a.autonomy.Cases) != 0 || a.autonomy.Tasks[0].State != "queued" || a.autonomy.Tasks[0].Retries != 0 || !strings.Contains(a.autonomy.Status, "空间暂满") {
		t.Fatal(a.autonomy.Status, a.autonomy.Tasks, a.autonomy.Cases)
	}
	a.chats[0].Pending = false
	a.autonomy.Cases = []autonomyCase{{ID: "settled", ConversationID: "0", State: "incomplete"}}
	if !a.automaticChatSpaceLocked() {
		t.Fatal("space did not recover when native case ended")
	}
}

func TestComponentDeferredAdmissionAndChatStorageRecovery(t *testing.T) {
	a, p, c := hostAllInTestAgent(t)
	now := time.Now().UTC()
	task := autonomyTask{ID: "vulnerability:sample:component", Kind: "vulnerability", State: "queued", Fingerprint: "one", Component: &componentScope{Total: 1}, Refs: []ChatRef{taskRef("vulnerability", "v", "sample")}}
	a.autonomy.Tasks = []autonomyTask{task}
	a.chatRunning = maxChatRepliesInRuns
	a.scheduleHostAutonomyLocked(c, p, now, false)
	if len(a.autonomy.Cases) != 0 || a.autonomy.Tasks[0].Retries != 0 || a.autonomy.Tasks[0].State != "queued" {
		t.Fatal("local capacity recorded as model failure", a.autonomy)
	}
	a.chatRunning = 0
	if err := os.Mkdir(a.chatFile(), 0700); err != nil {
		t.Fatal(err)
	}
	a.scheduleHostAutonomyLocked(c, p, now.Add(2*time.Minute), false)
	failed := a.autonomy.Tasks[0]
	if len(a.autonomy.Cases) != 1 || !a.autonomy.Cases[0].TechnicalFailure || !failed.RetryPending || failed.Retries != 1 || failed.State != "incomplete" || a.chatRunning != 0 {
		t.Fatal("undurable chat did not release slot and back off", failed, a.autonomy.Cases)
	}
	if err := os.Remove(a.chatFile()); err != nil {
		t.Fatal(err)
	}
	a.scheduleHostAutonomyLocked(c, p, failed.NextDue.Add(time.Second), false)
	if len(a.autonomy.Cases) != 2 || a.autonomy.Cases[1].State != "investigating" {
		t.Fatal("restored local storage was not retried", a.autonomy.Status)
	}
	for until := time.Now().Add(3 * time.Second); time.Now().Before(until); {
		a.chatMu.Lock()
		n := a.chatRunning
		a.chatMu.Unlock()
		if n == 0 {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("investigation did not settle")
}

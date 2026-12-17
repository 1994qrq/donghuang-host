package hostagent

import (
	"encoding/json"
	"strings"
	"testing"

	"donghuang/internal/intelligence"
	"donghuang/internal/storage"
)

func singleOutputChat(t *testing.T) (chatHarness, *chatModel) {
	t.Helper()
	c, m, _ := chatSetup(t, goodReply)
	c.a.config.AI.Routes.Analysis = []string{"spare"}
	return c, m
}

func lastOutput(t *testing.T, c chatHarness) map[string]any {
	t.Helper()
	_, conv := c.call("POST", "/api/v1/conversations", `{"kind":"alert","id":"al-1"}`)
	conv = c.settled(conv["id"].(string))
	msgs := conv["messages"].([]any)
	return msgs[len(msgs)-1].(map[string]any)
}

func TestChatOutputRecoveryReusesCompletedLookups(t *testing.T) {
	c, m := singleOutputChat(t)
	m.script = []string{`{"investigate":[{"tool":"listeners"}]}`, `{"analysis":{{]}`}
	reply := lastOutput(t, c)
	if reply["error"] != nil || len(reply["checks"].([]any)) != 1 {
		t.Fatalf("lookup or answer lost: %+v", reply)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.inputs) != 3 {
		t.Fatalf("want one extra model attempt, got %d", len(m.inputs))
	}
	if m.inputs[1] != m.inputs[2] {
		t.Fatal("recovery must reuse exactly the completed lookup payload")
	}
	attempts := reply["model_attempts"].([]any)
	if len(attempts) != 3 || attempts[2].(map[string]any)["recovery"] != true {
		t.Fatal("missing recovery receipt", attempts)
	}
}

func TestChatOutputRecoveryIsOncePerWholeAnswer(t *testing.T) {
	c, m := singleOutputChat(t)
	m.script = []string{`{"analysis":{{]}`, `{"investigate":[{"tool":"listeners"}]}`, `{"analysis":{{]}`}
	reply := lastOutput(t, c)
	if reply["failure_code"] != "output_json" || len(reply["checks"].([]any)) != 1 {
		t.Fatal(reply)
	}
	m.mu.Lock()
	calls := len(m.inputs)
	m.mu.Unlock()
	if calls != 3 {
		t.Fatalf("recovery repeated in a later round: %d calls", calls)
	}
}

func TestChatOutputLengthRecoveryIsBounded(t *testing.T) {
	c, m := singleOutputChat(t)
	m.finishReasons = []string{"length", "stop"}
	reply := lastOutput(t, c)
	if reply["error"] != nil {
		t.Fatal(reply)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.budgets) != 2 || m.budgets[0] != 4000 || m.budgets[1] != intelligence.MaxJSONOutputTokens {
		t.Fatal(m.budgets)
	}
	if reply["model_attempts"].([]any)[0].(map[string]any)["failure_code"] != "output_token_limit" {
		t.Fatal(reply)
	}
}

func TestChatOutputFailurePersistsWithoutResponseFragments(t *testing.T) {
	c, m := singleOutputChat(t)
	marker := "PRIVATE_MODEL_OUTPUT_MUST_NOT_BE_RETAINED"
	m.reply = `{"analysis":` + marker + `}`
	reply := lastOutput(t, c)
	if reply["failure_code"] != "output_json" {
		t.Fatal(reply)
	}
	stored, err := storage.ReadStateJSON(c.a.chatFile(), 16<<20)
	if err != nil || strings.Contains(string(stored), marker) || !strings.Contains(string(stored), `"failure_code": "output_json"`) && !strings.Contains(string(stored), `"failure_code":"output_json"`) {
		t.Fatal("unsafe or missing durable failure receipt", err)
	}
	_, recent, _ := c.a.meter.Snapshot()
	for _, call := range recent {
		if strings.Contains(call.Error, marker) {
			t.Fatal("meter retained model response")
		}
	}
	var conversations []Conversation
	if json.Unmarshal(stored, &conversations) != nil || len(conversations[0].Messages[len(conversations[0].Messages)-1].ModelAttempts) != 2 {
		t.Fatal("attempt receipt did not survive serialization")
	}
}

func TestChatOutputRecoveryRespectsLimitsAndNonOutputFailures(t *testing.T) {
	for _, scenario := range []string{"quota", "http", "body", "refusal"} {
		t.Run(scenario, func(t *testing.T) {
			c, m := singleOutputChat(t)
			want := ""
			switch scenario {
			case "quota":
				m.reply = `{"analysis":{{]}`
				for i := range c.a.config.AI.Models {
					if c.a.config.AI.Models[i].ID == "spare" {
						c.a.config.AI.Models[i].PerMinute = 1
					}
				}
				want = "request_budget"
			case "http":
				m.statuses = []int{503}
				want = "model_transient"
			case "body":
				m.reply = strings.Repeat(" ", 66000) + `{"analysis":"a"}`
				want = "output_body_limit"
			case "refusal":
				m.finishReasons = []string{"content_filter"}
				want = "model_refused"
			}
			reply := lastOutput(t, c)
			if reply["failure_code"] != want {
				t.Fatal(reply)
			}
			m.mu.Lock()
			count := len(m.inputs)
			m.mu.Unlock()
			if count != 1 {
				t.Fatalf("unexpected automatic retry: %d", count)
			}
		})
	}
}

func TestChatOutputMixedFallbackFailureDoesNotRecover(t *testing.T) {
	c, m := singleOutputChat(t)
	c.a.mu.Lock()
	chain := c.a.chainLocked(purposeAnalysis)
	c.a.mu.Unlock()
	p := chain[0]
	other := p
	other.Profile, other.Model = "other-profile", "other-model"
	m.reply, m.statuses = `{"analysis":{{]}`, []int{200, 503}
	session := chatOutputSession{}
	_, _, err := session.ask(c.a, []intelligence.Provider{p, other}, map[string]any{}, 0)
	if err == nil || session.recoveryUsed || len(session.attempts) != 2 {
		t.Fatal("mixed failures must not qualify for format recovery", err, session.attempts)
	}
}

func TestChatOutputSkippedBudgetRetainsPriorFailure(t *testing.T) {
	c, m := singleOutputChat(t)
	c.a.mu.Lock()
	chain := c.a.chainLocked(purposeAnalysis)
	c.a.mu.Unlock()
	p := chain[0]
	other := p
	other.Profile, other.Model, other.PerMinute = "limited-profile", "limited-model", 1
	if !c.a.providerBudget.Reserve(other.BudgetName(), 1) {
		t.Fatal("fixture budget")
	}
	m.reply = `{"analysis":{{]}`
	session := chatOutputSession{}
	_, _, err := session.ask(c.a, []intelligence.Provider{p, other}, map[string]any{}, 0)
	if err != errChatBudget || session.recoveryUsed || len(session.attempts) != 1 || session.attempts[0].FailureCode != "output_json" {
		t.Fatal("quota stop lost actual failure receipt", err, session.attempts)
	}
}

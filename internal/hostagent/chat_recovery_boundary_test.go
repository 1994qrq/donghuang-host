package hostagent

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestManualFollowupCannotResumeAutonomousRun(t *testing.T) {
	c, model := singleOutputChat(t)
	old := Conversation{ID: "old", Created: time.Now(), Updated: time.Now(), AutonomyMode: hostAllIn, AutonomyTask: "missing", Subject: ChatRef{Kind: "alert", ID: "al-1"}, Refs: []ChatRef{{Kind: "alert", ID: "al-1"}}, Messages: []ChatMessage{{Role: "assistant", Error: "legacy", FailureCode: "model_output"}}}
	c.a.chatMu.Lock()
	c.a.chats = append(c.a.chats, old)
	c.a.chatMu.Unlock()
	for _, route := range []string{"retry", "messages"} {
		status, out := c.call("POST", "/api/v1/conversations/old/"+route, `{"text":"继续"}`)
		if status != 409 || out["code"] != "autonomy_thread_managed" {
			t.Fatal(status, out)
		}
	}
	request := `{"kind":"alert","id":"al-1","read_only":true}`
	status, preview := c.call("POST", "/api/v1/conversations/preview", request)
	if status != 200 || len(preview["existing"].([]any)) != 0 {
		t.Fatal(status, preview)
	}
	if len(model.inputs) != 0 {
		t.Fatal("preview or rejected follow-up invoked a model")
	}
	status, conversation := c.call("POST", "/api/v1/conversations", request)
	if status != 200 || conversation["id"] == old.ID {
		t.Fatal(status, conversation)
	}
	conversation = c.settled(conversation["id"].(string))
	if conversation["read_only"] != true || conversation["autonomy_mode"] != nil || conversation["autonomy_task"] != nil || conversation["autonomy_scope"] != nil {
		t.Fatal(conversation)
	}
	reply := conversation["messages"].([]any)[1].(map[string]any)
	if reply["suggestions"] != nil || reply["error"] != nil || reply["text"] == "" {
		t.Fatal(reply)
	}
	payload := model.last()
	if strings.Contains(payload, "autonomy_authorization") || strings.Contains(payload, "repair_execution") || strings.Contains(payload, `"tool":"http_get"`) {
		t.Fatal("incorrect read-only capabilities")
	}
	_, original := c.call("GET", "/api/v1/conversations/old", "")
	if original["pending"] != false || len(original["messages"].([]any)) != 1 {
		t.Fatal(original)
	}
	status, _ = c.call("POST", "/api/v1/conversations", `{"kind":"alert","id":"gone","read_only":true}`)
	if status == 200 {
		t.Fatal("missing reference accepted")
	}
}

func TestReadOnlyChatRejectsActiveProbeBeforeDispatch(t *testing.T) {
	c, model := singleOutputChat(t)
	model.script = []string{`{"investigate":[{"tool":"port_probe","port":80}]}`}
	_, conv := c.call("POST", "/api/v1/conversations", `{"kind":"alert","id":"al-1","read_only":true}`)
	conv = c.settled(conv["id"].(string))
	reply := conv["messages"].([]any)[1].(map[string]any)
	if reply["failure_code"] != "read_only_tool" || reply["checks"] != nil || len(reply["model_attempts"].([]any)) != 1 {
		t.Fatal(reply)
	}
}

func TestLocalChatFailurePreservesClassification(t *testing.T) {
	err := fmt.Errorf("context: %w", localChatFailure{"autonomy_target_unavailable", "目标已变化"})
	if chatFailureCode(err) != "autonomy_target_unavailable" || chatFailure(err) != "目标已变化" {
		t.Fatal(chatFailureCode(err), chatFailure(err))
	}
}

func TestAutonomyContextRequiresCurrentAuthorizationAndTarget(t *testing.T) {
	a, policy, control := hostAllInTestAgent(t)
	conversation := Conversation{AutonomyMode: hostAllIn, AutonomyTask: "alert:case"}
	aliases := newAliaser(nil, nil)
	_, err := a.hostAutonomyModelContext(conversation, aliases, control, policy, nil)
	if chatFailureCode(err) != "autonomy_target_unavailable" {
		t.Fatal(err)
	}
	a.autonomy.Tasks = []autonomyTask{{ID: conversation.AutonomyTask, Kind: "alert", Label: "test"}}
	authority, err := a.autonomyModelContext(conversation, aliases)
	if err != nil || !strings.Contains(mustJSON(authority), `"mode":"host_all_in"`) {
		t.Fatal(authority, err)
	}
	control.Enabled = false
	_, err = a.hostAutonomyModelContext(conversation, aliases, control, policy, nil)
	if chatFailureCode(err) != "autonomy_authorization_unavailable" {
		t.Fatal(err)
	}
	if !(Conversation{AutonomyScope: "service"}).autonomous() {
		t.Fatal("scoped conversation misidentified as manual")
	}
}

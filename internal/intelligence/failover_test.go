package intelligence

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

type reply struct {
	status  int
	body    string
	content string
	finish  string
	refusal string
}

// modelServer answers every chat request with the same canned reply and counts
// the calls it received.
func modelServer(t *testing.T, r reply) (*httptest.Server, *int) {
	t.Helper()
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		if r.status != 0 {
			w.WriteHeader(r.status)
			_, _ = w.Write([]byte(r.body))
			return
		}
		finish := r.finish
		if finish == "" {
			finish = "stop"
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{"finish_reason": finish, "message": map[string]string{"content": r.content, "refusal": r.refusal}}}})
	}))
	t.Cleanup(server.Close)
	return server, &calls
}

type verdict struct {
	Service string   `json:"service"`
	Notes   []string `json:"notes"`
}

func TestChatJSONRepairsSurfaceFaultsButKeepsTheSchema(t *testing.T) {
	for name, content := range map[string]string{
		"code fence":     "```json\n{\"service\":\"ssh\"}\n```",
		"sentence":       "Here is the result:\n{\"service\":\"ssh\"}\nLet me know if you need more.",
		"trailing comma": `{"service":"ssh","notes":["a",],}`,
		"raw line break": "{\"service\":\"ssh\",\"notes\":[\"line one\nline two\"]}",
		"bare quotes":    `{"service":"ssh","notes":["he said "ok" twice"]}`,
	} {
		server, _ := modelServer(t, reply{content: content})
		var out verdict
		if err := ChatJSON(context.Background(), NewHTTPClient(), Provider{Endpoint: server.URL, TimeoutMS: 1000}, "fixture", nil, &out, 100); err != nil || out.Service != "ssh" {
			t.Fatalf("%s: a surface fault must be repaired: %v %+v", name, err, out)
		}
	}
	// Repair never widens what a reply may say.
	server, _ := modelServer(t, reply{content: "```json\n{\"service\":\"ssh\",\"run\":\"rm -rf /\"}\n```"})
	var out verdict
	if err := ChatJSON(context.Background(), NewHTTPClient(), Provider{Endpoint: server.URL, TimeoutMS: 1000}, "fixture", nil, &out, 100); err == nil || err.Error() != "model returned unexpected JSON fields" || out.Service != "" {
		t.Fatal("an unexpected field must still be rejected, leaving the target untouched", err, out)
	}
}

func TestRefusalsAreTheirOwnFailureKind(t *testing.T) {
	for name, r := range map[string]reply{
		"content filter finish": {content: "", finish: "content_filter"},
		"refusal field":         {content: "", refusal: "I can't help with that."},
		"declined in English":   {content: "I'm sorry, but I can't assist with analysing this exploit."},
		"declined in Chinese":   {content: "抱歉，我无法协助处理这类安全相关的请求。"},
		"provider review":       {status: 400, body: `{"error":{"code":"content_policy_violation","message":"flagged"}}`},
		"provider review 403":   {status: 403, body: `{"error":{"message":"输入内容触发安全审核"}}`},
	} {
		server, _ := modelServer(t, r)
		var out verdict
		err := ChatJSON(context.Background(), NewHTTPClient(), Provider{Endpoint: server.URL, TimeoutMS: 1000}, "fixture", nil, &out, 100)
		if FailureKind(err) != "refused" {
			t.Fatalf("%s: want a refusal, got %v (%s)", name, err, FailureKind(err))
		}
	}
	for name, want := range map[string]struct {
		r    reply
		kind string
	}{
		"bad request":  {reply{status: 400, body: `{"error":{"message":"max_tokens is too large"}}`}, "request"},
		"bad key":      {reply{status: 401, body: `{"error":"invalid api key"}`}, "hard"},
		"plain prose":  {reply{content: "The service looks like ssh."}, "output"},
		"server error": {reply{status: 503, body: "content safety backend unavailable"}, "transient"},
	} {
		server, _ := modelServer(t, want.r)
		var out verdict
		err := ChatJSON(context.Background(), NewHTTPClient(), Provider{Endpoint: server.URL, TimeoutMS: 1000}, "fixture", nil, &out, 100)
		if FailureKind(err) != want.kind {
			t.Fatalf("%s: want %s, got %v (%s)", name, want.kind, err, FailureKind(err))
		}
	}
	// A refusal says nothing about the model's health.
	m := NewMeter()
	for i := 0; i < 5; i++ {
		m.Record(Call{Profile: "a", Kind: "refused", Error: "model refused: content review"})
	}
	if !m.Available("a") {
		t.Fatal("refusals must not open the breaker")
	}
}

func TestFailoverOffersTheCallToTheNextModel(t *testing.T) {
	refusing, refusedCalls := modelServer(t, reply{content: "I'm sorry, I can't help with that."})
	broken, brokenCalls := modelServer(t, reply{content: `{"service":`})
	good, goodCalls := modelServer(t, reply{content: `{"service":"ssh"}`})
	m := NewMeter()
	budget := &Budget{}
	spare := Provider{Endpoint: good.URL, Model: "spare", Profile: "spare", Secret: "k", TimeoutMS: 1000, PerMinute: 1, Meter: m, Budget: budget}
	middle := Provider{Endpoint: broken.URL, Model: "middle", Profile: "middle", Secret: "k", TimeoutMS: 1000, PerMinute: 5, Meter: m, Budget: budget, Fallback: &spare}
	first := Provider{Endpoint: refusing.URL, Model: "first", Profile: "first", Secret: "k", TimeoutMS: 1000, PerMinute: 5, Meter: m, Fallback: &middle}

	var out verdict
	model, err := ChatJSONModel(context.Background(), NewHTTPClient(), first, "fixture", nil, &out, 100)
	if err != nil || model != "spare" || out.Service != "ssh" || *refusedCalls != 1 || *brokenCalls != 1 || *goodCalls != 1 {
		t.Fatal("the call must walk the chain to the model that answers", err, model, out, *refusedCalls, *brokenCalls, *goodCalls)
	}
	_, recent, _ := m.Snapshot()
	if len(recent) != 3 || recent[0].Profile != "spare" || !recent[0].OK || recent[2].Kind != "refused" || recent[1].Kind != "output" {
		t.Fatalf("every attempt is metered under the model that made it: %+v", recent)
	}

	// The spare's budget is one call a minute and is now spent: the caller is
	// told why its preferred model failed, and the spare is not called.
	out = verdict{}
	_, err = ChatJSONModel(context.Background(), NewHTTPClient(), first, "fixture", nil, &out, 100)
	if FailureKind(err) != "refused" || *goodCalls != 1 || out.Service != "" {
		t.Fatal("a fallback without budget is skipped and the first error reported", err, *goodCalls)
	}

	// A fallback that is cooling down or has no key is skipped too.
	fresh := &Budget{}
	spare.Budget, middle.Budget = fresh, fresh
	m.Record(Call{Profile: "spare", Kind: "hard", Error: "provider status 401"})
	keyless := spare
	keyless.Profile, keyless.Secret, keyless.Fallback = "keyless", "", nil
	spare.Fallback = &keyless
	_, err = ChatJSONModel(context.Background(), NewHTTPClient(), first, "fixture", nil, &out, 100)
	if err == nil || *goodCalls != 1 {
		t.Fatal("cooling or keyless fallbacks must not be called", err, *goodCalls)
	}

	// ChatLenient walks the same chain.
	m.Reset("spare")
	spare.Budget = &Budget{}
	spare.Fallback = nil
	first.Fallback = &spare
	got := ""
	err = ChatLenient(context.Background(), NewHTTPClient(), first, "fixture", nil, 100, func(content string) error {
		var v verdict
		if json.Unmarshal([]byte(JSONBody(content)), &v) != nil || v.Service == "" {
			return errTrailing
		}
		got = v.Service
		return nil
	})
	if err != nil || got != "ssh" {
		t.Fatal("a declined conversation reply moves to the next model", err, got)
	}
}

func TestDeclinedNeedsNoJSONObject(t *testing.T) {
	if Declined(`{"analysis":"抱歉，证据不足，无法提供结论"}`) {
		t.Fatal("an answer that apologises inside its JSON is an answer")
	}
	if !Declined("对不起，我不能帮助完成这个请求。") || Declined("The host runs nginx.") {
		t.Fatal("refusal phrases decide only when no JSON object came back")
	}
}

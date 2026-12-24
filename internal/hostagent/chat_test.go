package hostagent

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"donghuang/internal/inventory"
	"donghuang/internal/vuln"
)

type chatModel struct {
	mu     sync.Mutex
	inputs []string
	system string // the instructions of the last call
	reply  string
	// script, when set, is answered in order before reply takes over.
	script        []string
	finishReasons []string
	statuses      []int
	budgets       []int
}

func fakeChatModel(t *testing.T, reply map[string]any) (*httptest.Server, *chatModel) {
	t.Helper()
	m := &chatModel{}
	b, _ := json.Marshal(reply)
	m.reply = string(b)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			MaxTokens int `json:"max_tokens"`
			Messages  []struct {
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		m.mu.Lock()
		m.inputs = append(m.inputs, req.Messages[len(req.Messages)-1].Content)
		m.system = req.Messages[0].Content
		m.budgets = append(m.budgets, req.MaxTokens)
		content := m.reply
		if len(m.script) > 0 {
			content, m.script = m.script[0], m.script[1:]
		}
		finish, status := "stop", http.StatusOK
		if len(m.finishReasons) > 0 {
			finish, m.finishReasons = m.finishReasons[0], m.finishReasons[1:]
		}
		if len(m.statuses) > 0 {
			status, m.statuses = m.statuses[0], m.statuses[1:]
		}
		m.mu.Unlock()
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]any{"choices": []map[string]any{{"finish_reason": finish, "message": map[string]string{"content": content}}}})
	}))
	t.Cleanup(server.Close)
	return server, m
}

func (m *chatModel) last() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.inputs) == 0 {
		return ""
	}
	return m.inputs[len(m.inputs)-1]
}

type chatHarness struct {
	t     *testing.T
	a     *Agent
	h     http.Handler
	token string
}

func (c chatHarness) call(method, path, body string) (int, map[string]any) {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Host = "127.0.0.1:18083"
	r.Header.Set("Authorization", "Bearer "+c.token)
	w := httptest.NewRecorder()
	c.h.ServeHTTP(w, r)
	out := map[string]any{}
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

func (c chatHarness) settled(id string) map[string]any {
	c.t.Helper()
	for i := 0; i < 200; i++ {
		_, conv := c.call("GET", "/api/v1/conversations/"+id, "")
		if conv["pending"] == false {
			return conv
		}
		time.Sleep(20 * time.Millisecond)
	}
	c.t.Fatal("reply never arrived")
	return nil
}

func chatSetup(t *testing.T, reply map[string]any) (chatHarness, *chatModel, string) {
	t.Helper()
	server, model := fakeChatModel(t, reply)
	c := modelConfig(server.URL + "/v1/chat/completions")
	a := newModelAgent(t, c)
	_ = a.SetModelKey("spare", "key-spare-000")
	root := t.TempDir()
	_ = os.MkdirAll(filepath.Join(root, "etc"), 0700)
	_ = os.WriteFile(filepath.Join(root, "etc", "passwd"), []byte("root:x:0:0::/root:/bin/bash\ndevuser:x:1000:1000::/home/devuser:/bin/bash\n"), 0600)
	now := time.Now().UTC()
	a.mu.Lock()
	a.sensorRoot = root
	a.state.Events = append(a.state.Events, Event{ID: "ev-keys", Kind: "persistence_changed", Time: now, Path: "/home/devuser/.ssh/authorized_keys", Summary: "SSH 授权密钥改变", Detail: "来自 240.0.0.142 的会话之后"})
	a.state.Alerts = append(a.state.Alerts, Alert{ID: "al-1", Kind: "ssh_bruteforce", Source: "240.0.0.142", Severity: "high", Time: now, Summary: "240.0.0.142 连续认证失败", Evidence: []string{"ev-keys"}, Count: 3})
	a.mu.Unlock()
	token := strings.Repeat("t", 40)
	publishTestReadModels(t, a)
	return chatHarness{t: t, a: a, h: Handler(a, token, "127.0.0.1:18083", nil), token: token}, model, a.path
}

var goodReply = map[string]any{
	"title":    "外部地址A 猜密码",
	"analysis": "外部地址A 在猜 账号A 的密码，建议封禁。",
	"suggestions": []map[string]any{
		{"title": "封禁 外部地址A", "detail": "先封禁一小时", "action": map[string]string{"kind": "block", "target": "外部地址A"}},
		{"title": "封禁别的地址", "detail": "", "action": map[string]string{"kind": "block", "target": "240.0.0.8"}},
		{"title": "关机", "detail": "", "action": map[string]string{"kind": "shutdown", "target": "资产1"}},
		{"title": "处理完标记", "detail": "", "action": map[string]string{"kind": "resolve", "target": "告警1"}},
		{"title": "修改 账号A 的密码", "detail": "用 passwd 修改", "action": nil},
	},
}

func TestChatSendsOnlyCodeNamesAndRevealsThemLocally(t *testing.T) {
	c, model, _ := chatSetup(t, goodReply)
	code, conv := c.call("POST", "/api/v1/conversations", `{"kind":"alert","id":"al-1"}`)
	if code != 200 || conv["pending"] != true {
		t.Fatal("create failed", code, conv)
	}
	conv = c.settled(conv["id"].(string))
	sent := model.last()
	for _, secret := range []string{"240.0.0.142", "devuser"} {
		if strings.Contains(sent, secret) {
			t.Fatalf("model input leaked %q: %s", secret, sent)
		}
	}
	if !strings.Contains(sent, "外部地址A") || !strings.Contains(sent, "账号A") || !strings.Contains(sent, "告警1") {
		t.Fatal("model input must carry code names and handles", sent)
	}
	if conv["title"] != "240.0.0.142 猜密码" {
		t.Fatal("AI must name the conversation, shown with the real address", conv["title"])
	}
	msgs := conv["messages"].([]any)
	reply := msgs[len(msgs)-1].(map[string]any)
	if !strings.Contains(reply["text"].(string), "240.0.0.142") || !strings.Contains(reply["text"].(string), "devuser") {
		t.Fatal("console must show real values", reply["text"])
	}
	sg := reply["suggestions"].([]any)
	if len(sg) != 5 {
		t.Fatal("suggestions", sg)
	}
	action := func(i int) map[string]any {
		a, _ := sg[i].(map[string]any)["action"].(map[string]any)
		return a
	}
	if a := action(0); a["kind"] != "block" || a["source"] != "240.0.0.142" || a["target"] != "240.0.0.142" {
		t.Fatal("valid block must resolve to the real source", a)
	}
	if action(1) != nil || action(2) != nil || action(4) != nil {
		t.Fatal("unknown targets, unlisted kinds and manual steps carry no action")
	}
	if a := action(3); a["kind"] != "resolve" || a["alert_id"] != "al-1" {
		t.Fatal("resolve must resolve the alert handle", a)
	}
	sid := sg[0].(map[string]any)["id"].(string)
	if code, out := c.call("POST", "/api/v1/conversations/"+conv["id"].(string)+"/suggestions/"+sid, `{"status":"adopted","note":"已执行封禁"}`); code != 200 || !strings.Contains(mustJSON(out), `"status":"adopted"`) {
		t.Fatal("adopting failed", code, out)
	}
}

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func TestChatContinuesWithLiveStateAndSurvivesRestart(t *testing.T) {
	c, model, statePath := chatSetup(t, goodReply)
	_, conv := c.call("POST", "/api/v1/conversations", `{"kind":"alert","id":"al-1"}`)
	id := conv["id"].(string)
	c.settled(id)
	c.a.mu.Lock()
	c.a.state.ManualBlocks = map[string]time.Time{"240.0.0.142": time.Now().Add(time.Hour)}
	c.a.mu.Unlock()
	if code, out := c.call("POST", "/api/v1/conversations/"+id+"/messages", `{"text":"240.0.0.142 现在封住了吗？devuser 要改密码吗"}`); code != 200 {
		t.Fatal(code, out)
	}
	conv = c.settled(id)
	sent := model.last()
	if strings.Contains(sent, "240.0.0.142") || strings.Contains(sent, "devuser") {
		t.Fatal("the operator's own text must be redacted too", sent)
	}
	var payload struct {
		Situation struct {
			ActiveBlocks []struct {
				Source string `json:"source"`
			} `json:"active_blocks"`
		} `json:"situation"`
		History  []map[string]string `json:"history"`
		Question string              `json:"question"`
	}
	if err := json.Unmarshal([]byte(sent), &payload); err != nil {
		t.Fatal(err)
	}
	if len(payload.Situation.ActiveBlocks) != 1 || payload.Situation.ActiveBlocks[0].Source != "外部地址A" {
		t.Fatal("each turn must see the live block", payload.Situation)
	}
	if !strings.Contains(payload.Question, "外部地址A") || len(payload.History) < 2 {
		t.Fatal("question and history", payload.Question, len(payload.History))
	}
	if n := len(conv["messages"].([]any)); n != 4 {
		t.Fatal("expected two turns", n)
	}

	cfg, _ := c.a.ConfigSnapshot()
	again, err := NewWithConfig(cfg, filepath.Dir(statePath), false, c.a.configPath)
	if err != nil {
		t.Fatal(err)
	}
	again.chatMu.Lock()
	defer again.chatMu.Unlock()
	if len(again.chats) != 1 || again.chats[0].ID != id || len(again.chats[0].Messages) != 4 || again.chats[0].Aliases["外部地址A"] != "240.0.0.142" {
		t.Fatal("conversation lost on restart", again.chats)
	}
	info, err := os.Stat(again.chatFile())
	if err != nil || (info.Mode().Perm()&0077 != 0 && runtimeIsUnix()) {
		t.Fatal("conversation file must be owner-only", err)
	}
}

func runtimeIsUnix() bool { return os.PathSeparator == '/' }

func TestChatInterruptedByRestartSaysSo(t *testing.T) {
	c, _, statePath := chatSetup(t, goodReply)
	c.a.chatMu.Lock()
	c.a.chats = []Conversation{{ID: "c1", Title: "x", Updated: time.Now(), Pending: true, Aliases: map[string]string{}, Messages: []ChatMessage{{ID: "m", Role: "user", Text: "hi"}}}}
	_ = c.a.persistChatsLocked()
	c.a.chatMu.Unlock()
	cfg, _ := c.a.ConfigSnapshot()
	again, err := NewWithConfig(cfg, filepath.Dir(statePath), false, c.a.configPath)
	if err != nil {
		t.Fatal(err)
	}
	if again.chats[0].Pending || again.chats[0].Messages[1].Error == "" {
		t.Fatal("an interrupted reply must be reported, not left pending", again.chats[0])
	}
}

func TestChatRefusesWithoutConsentAndPreviewShowsWhatIsSent(t *testing.T) {
	c, model, _ := chatSetup(t, goodReply)
	code, preview := c.call("POST", "/api/v1/conversations/preview", `{"kind":"alert","id":"al-1"}`)
	if code != 200 || preview["ready"] != true || preview["model"] != "m2" || strings.Contains(mustJSON(preview["payload"]), "240.0.0.142") {
		t.Fatal("preview must show the redacted payload and the serving model", code, preview)
	}
	c.a.mu.Lock()
	c.a.config.AI.AllowEvidenceExport = false
	c.a.mu.Unlock()
	if code, out := c.call("POST", "/api/v1/conversations", `{"kind":"alert","id":"al-1"}`); code == 200 || !strings.Contains(mustJSON(out), "允许发送脱敏证据") {
		t.Fatal("must refuse without consent", code, out)
	}
	if model.last() != "" {
		t.Fatal("nothing may be sent without consent")
	}
	if code, _ := c.call("POST", "/api/v1/conversations", `{"kind":"alert","id":"nope"}`); code == 200 {
		t.Fatal("unknown subject accepted")
	}
}

func TestAnalysisPurposeFollowsVulnerabilityChainUntilSet(t *testing.T) {
	c := modelConfig("https://api.example.com/v1/chat/completions")
	if got := c.AI.Routes.chain(purposeAnalysis); strings.Join(got, ",") != "spare" {
		t.Fatal("analysis must inherit the vulnerability chain", got)
	}
	c.AI.Routes.Analysis = []string{"main"}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if got := c.AI.Routes.chain(purposeAnalysis); strings.Join(got, ",") != "main" {
		t.Fatal("explicit analysis chain ignored", got)
	}
	c.AI.Routes.Analysis = []string{"ghost"}
	if err := c.Validate(); err == nil {
		t.Fatal("analysis chain must reference known models")
	}
}

func TestAliaserKeepsTimesLoopbackAndUnrelatedWords(t *testing.T) {
	z := newAliaser(nil, []string{"devuser"})
	got := z.text("12:01:03 from 192.168.1.5 and 2001:db8::1 to 127.0.0.1, user devuser in /home/devuser/x, not devuserx")
	for _, keep := range []string{"12:01:03", "127.0.0.1", "devuserx"} {
		if !strings.Contains(got, keep) {
			t.Fatal("must keep", keep, got)
		}
	}
	for _, gone := range []string{"192.168.1.5", "2001:db8::1", " devuser ", "/home/devuser/"} {
		if strings.Contains(got, gone) {
			t.Fatal("must hide", gone, got)
		}
	}
	if !strings.Contains(got, "内网地址A") || !strings.Contains(got, "测试地址A") || z.reveal(got) != "12:01:03 from 192.168.1.5 and 2001:db8::1 to 127.0.0.1, user devuser in /home/devuser/x, not devuserx" {
		t.Fatal("round trip", got, z.reveal(got))
	}
}

func TestOwnerCanAskAboutTheWholeServerInTheirOwnWords(t *testing.T) {
	c, model, _ := chatSetup(t, map[string]any{"title": "服务器整体情况", "analysis": []string{"有一处需要确认。"}, "suggestions": []any{}})
	c.a.mu.Lock()
	c.a.inventory.Assets = []inventory.Asset{{ID: "web", Protocol: "tcp", Port: 443, BindScope: "all_interfaces", ObservedType: "nginx"}, {ID: "db", Protocol: "tcp", Port: 3306, BindScope: "loopback", ObservedType: "mysql"}}
	c.a.vulnState.Completed = time.Now().UTC()
	c.a.vulnState.State = "ready"
	c.a.vulnState.Findings = []vuln.Finding{{ID: "f1", Vulnerability: "CVE-2026-9", Component: "nginx", Status: "affected", Severity: "critical", KEV: true, Priority: 90}}
	c.a.mu.Unlock()
	publishTestReadModels(t, c.a)

	code, preview := c.call("POST", "/api/v1/conversations/preview", `{"kind":"host","question":"240.0.0.142 还在攻击我吗？devuser 这个账号安全吗"}`)
	payload, _ := preview["payload"].(map[string]any)
	if code != 200 || payload["overview"] == nil || !strings.Contains(payload["question"].(string), "外部地址A") || strings.Contains(payload["question"].(string), "240.0.0.142") {
		t.Fatal("the preview must show the overview and the question as it will be sent", code, preview)
	}
	code, conv := c.call("POST", "/api/v1/conversations", `{"kind":"host","question":"240.0.0.142 还在攻击我吗？devuser 这个账号安全吗"}`)
	if code != 200 {
		t.Fatal("create failed", code, conv)
	}
	conv = c.settled(conv["id"].(string))
	sent := model.last()
	for _, secret := range []string{"240.0.0.142", "devuser"} {
		if strings.Contains(sent, secret) {
			t.Fatalf("an address or account typed into the question must leave as a code name: %s", sent)
		}
	}
	for _, want := range []string{`"overview"`, `"open_matters"`, `"known_exploited":1`, `"open_to_network":1`, `"automatic_blocking":false`, "外部地址A 还在攻击我吗", "CVE-2026-9", "告警1"} {
		if !strings.Contains(sent, want) {
			t.Fatalf("the whole-server question must carry %s: %s", want, sent)
		}
	}
	first := conv["messages"].([]any)[0].(map[string]any)["text"].(string)
	if !strings.Contains(first, "240.0.0.142") || !strings.Contains(first, "devuser") {
		t.Fatal("the console shows the question as the owner typed it", first)
	}
	if subject := conv["subject"].(map[string]any); subject["kind"] != "host" || subject["label"] != "整台服务器" {
		t.Fatal("subject", subject)
	}
	// Without a question the standard one is asked; an over-long one is refused.
	code, conv = c.call("POST", "/api/v1/conversations", `{"kind":"host"}`)
	if code != 200 || conv["messages"].([]any)[0].(map[string]any)["text"] != hostQuestion {
		t.Fatal("default whole-server question", code, conv)
	}
	c.settled(conv["id"].(string))
	if code, _ = c.call("POST", "/api/v1/conversations", `{"kind":"host","question":"`+strings.Repeat("问", maxChatInputRunes+1)+`"}`); code != 400 {
		t.Fatal("an over-long question must be refused", code)
	}
	// Other subjects keep their standard first question unless one is typed.
	code, conv = c.call("POST", "/api/v1/conversations", `{"kind":"alert","id":"al-1","question":"这是谁干的？"}`)
	if code != 200 || conv["messages"].([]any)[0].(map[string]any)["text"] != "这是谁干的？" {
		t.Fatal("a typed question replaces the standard one", code, conv)
	}
	c.settled(conv["id"].(string))
}

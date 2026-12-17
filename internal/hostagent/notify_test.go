package hostagent

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestNotifyDueAnnouncesNewMattersOnceAndNeverReplaysOldOnes(t *testing.T) {
	now := time.Now().UTC()
	old := now.Add(-48 * time.Hour)
	store := notifyStore{Level: riskDanger}
	groups := []InboxGroup{
		{ID: "ssh_keys", Risk: riskDanger, Title: "密钥被改", Last: old},
		{ID: "persistence", Risk: riskAttention, Title: "服务变化", Last: old},
		{ID: "test", Risk: riskRoutine, Title: "测试", Last: old},
	}
	if due := notifyDue(&store, groups, now); len(due) != 0 || !store.Baseline {
		t.Fatal("matters present when notifications start must not be replayed", due)
	}
	groups = append(groups, InboxGroup{ID: "danger:web_shell", Risk: riskDanger, Title: "命令行", Last: now})
	if due := notifyDue(&store, groups, now); len(due) != 1 || due[0].ID != "danger:web_shell" {
		t.Fatal("a new danger matter must be announced", due)
	}
	if due := notifyDue(&store, groups, now.Add(time.Minute)); len(due) != 0 {
		t.Fatal("the same matter must not be announced twice", due)
	}
	// Activity on a known matter is repeated only after the quiet period.
	groups[0].Last = now.Add(time.Hour)
	if due := notifyDue(&store, groups, now.Add(time.Hour)); len(due) != 0 {
		t.Fatal("repeat inside the quiet period", due)
	}
	if due := notifyDue(&store, groups, now.Add(49*time.Hour)); len(due) != 1 || due[0].ID != "ssh_keys" {
		t.Fatal("new activity after the quiet period must be announced", due)
	}
	// An attention matter is below the danger level until it escalates.
	groups[1].Risk = riskDanger
	if due := notifyDue(&store, groups, now.Add(50*time.Hour)); len(due) != 1 || due[0].ID != "persistence" {
		t.Fatal("escalation to danger must be announced", due)
	}
	store.Level = riskAttention
	groups = append(groups, InboxGroup{ID: "source:240.0.0.142", Risk: riskAttention, Title: "探测", Last: now})
	if due := notifyDue(&store, groups, now.Add(51*time.Hour)); len(due) != 1 || due[0].ID != "source:240.0.0.142" {
		t.Fatal("attention level includes attention matters", due)
	}
}

func TestNotifyRequestMatchesEachVendor(t *testing.T) {
	m := notifyMessage{Risk: riskDanger, Title: "SSH 登录密钥被修改", Explain: "有人改了密钥", Advice: "检查文件", Count: 2, Time: time.Now(), Host: "web-1"}
	now := time.UnixMilli(1700000000000)
	decode := func(c NotifyChannel) (string, map[string]any) {
		target, body, err := notifyRequest(c, m, now)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]any{}
		if err = json.Unmarshal(body, &out); err != nil {
			t.Fatal(err)
		}
		return target, out
	}
	_, wecom := decode(NotifyChannel{Type: "wecom", URL: "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=k"})
	if wecom["msgtype"] != "markdown" || !strings.Contains(wecom["markdown"].(map[string]any)["content"].(string), "需要马上看：SSH 登录密钥被修改") {
		t.Fatal("wecom body", wecom)
	}
	target, ding := decode(NotifyChannel{Type: "dingtalk", URL: "https://oapi.dingtalk.com/robot/send?access_token=t", Secret: "SEC"})
	if !strings.Contains(target, "&timestamp=1700000000000&sign=") || ding["msgtype"] != "markdown" {
		t.Fatal("dingtalk must sign the address", target, ding)
	}
	target, feishu := decode(NotifyChannel{Type: "feishu", URL: "https://open.feishu.cn/open-apis/bot/v2/hook/x", Secret: "SEC"})
	if strings.Contains(target, "sign") || feishu["msg_type"] != "text" || feishu["timestamp"] != "1700000000" || feishu["sign"] == "" {
		t.Fatal("feishu signs inside the body", target, feishu)
	}
	_, hook := decode(NotifyChannel{Type: "webhook", URL: "https://example.com/hook"})
	if hook["product"] != "donghuang" || hook["matter"].(map[string]any)["host"] != "web-1" {
		t.Fatal("generic webhook carries the structured matter", hook)
	}
	if vendorError("wecom", []byte(`{"errcode":93000,"errmsg":"invalid webhook url"}`)) == "" || vendorError("feishu", []byte(`{"code":0,"msg":"ok"}`)) != "" {
		t.Fatal("a 200 reply with a vendor error code is still a failure")
	}
}

func TestNotifyChannelsOverHTTPKeepTheAddressPrivate(t *testing.T) {
	var mu sync.Mutex
	received := []string{}
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		received = append(received, string(b))
		mu.Unlock()
	}))
	defer hook.Close()
	a := newModelAgent(t, DefaultConfig())
	token := strings.Repeat("t", 40)
	h := Handler(a, token, "127.0.0.1:18083", nil)
	call := func(method, path, body string) (int, string) {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Host = "127.0.0.1:18083"
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code, w.Body.String()
	}
	secret := hook.URL + "/hook?key=TOPSECRETKEY"
	if code, body := call("PUT", "/api/v1/notify/channels/ops", `{"type":"webhook","name":"运维群","enabled":true,"url":"`+secret+`"}`); code != 200 || strings.Contains(body, "TOPSECRETKEY") || !strings.Contains(body, `"url_hint"`) {
		t.Fatal("saving a channel must not echo its address", code, body)
	}
	if code, body := call("PUT", "/api/v1/notify/channels/bad", `{"type":"wecom","name":"x","enabled":true,"url":"http://qyapi.weixin.qq.com/x"}`); code == 200 {
		t.Fatal("vendor robots must be HTTPS", body)
	}
	// Renaming with a blank address keeps the stored one.
	if code, body := call("PUT", "/api/v1/notify/channels/ops", `{"type":"webhook","name":"值班群","enabled":true,"url":""}`); code != 200 || !strings.Contains(body, "值班群") {
		t.Fatal(code, body)
	}
	if code, body := call("POST", "/api/v1/notify/channels/ops/test", `{}`); code != 200 || !strings.Contains(body, `"ok":true`) {
		t.Fatal("test send failed", code, body)
	}
	if info, err := os.Stat(a.notifyFile()); err != nil || (runtimeIsUnix() && info.Mode().Perm()&0077 != 0) {
		t.Fatal("notification settings must be owner-only", err)
	}
	// A new danger matter after the baseline reaches the channel.
	a.notifyTick(context.Background(), time.Now().UTC())
	a.mu.Lock()
	a.state.Alerts = append(a.state.Alerts, Alert{ID: "n1", Kind: "web_shell", Source: "local", Severity: "high", Time: time.Now().UTC(), Count: 1})
	a.mu.Unlock()
	a.notifyTick(context.Background(), time.Now().UTC())
	mu.Lock()
	defer mu.Unlock()
	if len(received) != 2 || !strings.Contains(received[1], "网站程序启动了命令行") {
		t.Fatal("expected the test message and one matter", received)
	}
	if _, body := call("GET", "/api/v1/notify", ""); strings.Contains(body, "TOPSECRETKEY") {
		t.Fatal("overview leaks the address")
	}
}

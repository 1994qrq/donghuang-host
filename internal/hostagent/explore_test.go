package hostagent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"donghuang/internal/inventory"
)

// siteFiles lays a small website and its leftovers into the host root.
func siteFiles(t *testing.T, root string) {
	t.Helper()
	for name, body := range map[string]string{
		"var/www/shop/index.html":               "<html>shop</html>",
		"var/www/shop/assets/index-3f9a.js":     "console.log(1)\n//# sourceMappingURL=index-3f9a.js.map\n",
		"var/www/shop/assets/index-3f9a.js.map": `{"version":3,"sources":["../../src/admin/login.ts"],"sourcesContent":["const API_KEY = \"abcdef1234567890\""]}`,
		"var/www/shop/config/app.ini":           "debug = true\ndb_password = hunter2-not-real\nowner = devuser\n",
		"var/www/shop/keys/id_ed25519":          "not a real key but named like one, sourceMappingURL\n",
		"etc/nginx/sites-enabled/shop":          "server {\n  listen 80;\n  root /var/www/shop;\n  location /login { proxy_pass http://127.0.0.1:3000; }\n}\n",
		"proc/sys/net/ipv4/ip_forward":          "1\n",
		"proc/1/environ":                        "SECRET=1",
		"proc/1/mounts":                         "/dev/sda2 / ext4 rw,relatime 0 0\n",
	} {
		full := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestAssistantCanSearchByNameAndByContent(t *testing.T) {
	a, z := lookupAgent(t)
	siteFiles(t, a.sensorRoot)
	look := func(r checkRequest) (map[string]any, ChatCheck) { return a.runCheck(r, z) }

	result, check := look(checkRequest{Tool: "find_files", Path: "/var/www", Pattern: "*.MAP"})
	found := result["matches"].([]map[string]any)
	if check.Failed || len(found) != 1 || found[0]["path"] != "/var/www/shop/assets/index-3f9a.js.map" || check.Result != "找到 1 个" {
		t.Fatalf("%+v %+v", result, check)
	}
	if result, _ = look(checkRequest{Tool: "find_files", Path: "/var/www", Pattern: "*.map", Depth: 2}); len(result["matches"].([]map[string]any)) != 0 {
		t.Fatal("depth limits how far down it looks")
	}
	if result, _ = look(checkRequest{Tool: "find_files", Path: "/var/nothing"}); result["exists"] != false {
		t.Fatalf("%+v", result)
	}

	result, check = look(checkRequest{Tool: "search_text", Path: "/var/www", Pattern: "sourcemappingurl"})
	lines := result["matches"].([]map[string]any)
	if len(lines) != 1 || lines[0]["file"] != "/var/www/shop/assets/index-3f9a.js" || lines[0]["line"] != 2 {
		t.Fatalf("a key file is not opened even when it would match: %+v", lines)
	}
	result, _ = look(checkRequest{Tool: "search_text", Path: "/var/www/shop/config", Pattern: "password|owner"})
	text, _ := json.Marshal(result)
	if strings.Contains(string(text), "hunter2") || strings.Contains(string(text), "devuser") || !strings.Contains(string(text), "db_password = [已隐藏]") || !strings.Contains(string(text), "账号A") {
		t.Fatalf("matched lines are masked and renamed like any other file content: %s", text)
	}
	if result, _ = look(checkRequest{Tool: "search_text", Path: "/etc/nginx", Pattern: "limit_req"}); len(result["matches"].([]map[string]any)) != 0 || result["files_searched"] != 1 {
		t.Fatalf("%+v", result)
	}
	// A pattern that is not a valid expression is searched for as written.
	if result, _ = look(checkRequest{Tool: "search_text", Path: "/var/www/shop/assets/index-3f9a.js", Pattern: "log(1"}); len(result["matches"].([]map[string]any)) != 1 {
		t.Fatalf("%+v", result)
	}

	// Kernel settings can be read; the rest of /proc stays shut.
	if result, check = look(checkRequest{Tool: "read_file", Path: "/proc/sys/net/ipv4/ip_forward"}); check.Failed || result["content"] != "1\n" {
		t.Fatalf("%+v %+v", result, check)
	}
	if _, check = look(checkRequest{Tool: "read_file", Path: "/proc/1/environ"}); !check.Failed {
		t.Fatal("a process's environment is not for reading")
	}
	if result, check = look(checkRequest{Tool: "read_file", Path: "/proc/mounts"}); check.Failed || check.Target != "/proc/1/mounts" || !strings.Contains(result["content"].(string), "ext4") {
		t.Fatalf("the host's mount table is init's: %+v %+v", result, check)
	}
}

func TestAssistantOnlyTalksToThisHostsOwnPorts(t *testing.T) {
	a, z := lookupAgent(t)
	hits := &atomic.Int32{}
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := hits.Add(1)
		switch {
		case r.URL.Path == "/login" && n > 3:
			w.Header().Set("Retry-After", "30")
			w.WriteHeader(http.StatusTooManyRequests)
		case r.URL.Path == "/login":
			http.SetCookie(w, &http.Cookie{Name: "session", Value: "s3cr3t-session-value", HttpOnly: true})
			_, _ = w.Write([]byte("<form>login for devuser at 240.0.0.142</form>"))
		case r.Host == "shop.example.com":
			_, _ = w.Write([]byte("shop site"))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(site.Close)
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("a port that is not a listener of this host was contacted")
	}))
	t.Cleanup(other.Close)
	secure := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	t.Cleanup(secure.Close)
	cache, _ := serve(t, fakeRedis("+PONG\r\n"))
	port, tlsPort := int(httpPort(t, site)), int(httpPort(t, secure))
	allowTestHTTP(t, port, assistantHTTPTarget{Path: "/login?next=/admin"}, assistantHTTPTarget{Path: "/login", MaxCount: 5}, assistantHTTPTarget{Path: "/", Host: "shop.example.com"})
	a.mu.Lock()
	a.inventory.Assets = []inventory.Asset{
		{ID: "site", Protocol: "tcp", Address: "0.0.0.0", Port: uint16(port), BindScope: "all_interfaces", ObservedType: "nginx", Processes: []inventory.Process{{PID: 80, Executable: "/usr/sbin/nginx"}}},
		{ID: "tls", Protocol: "tcp", Address: "127.0.0.1", Port: uint16(tlsPort), BindScope: "loopback", ObservedType: "unknown"},
		store("cache", "/usr/bin/redis-server", cache, "loopback", "1"),
	}
	a.mu.Unlock()

	result, check := a.runCheck(checkRequest{Tool: "http_get", Port: port, Path: "/login?next=/admin"}, z)
	text, _ := json.Marshal(result)
	if check.Failed || result["status"] != 200 || check.Result != "返回 200" {
		t.Fatalf("%s %+v", text, check)
	}
	for _, private := range []string{"s3cr3t-session-value", "devuser", "240.0.0.142", "127.0.0.1", "next=/admin"} {
		if strings.Contains(string(text), private) {
			t.Fatalf("the answer leaked %q: %s", private, text)
		}
	}
	if !strings.Contains(string(text), "session; HttpOnly") || !strings.Contains(string(text), "login for 账号A") {
		t.Fatalf("%s", text)
	}
	if !ownProbe("/login", time.Now()) {
		t.Fatal("the log reader must know this request was the product's own")
	}
	// A shell the web service starts at that very moment is the product's own
	// doing; one a minute later, or on another port, is not.
	if !assistantCaused([]int{port}, time.Now()) || assistantCaused([]int{port}, time.Now().Add(time.Minute)) || assistantCaused([]int{tlsPort}, time.Now()) {
		t.Fatal("the moment of the assistant's request must be remembered, and only that moment")
	}
	// The same request a few times in a row shows whether anything throttles it.
	result, check = a.runCheck(checkRequest{Tool: "http_get", Port: port, Path: "/login", Count: 5}, z)
	statuses := result["statuses"].(map[string]int)
	if statuses["200"] != 2 || statuses["429"] != 3 || check.Result != "连续 5 次：200 ×2、429 ×3" {
		t.Fatalf("%+v %+v", result, check)
	}
	if result, _ = a.runCheck(checkRequest{Tool: "http_get", Port: port, Path: "/", Host: "shop.example.com"}, z); result["body"] != "shop site" {
		t.Fatalf("%+v", result)
	}
	for name, r := range map[string]checkRequest{
		"another port":    {Tool: "http_get", Port: int(httpPort(t, other)), Path: "/"},
		"no port":         {Tool: "http_get", Path: "/"},
		"a path of words": {Tool: "http_get", Port: port, Path: "/a b"},
		"a full address":  {Tool: "http_get", Port: port, Path: "http://169.254.169.254/latest/meta-data"},
		"a strange host":  {Tool: "http_get", Port: port, Path: "/", Host: "evil.example.com/x"},
		// What no visitor can reach, the assistant does not ask either.
		"a loopback port": {Tool: "http_get", Port: tlsPort, Path: "/"},
		"probe elsewhere": {Tool: "port_probe", Port: int(httpPort(t, other))},
	} {
		if _, check := a.runCheck(r, z); !check.Failed {
			t.Errorf("%s: allowed", name)
		}
	}

	result, check = a.runCheck(checkRequest{Tool: "port_probe", Port: int(cache)}, z)
	if check.Failed || result["lets_clients_in_without_a_password"] != true || result["data_store"] != "Redis" || !strings.Contains(check.Result, "不用密码就能进") {
		t.Fatalf("%+v %+v", result, check)
	}
	result, check = a.runCheck(checkRequest{Tool: "port_probe", Port: tlsPort}, z)
	secureInfo, _ := result["tls"].(map[string]any)
	if check.Failed || secureInfo == nil || secureInfo["days_left"] == nil || !strings.Contains(check.Result, "TLS") {
		t.Fatalf("%+v %+v", result, check)
	}
	if _, check = a.runCheck(checkRequest{Tool: "firewall_rules"}, z); !check.Failed {
		t.Fatal("no firewall to read in this test")
	}
	a.mu.Lock()
	a.firewall = &Firewall{Config: a.config, Runner: rulesetRunner{}}
	a.mu.Unlock()
	if result, check = a.runCheck(checkRequest{Tool: "firewall_rules"}, z); check.Failed || !strings.Contains(result["ruleset"].(string), "外部地址") || strings.Contains(result["ruleset"].(string), "240.0.0.139") {
		t.Fatalf("%+v %+v", result, check)
	}
}

type rulesetRunner struct{ fakeRunner }

func (rulesetRunner) Run(context.Context, []string, string) ([]byte, error) {
	return []byte("table inet filter {\n chain input {\n  type filter hook input priority 0; policy accept;\n  ip saddr 240.0.0.139 drop\n }\n}\n"), nil
}

// exploreSetup is a host with a website and a model that follows a script.
func exploreSetup(t *testing.T, script ...string) (chatHarness, *chatModel, int) {
	t.Helper()
	c, model, _ := chatSetup(t, map[string]any{"done": true, "summary": "没有更多要看的"})
	model.script = script
	siteFiles(t, c.a.sensorRoot)
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, ".map") {
			_, _ = w.Write([]byte(`{"version":3,"sources":["../../src/admin/login.ts"]}`))
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(site.Close)
	port := int(httpPort(t, site))
	allowTestHTTP(t, port, assistantHTTPTarget{Path: "/assets/index-3f9a.js.map"})
	c.a.mu.Lock()
	for i := range c.a.config.AI.Models {
		c.a.config.AI.Models[i].PerMinute = 60
	}
	c.a.inventory = inventory.Snapshot{Status: "ready", CollectedAt: time.Now().UTC(), OS: map[string]string{"ID": "ubuntu", "PRETTY_NAME": "Ubuntu 24.04"},
		Assets: []inventory.Asset{{ID: "site", Protocol: "tcp", Address: "0.0.0.0", Port: uint16(port), BindScope: "all_interfaces", ObservedType: "nginx", Processes: []inventory.Process{{PID: 80, Executable: "/usr/sbin/nginx", Unit: "nginx.service"}}}}}
	c.a.mu.Unlock()
	return c, model, port
}

func (c chatHarness) assessed() map[string]any {
	c.t.Helper()
	for i := 0; i < 300; i++ {
		_, view := c.call("GET", "/api/v1/assessment", "")
		if view["running"] == nil {
			return view
		}
		time.Sleep(20 * time.Millisecond)
	}
	c.t.Fatal("the assessment never finished")
	return nil
}

func TestAssistantGoesOverTheServerAndReportsOnlyWhatItLookedAt(t *testing.T) {
	c, model, port := exploreSetup(t)
	model.script = []string{
		`{"notes":"先看有什么在监听，再看网站目录","investigate":[{"tool":"listeners"},{"tool":"find_files","path":"/var/www","pattern":"*.map"},{"tool":"rm","path":"/var/www"}]}`,
		`{"notes":"网站目录里有 source map，确认能不能从外面拿到","keep":[2,2,99],"investigate":[{"tool":"http_get","port":` + itoa(port) + `,"path":"/assets/index-3f9a.js.map"}],
		  "findings":[{"id":"Guess Work!","severity":"critical","title":"数据库可能有弱口令","seen":"没有看","based_on":[41]}]}`,
		`{"notes":"确认了","investigate":[],"done":true,"summary":"看了监听端口和网站目录；数据库没有看。",
		  "findings":[{"id":"source-maps","severity":"medium","title":"网站把前端源码映射文件公开了","seen":"/var/www/shop/assets 下有 .map 文件，请求它返回了 200 和源码路径","why":"任何访客都能还原出前端源码","steps":"删除线上的 .map 文件\n构建时关闭 sourcemap","commands":["rm /var/www/shop/assets/*.map"],"based_on":[2,"3"]}]}`,
	}
	if code, out := c.call("POST", "/api/v1/assessment", ""); code != 200 || out["running"] == nil {
		t.Fatal(code, out)
	}
	view := c.assessed()
	model.mu.Lock()
	inputs := append([]string{}, model.inputs...)
	model.mu.Unlock()
	if len(inputs) != 3 {
		t.Fatalf("%d model calls", len(inputs))
	}
	if !strings.Contains(inputs[0], `"rounds_left":`+itoa(maxExploreRounds)) || !strings.Contains(inputs[0], `"find_files"`) || !strings.Contains(inputs[0], `"http_get"`) || !strings.Contains(inputs[0], `"fixed_checks"`) || !strings.Contains(inputs[0], "nginx.service") {
		t.Fatalf("the first call hands over the host, what is known and the tools: %s", inputs[0])
	}
	if !strings.Contains(inputs[1], `"n":1`) || !strings.Contains(inputs[1], `"n":2`) || !strings.Contains(inputs[1], "index-3f9a.js.map") || strings.Contains(inputs[1], `"n":3`) {
		t.Fatalf("the unknown tool was dropped and two results came back numbered: %s", inputs[1])
	}
	if !strings.Contains(inputs[2], `"n":3`) || !strings.Contains(inputs[2], "网站目录里有 source map") || !strings.Contains(inputs[2], `"findings":[]`) {
		t.Fatalf("a round carries its own results, the notes and the findings so far: %s", inputs[2])
	}
	// Earlier lookups stay as one line each; only the one it asked to keep
	// comes back in full.
	if !strings.Contains(inputs[1], `"kept":[]`) || !strings.Contains(inputs[1], `"looked":[{"n":1,`) || !strings.Contains(inputs[2], `"kept":[{"n":2,`) || strings.Count(inputs[2], `"n":2,`) != 2 || strings.Count(inputs[2], `"n":1,`) != 1 || strings.Count(inputs[2], `"n":3,`) != 2 {
		t.Fatalf("the index and the kept result: %s", inputs[2])
	}
	last := view["last"].(map[string]any)
	findings := last["findings"].([]any)
	if notes := last["notes"].([]any); len(notes) != 3 || notes[1] != "网站目录里有 source map，确认能不能从外面拿到" {
		t.Fatalf("what the model wrote to itself each round is kept: %+v", notes)
	}
	if last["state"] != "done" || last["rounds"] != float64(3) || last["lookups"] != float64(3) || last["dropped"] != float64(1) || len(findings) != 1 || !strings.Contains(last["summary"].(string), "数据库没有看") {
		t.Fatalf("%+v", last)
	}
	f := findings[0].(map[string]any)
	if f["id"] != "source-maps" || len(f["checks"].([]any)) != 2 || len(f["steps"].([]any)) != 2 {
		t.Fatalf("the finding keeps the two lookups it rests on: %+v", f)
	}

	// It appears among the posture findings and everything built on them.
	check := postureOf(c.a, "ai_assessment")
	if check.State != "fail" || len(check.Findings) != 1 || check.Findings[0].Key != "ai:source-maps" || check.Findings[0].EvidenceLevel != "inferred" || len(check.Findings[0].Items) != 3 || !strings.Contains(check.Findings[0].Items[2], "请求本机网站") {
		t.Fatalf("%+v", check)
	}
	if summary := c.a.Summary()["posture"].(map[string]any); summary["open"].(int) < 1 {
		t.Fatalf("%+v", summary)
	}
	b, err := os.ReadFile(c.a.assessFile())
	if err != nil || !strings.Contains(string(b), "source-maps") {
		t.Fatal("the result must outlive a restart", err)
	}

	// The owner says it is intended; the next run is told so, and told what
	// was found before.
	_, posture := c.call("GET", "/api/v1/posture", "")
	digest := postureOf(c.a, "ai_assessment").Findings[0].ReviewDigest
	r := httptest.NewRequest("POST", "/api/v1/posture/accept", strings.NewReader(`{"key":"ai:source-maps","reason":"内部系统，故意保留","evidence_digest":"`+digest+`"}`))
	r.Host = "127.0.0.1:18083"
	r.Header.Set("Authorization", "Bearer "+c.token)
	r.Header.Set("If-Match", `"`+itoa(int(posture["revision"].(float64)))+`"`)
	w := httptest.NewRecorder()
	c.h.ServeHTTP(w, r)
	if w.Code != 200 || postureOf(c.a, "ai_assessment").State != "accepted" {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	model.mu.Lock()
	model.script = []string{`{"investigate":[{"tool":"listeners"}]}`, `{"done":true,"summary":"复核完毕","findings":[{"id":"source-maps","title":"网站把前端源码映射文件公开了","severity":"low","seen":"仍然存在","why":"同上","steps":["删除"],"based_on":[1]}]}`}
	model.mu.Unlock()
	c.call("POST", "/api/v1/assessment", "")
	view = c.assessed()
	sent := model.last()
	model.mu.Lock()
	first := model.inputs[len(model.inputs)-2]
	model.mu.Unlock()
	if !strings.Contains(first, `"previous_findings":[{"id":"source-maps"`) || !strings.Contains(first, `"owner_says_intended":["网站把前端源码映射文件公开了"]`) {
		t.Fatalf("%s", first)
	}
	if got := view["last"].(map[string]any)["findings"].([]any); len(got) != 1 || got[0].(map[string]any)["severity"] != "low" || !strings.Contains(sent, `"n":1`) {
		t.Fatalf("%+v", got)
	}
}

func TestAnAssessmentThatBreaksOffKeepsTheLastResult(t *testing.T) {
	c, model, _ := exploreSetup(t,
		`{"investigate":[{"tool":"listeners"}]}`,
		`{"done":true,"summary":"好","findings":[{"id":"x","title":"有个问题","severity":"high","seen":"看到了","why":"会被利用","steps":["改掉"],"based_on":[1]}]}`)
	c.call("POST", "/api/v1/assessment", "")
	c.assessed()
	// The model starts answering nonsense.
	model.mu.Lock()
	model.script, model.reply = nil, "I cannot help with that."
	model.mu.Unlock()
	exploreBudgetPause = time.Millisecond
	t.Cleanup(func() { exploreBudgetPause = 10 * time.Second })
	c.call("POST", "/api/v1/assessment", "")
	view := c.assessed()
	last, attempt := view["last"].(map[string]any), view["attempt"].(map[string]any)
	if len(last["findings"].([]any)) != 1 || attempt["state"] != "failed" || attempt["error"] == "" {
		t.Fatalf("last=%+v attempt=%+v", last, attempt)
	}
	if check := postureOf(c.a, "ai_assessment"); check.State != "fail" || len(check.Findings) != 1 {
		t.Fatalf("%+v", check)
	}
	// A call that fails is asked again twice before the run gives up; one that
	// fails once does not end the run.
	model.mu.Lock()
	asked := len(model.inputs)
	model.script, model.reply = []string{"I cannot help with that.", `{"investigate":[{"tool":"listeners"}]}`, `{"done":true,"summary":"又好了"}`}, ""
	model.mu.Unlock()
	if asked < 5 {
		t.Fatalf("the failing run asked %d times in all; it must try three times", asked)
	}
	c.call("POST", "/api/v1/assessment", "")
	if view = c.assessed(); view["attempt"] != nil || view["last"].(map[string]any)["summary"] != "又好了" {
		t.Fatalf("one failed call must not end a run: %+v", view)
	}
	model.mu.Lock()
	model.script, model.reply = nil, "I cannot help with that."
	model.mu.Unlock()

	// Only one run at a time, and the owner can stop it.
	gate := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-gate }))
	t.Cleanup(func() { close(gate); slow.Close() })
	c.a.mu.Lock()
	for i := range c.a.config.AI.Models {
		c.a.config.AI.Models[i].Endpoint = slow.URL + "/v1/chat/completions"
	}
	c.a.mu.Unlock()
	if code, _ := c.call("POST", "/api/v1/assessment", ""); code != 200 {
		t.Fatal(code)
	}
	if code, out := c.call("POST", "/api/v1/assessment", ""); code == 200 {
		t.Fatalf("a second run started: %+v", out)
	}
	c.call("DELETE", "/api/v1/assessment", "")
	view = c.assessed()
	if attempt = view["attempt"].(map[string]any); attempt["state"] != "stopped" {
		t.Fatalf("%+v", attempt)
	}
	// Turning the lookups off turns this off.
	c.a.mu.Lock()
	c.a.config.AI.NoInvestigation = true
	c.a.mu.Unlock()
	if code, out := c.call("POST", "/api/v1/assessment", ""); code == 200 || !strings.Contains(mustJSON(out), "允许 AI 自己查看服务器") {
		t.Fatalf("%d %+v", code, out)
	}
}

func TestOneMatterHasOneConversation(t *testing.T) {
	c, model, _ := chatSetup(t, goodReply)
	_, first := c.call("POST", "/api/v1/conversations", `{"kind":"alert","id":"al-1"}`)
	id := first["id"].(string)
	c.settled(id)
	calls := func() int {
		model.mu.Lock()
		defer model.mu.Unlock()
		return len(model.inputs)
	}
	// The same alert again, from the alert or from the inbox matter holding it.
	for _, body := range []string{`{"kind":"alert","id":"al-1"}`, `{"kind":"inbox","ids":["al-1"],"label":"有人在猜密码"}`} {
		_, again := c.call("POST", "/api/v1/conversations", body)
		if again["id"] != id || again["pending"] != false {
			t.Fatalf("%s opened another conversation: %+v", body, again)
		}
	}
	if _, list := c.call("GET", "/api/v1/conversations", ""); len(list["items"].([]any)) != 1 || calls() != 1 {
		t.Fatalf("one conversation, one model call: %+v", list)
	}
	_, preview := c.call("POST", "/api/v1/conversations/preview", `{"kind":"inbox","ids":["al-1"]}`)
	if existing := preview["existing"].([]any); len(existing) != 1 || existing[0].(map[string]any)["id"] != id {
		t.Fatalf("%+v", preview["existing"])
	}

	// The matter grows: the conversation takes the new alert in and looks again.
	c.a.mu.Lock()
	c.a.state.Alerts = append(c.a.state.Alerts, Alert{ID: "al-2", Kind: "ssh_bruteforce", Source: "240.0.0.144", Severity: "high", Time: time.Now().UTC(), Summary: "又一个地址", Count: 1})
	c.a.mu.Unlock()
	_, grown := c.call("POST", "/api/v1/conversations", `{"kind":"inbox","ids":["al-1","al-2"],"label":"有人在猜密码"}`)
	if grown["id"] != id || grown["pending"] != true {
		t.Fatalf("%+v", grown)
	}
	conv := c.settled(id)
	refs, msgs := conv["refs"].([]any), conv["messages"].([]any)
	if len(refs) != 2 || refs[1].(map[string]any)["handle"] != "告警2" || len(msgs) != 4 || !strings.Contains(msgs[2].(map[string]any)["text"].(string), "又多了 1 条") || calls() != 2 {
		t.Fatalf("refs=%+v messages=%d calls=%d", refs, len(msgs), calls())
	}
	if !strings.Contains(model.last(), "告警2") {
		t.Fatal("the new alert must be in what the model sees")
	}
	// The inbox shows the assistant's judgement next to the matter it is about,
	// and next to no other.
	_, inbox := c.call("GET", "/api/v1/inbox", "")
	told := 0
	for _, g := range inbox["groups"].([]any) {
		group := g.(map[string]any)
		chat, has := group["chat"].(map[string]any)
		holds := false
		for _, alert := range group["alert_ids"].([]any) {
			holds = holds || alert == "al-1" || alert == "al-2"
		}
		if has != holds {
			t.Fatalf("matter %v: conversation shown=%v, holds the alerts=%v", group["title"], has, holds)
		}
		if has {
			told++
			if chat["id"] != id || chat["pending"] != false || chat["answer"] == "" {
				t.Fatalf("%+v", chat)
			}
		}
	}
	if told == 0 {
		t.Fatal("no matter in the inbox carries its conversation")
	}
	// A question the owner typed is always its own conversation.
	_, asked := c.call("POST", "/api/v1/conversations", `{"kind":"host","question":"安全吗"}`)
	c.settled(asked["id"].(string))
	_, other := c.call("POST", "/api/v1/conversations", `{"kind":"host","question":"安全吗"}`)
	c.settled(other["id"].(string))
	if asked["id"] == other["id"] || asked["id"] == id {
		t.Fatal("open questions are not merged")
	}

	// Repeats left by an earlier release can be cleared in one go.
	c.a.chatMu.Lock()
	old := c.a.chats[len(c.a.chats)-1]
	for i, title := range []string{"重复一", "重复二"} {
		copy := old
		copy.ID, copy.Title, copy.Updated = "dup-"+itoa(i), title, old.Updated.Add(-time.Duration(i+1)*time.Hour)
		c.a.chats = append(c.a.chats, copy)
	}
	c.a.chatMu.Unlock()
	_, list := c.call("GET", "/api/v1/conversations", "")
	if list["duplicates"] != float64(2) || len(list["items"].([]any)) != 5 {
		t.Fatalf("%+v", list["duplicates"])
	}
	if _, out := c.call("POST", "/api/v1/conversations/tidy", ""); out["removed"] != float64(2) {
		t.Fatalf("%+v", out)
	}
	_, list = c.call("GET", "/api/v1/conversations", "")
	kept := map[string]bool{}
	for _, item := range list["items"].([]any) {
		kept[item.(map[string]any)["id"].(string)] = true
	}
	if len(kept) != 3 || !kept[id] || !kept[asked["id"].(string)] || !kept[other["id"].(string)] {
		t.Fatalf("the newest of each matter and every open question stay: %+v", kept)
	}
}

func TestChineseTextIsNotBinary(t *testing.T) {
	text := "# 东皇钟\n\n主机安全代理的部署说明。"
	for cut := 0; cut <= len(text); cut++ {
		if format, binary := binaryFormat([]byte(text[:cut])); binary {
			t.Fatalf("%d bytes of Chinese text read as %s", cut, format)
		}
	}
	long := strings.Repeat("钟", 4000)
	if _, binary := binaryFormat([]byte(long)); binary {
		t.Fatal("a probe that ends inside a character is still text")
	}
	for name, raw := range map[string]string{"a NUL": "abc\x00def", "bad bytes": "abc\xff\xfe\xfddef", "a broken character inside": "钟\xe9\x92钟钟"} {
		if _, binary := binaryFormat([]byte(raw)); !binary {
			t.Errorf("%s must read as binary", name)
		}
	}
}

func TestWhatTheAssistantsOwnCheckSetsOffIsNotAnIntrusion(t *testing.T) {
	a, _ := newConfiguredAgent(t)
	now := time.Now().UTC()
	a.mu.Lock()
	defer a.mu.Unlock()
	a.inventory.Assets = []inventory.Asset{{ID: "web", Protocol: "tcp", Address: "0.0.0.0", Port: 18095, BindScope: "all_interfaces"}}
	if ports := a.assetPortsLocked([]string{"web", "gone"}); len(ports) != 1 || ports[0] != 18095 {
		t.Fatal(ports)
	}
	a.urgentEvidence = false
	a.addObservationLocked(&a.state, Event{ID: "own", Kind: "web_shell", Category: "assistant_check", Source: "local", Time: now, AssetIDs: []string{"web"}, Summary: "AI 巡检向这个服务发验证请求的同一时刻：Web 服务进程派生了 shell"}, "low")
	a.addObservationLocked(&a.state, Event{ID: "theirs", Kind: "web_shell", Source: "local", Time: now, AssetIDs: []string{"web"}, Summary: "Web 服务进程派生了 shell"}, "high")
	kinds := map[string]string{}
	for _, alert := range a.state.Alerts {
		kinds[alert.ID] = alert.Kind
	}
	if kinds["own-alert"] != "assistant_check" || kinds["theirs-alert"] != "web_shell" {
		t.Fatalf("the two must not merge or share a name: %+v", kinds)
	}
	groups := map[string]InboxGroup{}
	for _, g := range a.inboxLocked(now) {
		groups[g.ID] = g
	}
	own, theirs := groups["assistant_check"], groups["danger:web_shell"]
	if own.Risk != riskRoutine || len(own.AlertIDs) != 1 || !strings.Contains(own.Explain, "不是别人在攻击") || theirs.Risk != riskDanger || len(theirs.AlertIDs) != 1 {
		t.Fatalf("%+v\n%+v", own, theirs)
	}
	if compromiseKinds["assistant_check"] || supportingKinds["assistant_check"] {
		t.Fatal("the assistant's own check must never count towards stopping a service")
	}
}

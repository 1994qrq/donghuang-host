package hostagent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"donghuang/internal/inventory"
)

// Built from pieces so that no scanner takes the fixture for a real key.
var fakePrivateKey = "-----BEGIN " + "OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmU\n-----END " + "OPENSSH PRIVATE KEY-----"

const selftest = "#!/usr/bin/env python3\n# helper self test\nimport socket\nDB_PASSWORD = \"hunter2-very-secret\"\ns = socket.create_connection((\"240.0.0.142\", 443))\nprint(open(\"/home/devuser/notes.txt\").read())\n"

// lookupAgent is a host with a script in /tmp, two accounts and a service.
func lookupAgent(t *testing.T) (*Agent, *aliaser) {
	t.Helper()
	a, _ := newConfiguredAgent(t)
	root := hostFiles(t, map[string]string{
		"tmp/helper_selftest.py":            selftest,
		"tmp/blob.bin":                      "\x7fELF\x02\x01\x01\x00rest",
		"tmp/empty":                         "",
		"etc/passwd":                        "root:x:0:0::/root:/bin/bash\ndevuser:x:1000:1000::/home/devuser:/bin/bash\nwww-data:x:33:33::/var/www:/usr/sbin/nologin\nghost:x:1001:1001::/home/ghost:/bin/sh\n",
		"etc/group":                         "root:x:0:\nsudo:x:27:devuser\ndevuser:x:1000:\nwww-data:x:33:\n",
		"etc/shadow":                        "root:*:19000::::::\ndevuser:$y$j9T$abcdefgh$ijklmnop:19000::::::\nghost::19000::::::\n",
		"home/devuser/.ssh/authorized_keys": "# laptop\nssh-ed25519 AAAAC3Nza laptop\nssh-ed25519 AAAAC3Nzb phone\n",
		"home/devuser/.ssh/id_ed25519":      fakePrivateKey + "\n",
		"etc/systemd/system/shop.service":   "[Unit]\nDescription=shop\n[Service]\nEnvironment=API_TOKEN=abcdef123456\nExecStart=/usr/bin/node /srv/shop/app.js\n",
		"etc/systemd/system/multi-user.target.wants/shop.service": "link",
		"etc/crontab":                      "# m h dom mon dow user command\n17 * * * * root cd / && run-parts --report /etc/cron.hourly\n",
		"etc/cron.d/backup":                "0 3 * * * root /usr/local/bin/backup.sh --password=topsecret\n",
		"var/lib/dpkg/info/coreutils.list": "/.\n/usr/bin\n/usr/bin/ls\n",
		"usr/bin/ls":                       "\x7fELF",
	})
	now := time.Now().UTC()
	a.mu.Lock()
	a.sensorRoot = root
	a.inventory = inventory.Snapshot{CollectedAt: now, Packages: []inventory.Package{{Name: "openssl", Version: "3.0.13"}, {Name: "libssl3t64", Version: "3.0.13"}},
		Assets: []inventory.Asset{{ID: "web", Protocol: "tcp", Port: 8080, BindScope: "all_interfaces", ObservedType: "nodejs", Processes: []inventory.Process{{PID: 4242, UID: "33", Executable: "/usr/bin/node", Unit: "shop.service"}}}}}
	a.state.Sensors.PathActors = map[string]PathActor{"/tmp/helper_selftest.py": {Time: now.Add(-time.Hour), Operation: "create", Exe: "/usr/bin/python3", Chain: []ProcessEvidence{{PID: 9, Executable: "/usr/bin/python3"}, {PID: 8, Executable: "/usr/sbin/sshd"}}}}
	a.state.Sensors.Logins = map[string]LoginRecord{"240.0.0.142": {User: "devuser", Last: now.Add(-2 * time.Hour), Count: 3, Method: "publickey"}}
	a.state.Events = append(a.state.Events,
		Event{ID: "l1", Kind: "ssh_success", Source: "240.0.0.142", User: "devuser", Auth: "publickey", Time: now.Add(-2 * time.Hour)},
		Event{ID: "f1", Kind: "ssh_failure", Source: "240.0.0.146", User: "admin", Time: now.Add(-3 * time.Hour)},
		Event{ID: "f2", Kind: "ssh_failure", Source: "240.0.0.146", User: "root", Time: now.Add(-3*time.Hour + time.Minute)},
		Event{ID: "s1", Kind: "temporary_script", Path: "/tmp/helper_selftest.py", Time: now.Add(-time.Hour), Summary: "临时目录脚本被执行"},
	)
	accounts := a.loginAccountsLocked()
	a.mu.Unlock()
	return a, newAliaser(nil, accounts)
}

func look(t *testing.T, a *Agent, z *aliaser, request string) (map[string]any, ChatCheck) {
	t.Helper()
	requests := parseChecks(json.RawMessage(request))
	if len(requests) != 1 {
		t.Fatalf("not one request: %s", request)
	}
	result, check := a.runCheck(requests[0], z)
	// What the model receives must survive JSON and carry no real identity.
	b, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	for _, private := range []string{"240.0.0.142", "240.0.0.146", "devuser", "hunter2", "topsecret", "abcdef123456", "b3BlbnNzaC1rZXk", "$y$j9T$"} {
		if strings.Contains(string(b), private) || strings.Contains(check.Target+check.Result, private) && private != "devuser" {
			t.Fatalf("%s leaked %q: %s | %+v", request, private, b, check)
		}
	}
	return result, check
}

func TestSecretsAreMaskedAndCodeIsLeftReadable(t *testing.T) {
	for in, want := range map[string]string{
		`DB_PASSWORD = "hunter2"`:                         `DB_PASSWORD = [已隐藏]`,
		`password: s3cret, user: bob`:                     `password: [已隐藏], user: bob`,
		`export API_KEY='abc def'`:                        `export API_KEY=[已隐藏]`,
		`"client_secret": "zzz"`:                          `"client_secret": [已隐藏]`,
		`mysql://app:pw123@db.internal/shop`:              `mysql://app:[已隐藏]@db.internal/shop`,
		`Authorization: Bearer abcdefghijklmnop`:          `Authorization: [已隐藏]`,
		`curl -H "X-Token: 12345678" https://example.org`: `curl -H "X-Token: [已隐藏]" https://example.org`,
		`key = ghp_abcdefghijklmnopqrstu`:                 `key = [已隐藏]`,
		`mysqldump --password topsecret -u root shop`:     `[数据库命令含凭据，整行已隐藏]`,
		`tool --token abc123 --password --verbose`:        `tool --token [已隐藏] --password --verbose`,
		`if password == expected:`:                        `if password == expected:`,
		`TOKEN=$(cat /run/token)`:                         `TOKEN=$(cat /run/token)`,
		`PasswordAuthentication yes`:                      `PasswordAuthentication yes`,
		`echo aGVsbG8gd29ybGQ= | base64 -d | sh`:          `echo aGVsbG8gd29ybGQ= | base64 -d | sh`,
		"a\n" + fakePrivateKey + "\nb":                    "a\n[私钥内容已隐藏]\nb",
	} {
		if got := maskSecrets(in); got != want {
			t.Errorf("%q\n got %q\nwant %q", in, got, want)
		}
	}
}

func TestLookupPathsAreBoundedAndCredentialStoresStayClosed(t *testing.T) {
	for _, bad := range []string{"", "tmp/x", "../etc/passwd", "/proc/1/environ", "/sys/kernel", "/dev/mem", "/proc", "/a\x00b", "/" + strings.Repeat("a", 600)} {
		if p, err := hostPath(bad); err == nil {
			t.Errorf("%q accepted as %q", bad, p)
		}
	}
	if p, err := hostPath("/tmp/../etc//passwd"); err != nil || p != "/etc/passwd" {
		t.Fatalf("%q %v", p, err)
	}
	for p, secret := range map[string]bool{
		"/etc/shadow": true, "/root/.ssh/id_ed25519": true, "/root/.ssh/id_ed25519.pub": false, "/etc/ssh/ssh_host_rsa_key": true, "/etc/ssh/ssh_host_rsa_key.pub": false,
		"/etc/ssl/private/site.pem": true, "/srv/app/server.key": true, "/home/a/.aws/credentials": true, "/home/a/.kube/config": true, "/home/a/.docker/config.json": true,
		"/etc/donghuang/providers.env": true, "/var/lib/donghuang-host/admin.token": true, "/home/a/.pgpass": true,
		"/tmp/helper_selftest.py": false, "/etc/ssh/sshd_config": false, "/srv/app/.env": false, "/etc/nginx/nginx.conf": false, "/home/a/.ssh/authorized_keys": false, "/etc/passwd": false,
	} {
		if secretPath(p) != secret {
			t.Errorf("%s: secret=%v", p, !secret)
		}
	}
}

func TestLookupRequestsAreReadLeniently(t *testing.T) {
	got := parseChecks(json.RawMessage(`[{"tool":"read_file","path":" /tmp/a.sh ","start_line":"40"},{"tool":"process","args":{"pid":"4242"}},{"tool":"run_shell","command":"id"},{"tool":"LOGINS","around":"2026-11-10T03:00:00Z","hours":6},{"tool":"service","unit":"nginx.service"}]`))
	if len(got) != 4 || got[0].Path != "/tmp/a.sh" || got[0].Line != 40 || got[1].PID != 4242 || got[2].Tool != "logins" || got[2].Hours != 6 || got[3].Name != "nginx.service" {
		t.Fatalf("%+v", got)
	}
	if one := parseChecks(json.RawMessage(`{"tool":"listeners"}`)); len(one) != 1 {
		t.Fatalf("a single object is a request too: %+v", one)
	}
	many := `[` + strings.Repeat(`{"tool":"listeners"},`, 20) + `{"tool":"listeners"}]`
	if capped := parseChecks(json.RawMessage(many)); len(capped) != maxChecksPerRound {
		t.Fatalf("a round is capped: %d", len(capped))
	}
	if parseChecks(json.RawMessage(`"read everything"`)) != nil || parseChecks(nil) != nil {
		t.Fatal("anything else is no request")
	}
}

func TestFileLookupsShowTheScriptWithoutItsSecrets(t *testing.T) {
	a, z := lookupAgent(t)
	result, check := look(t, a, z, `{"tool":"read_file","path":"/tmp/helper_selftest.py"}`)
	content := result["content"].(string)
	if result["total_lines"] != 6 || result["from_line"] != 1 || result["to_line"] != 6 || result["more_below"] != false || !strings.Contains(content, "import socket") || !strings.Contains(content, `DB_PASSWORD = [已隐藏]`) || !strings.Contains(content, "外部地址A") || !strings.Contains(content, "/home/账号A/notes.txt") {
		t.Fatalf("%+v", result)
	}
	if check.Failed || check.Target != "/tmp/helper_selftest.py" || !strings.Contains(check.Result, "第 1–6 行") {
		t.Fatalf("%+v", check)
	}
	if result, _ = look(t, a, z, `{"tool":"read_file","path":"/tmp/helper_selftest.py","start_line":5}`); result["from_line"] != 5 || strings.Contains(result["content"].(string), "import socket") {
		t.Fatalf("%+v", result)
	}
	// The model names a path by the code name it was given.
	if result, check = look(t, a, z, `{"tool":"read_file","path":"/home/账号A/.ssh/authorized_keys"}`); result["total_lines"] != 3 || check.Failed {
		t.Fatalf("%+v %+v", result, check)
	}
	for request, says := range map[string]string{
		`{"tool":"read_file","path":"/tmp/blob.bin"}`:                 "二进制",
		`{"tool":"read_file","path":"/tmp/gone.sh"}`:                  "不存在",
		`{"tool":"read_file","path":"/tmp/empty"}`:                    "空的",
		`{"tool":"read_file","path":"/etc/shadow"}`:                   "没有读取内容",
		`{"tool":"read_file","path":"/home/devuser/.ssh/id_ed25519"}`: "没有读取内容",
		`{"tool":"read_file","path":"/tmp"}`:                          "list_dir",
		`{"tool":"read_file","path":"/proc/1/environ"}`:               "process",
		`{"tool":"read_file","path":"relative.txt"}`:                  "完整路径",
		`{"tool":"list_dir","path":"/tmp/helper_selftest.py"}`:        "不是目录",
		`{"tool":"list_dir","path":"/nowhere"}`:                       "不存在",
		`{"tool":"file_info","path":"/tmp/gone.sh"}`:                  "不存在",
		`{"tool":"service","name":"../../etc/passwd"}`:                "服务名",
		`{"tool":"account","name":"nobody-here"}`:                     "没有这个账号",
		`{"tool":"package","name":"nginx"}`:                           "没有这个名字",
		`{"tool":"package","name":"openssl"}`:                         "3.0.13",
		`{"tool":"process","name":"x"}`:                               "两个字符",
		`{"tool":"events","path":"/var/nothing"}`:                     "没有找到",
	} {
		if _, check := look(t, a, z, request); !strings.Contains(check.Result, says) {
			t.Errorf("%s: %+v", request, check)
		}
	}
	if result, _ = look(t, a, z, `{"tool":"read_file","path":"/tmp/blob.bin"}`); result["binary"] != true || len(result["sha256"].(string)) != 64 || result["content"] != nil {
		t.Fatalf("a binary gives a fingerprint, not content: %+v", result)
	}

	result, check = look(t, a, z, `{"tool":"file_info","path":"/tmp/helper_selftest.py"}`)
	record := result["audit_record"].(map[string]any)
	if result["exists"] != true || result["type"] != "普通文件" || len(result["sha256"].(string)) != 64 || result["from_package"] != "不属于任何已安装的软件包" || record["operation"] != "create" || record["by_program"] != "/usr/bin/python3" || len(result["recorded_events"].([]map[string]any)) != 1 || !strings.Contains(check.Result, "不属于任何软件包") {
		t.Fatalf("%+v %+v", result, check)
	}
	if result, check = look(t, a, z, `{"tool":"file_info","path":"/usr/bin/ls"}`); result["from_package"] != "coreutils" || !strings.Contains(check.Result, "来自软件包 coreutils") {
		t.Fatalf("%+v %+v", result, check)
	}
	if result, _ = look(t, a, z, `{"tool":"file_info","path":"/etc/shadow"}`); result["exists"] != true || result["sha256"] != nil {
		t.Fatalf("metadata of a credential store, without its fingerprint: %+v", result)
	}

	old := time.Now().Add(-48 * time.Hour)
	_ = os.Chtimes(filepath.Join(a.sensorRoot, "tmp", "empty"), old, old)
	result, check = look(t, a, z, `{"tool":"list_dir","path":"/tmp"}`)
	entries := result["entries_newest_first"].([]map[string]any)
	if len(entries) != 3 || entries[2]["name"] != "empty" || result["total"] != 3 || check.Result != "共 3 项" {
		t.Fatalf("%+v %+v", result, check)
	}
}

func TestHostLookupsAnswerWhoWhatAndWhen(t *testing.T) {
	a, z := lookupAgent(t)

	result, check := look(t, a, z, `{"tool":"service","name":"shop"}`)
	if result["definition_file"] != "/etc/systemd/system/shop.service" || result["starts_at_boot"] != true || result["origin"] != "管理员或某个程序后来添加的" || !strings.Contains(result["definition"].(string), "Environment=API_TOKEN=[已隐藏]") || !strings.Contains(result["definition"].(string), "ExecStart=/usr/bin/node") || len(result["listening"].([]map[string]any)) != 1 || !strings.Contains(check.Result, "开机自启") || !strings.Contains(check.Result, "没有在运行") {
		t.Fatalf("%+v %+v", result, check)
	}
	if result, check = look(t, a, z, `{"tool":"service","name":"absent.service"}`); result["defined"] != false || result["starts_at_boot"] != false || !strings.Contains(check.Result, "没有找到定义文件") {
		t.Fatalf("%+v %+v", result, check)
	}

	result, check = look(t, a, z, `{"tool":"scheduled_tasks"}`)
	tables := result["cron_tables"].([]map[string]any)
	if len(tables) != 2 || !strings.Contains(tables[1]["lines"].([]string)[0], "--password=[已隐藏]") || len(tables[0]["lines"].([]string)) != 1 || !strings.Contains(check.Result, "2 个定时任务文件") {
		t.Fatalf("%+v %+v", result, check)
	}

	result, check = look(t, a, z, `{"tool":"logins"}`)
	ok := result["successful_logins_newest_first"].([]map[string]any)
	failed := result["failed_by_source"].([]map[string]any)
	if len(ok) != 1 || ok[0]["account"] != "账号A" || ok[0]["source"] != "外部地址A" || ok[0]["method"] != "publickey" || len(failed) != 1 || failed[0]["attempts"] != 2 || failed[0]["source"] != "外部地址B" || check.Result != "1 次登录成功，2 次失败" {
		t.Fatalf("%+v %+v", result, check)
	}
	// A window keeps only what happened around the moment asked about.
	around := time.Now().UTC().Add(-3 * time.Hour).Format(time.RFC3339)
	if result, _ = look(t, a, z, `{"tool":"logins","around":"`+around+`","hours":"0"}`); result["successful_total"] != 1 || result["failed_total"] != 2 {
		t.Fatalf("default window is three hours either side: %+v", result)
	}
	if result, _ = look(t, a, z, `{"tool":"logins","around":"2020-01-01T00:00:00Z"}`); result["successful_total"] != 0 || result["failed_total"] != 0 {
		t.Fatalf("%+v", result)
	}

	result, check = look(t, a, z, `{"tool":"events","path":"/tmp/helper_selftest.py"}`)
	if result["total"] != 1 || check.Result != "找到 1 条记录" {
		t.Fatalf("%+v", result)
	}
	if result, _ = look(t, a, z, `{"tool":"events","source":"外部地址B","kind":"ssh_failure"}`); result["total"] != 2 {
		t.Fatalf("a source is asked for by its code name: %+v", result)
	}

	result, check = look(t, a, z, `{"tool":"listeners"}`)
	if rows := result["listeners"].([]map[string]any); len(rows) != 1 || rows[0]["port"] != uint16(8080) || rows[0]["service_unit"] != "shop.service" || check.Result != "本页 1 / 1 个匹配监听（总计 1）" || result["all_interfaces_total"] != 1 || result["has_more"] != false {
		t.Fatalf("%+v %+v", result, check)
	}

	result, check = look(t, a, z, `{"tool":"account","name":"账号A"}`)
	if result["has_login_shell"] != true || result["can_become_root"] != true || result["password"] != "设置了密码" || result["ssh_login_keys"] != 2 || !strings.Contains(check.Result, "能获得 root 权限") || !strings.Contains(check.Result, "2 把 SSH 密钥") {
		t.Fatalf("%+v %+v", result, check)
	}
	if result, _ = look(t, a, z, `{"tool":"account","name":"ghost"}`); result["password"] != "空密码：不用密码就能登录" || result["can_become_root"] != false {
		t.Fatalf("%+v", result)
	}
	if result, check = look(t, a, z, `{"tool":"account","name":"www-data"}`); result["has_login_shell"] != false || !strings.Contains(check.Result, "没有登录 shell") {
		t.Fatalf("%+v", result)
	}
	if result, _ = look(t, a, z, `{"tool":"account","name":"root"}`); result["password"] != "没有可用的密码（已锁定或从未设置）" || result["can_become_root"] != true {
		t.Fatalf("%+v", result)
	}
}

func TestProcessLookupsReadProc(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("needs /proc")
	}
	a, _ := newConfiguredAgent(t)
	a.mu.Lock()
	a.sensorRoot = "/"
	a.mu.Unlock()
	z := newAliaser(nil, nil)
	result, check := a.runCheck(checkRequest{Tool: "process", PID: os.Getpid()}, z)
	if check.Failed || result["running"] != true || result["command_line"] == "" || result["executable"] == "" || result["parents_nearest_first"] == nil {
		t.Fatalf("%+v %+v", result, check)
	}
	result, check = a.runCheck(checkRequest{Tool: "process", Name: filepath.Base(os.Args[0])}, z)
	if check.Failed || result["total"].(int) < 1 {
		t.Fatalf("%+v %+v", result, check)
	}
	if result, _ = a.runCheck(checkRequest{Tool: "process", PID: 1 << 30}, z); result["running"] != false {
		t.Fatalf("%+v", result)
	}
}

func TestAssistantLooksAtTheHostBeforeItAnswers(t *testing.T) {
	c, model, _ := chatSetup(t, map[string]any{"title": "自检脚本", "analysis": "这是 账号A 自己的自检脚本，内容只是连接 外部地址B 并读取笔记，没有危险操作。", "suggestions": []map[string]any{{"title": "标记为已处理", "detail": "确认无害", "action": map[string]string{"kind": "resolve", "target": "告警1"}}}})
	root := c.a.sensorRoot
	_ = os.MkdirAll(filepath.Join(root, "tmp"), 0755)
	_ = os.WriteFile(filepath.Join(root, "tmp", "helper_selftest.py"), []byte(selftest), 0644)
	_ = os.WriteFile(filepath.Join(root, "etc", "shadow"), []byte("devuser:$y$j9T$abcdefgh$ijklmnop:19000::::::\n"), 0600)
	model.script = []string{`{"investigate":[{"tool":"read_file","path":"/tmp/helper_selftest.py"},{"tool":"file_info","path":"/home/账号A/missing"},{"tool":"read_file","path":"/etc/shadow"},{"tool":"rm","path":"/tmp/helper_selftest.py"}]}`}
	_, conv := c.call("POST", "/api/v1/conversations", `{"kind":"alert","id":"al-1"}`)
	conv = c.settled(conv["id"].(string))

	model.mu.Lock()
	inputs := append([]string{}, model.inputs...)
	model.mu.Unlock()
	if len(inputs) != 2 {
		t.Fatalf("one round of lookups, then the answer: %d calls", len(inputs))
	}
	if !strings.Contains(inputs[0], `"rounds_left":`+itoa(maxCheckRounds)) || !strings.Contains(inputs[0], `"read_file"`) || strings.Contains(inputs[0], "import socket") {
		t.Fatalf("first call offers the lookups and has no results yet: %s", inputs[0])
	}
	for _, private := range []string{"devuser", "240.0.0.142", "hunter2", "$y$j9T$"} {
		if strings.Contains(inputs[1], private) {
			t.Fatalf("second call leaked %q: %s", private, inputs[1])
		}
	}
	for _, wanted := range []string{"import socket", `DB_PASSWORD = [已隐藏]`, `"rounds_left":` + itoa(maxCheckRounds-1), "内容不提供给 AI", `"exists":false`} {
		if !strings.Contains(inputs[1], wanted) {
			t.Fatalf("second call lacks %q: %s", wanted, inputs[1])
		}
	}
	msgs := conv["messages"].([]any)
	reply := msgs[len(msgs)-1].(map[string]any)
	checks := reply["checks"].([]any)
	if len(checks) != 3 || conv["working"] != nil || !strings.Contains(reply["text"].(string), "devuser 自己的自检脚本") {
		t.Fatalf("three lookups ran (the unknown tool was dropped) and are kept with the reply: %+v", reply)
	}
	second := checks[1].(map[string]any)
	if second["tool"] != "file_info" || second["target"] != "/home/devuser/missing" || !strings.Contains(second["result"].(string), "不存在") {
		t.Fatalf("the console shows real names: %+v", second)
	}

	// A follow-up is told what was already looked at.
	c.call("POST", "/api/v1/conversations/"+conv["id"].(string)+"/messages", `{"text":"确定安全吗？"}`)
	c.settled(conv["id"].(string))
	if last := model.last(); !strings.Contains(last, "当时核查过：查看文件 /tmp/helper_selftest.py") {
		t.Fatalf("history lost the lookups: %s", last)
	}
}

func TestAssistantThatOnlyKeepsLookingIsStopped(t *testing.T) {
	c, model, _ := chatSetup(t, map[string]any{"investigate": []map[string]any{{"tool": "listeners"}}})
	_, conv := c.call("POST", "/api/v1/conversations", `{"kind":"alert","id":"al-1"}`)
	conv = c.settled(conv["id"].(string))
	model.mu.Lock()
	calls := len(model.inputs)
	final := model.inputs[calls-1]
	model.mu.Unlock()
	msgs := conv["messages"].([]any)
	reply := msgs[len(msgs)-1].(map[string]any)
	if calls != maxCheckRounds+1 || !strings.Contains(final, `"rounds_left":0`) || !strings.Contains(reply["error"].(string), "没有给出结论") || len(reply["checks"].([]any)) != maxCheckRounds {
		t.Fatalf("calls=%d reply=%+v", calls, reply)
	}
}

func TestOwnerCanKeepTheAssistantFromLooking(t *testing.T) {
	c, model, _ := chatSetup(t, goodReply)
	c.a.mu.Lock()
	c.a.config.AI.NoInvestigation = true
	c.a.mu.Unlock()
	model.script = []string{`{"investigate":[{"tool":"listeners"}]}`}
	_, conv := c.call("POST", "/api/v1/conversations", `{"kind":"alert","id":"al-1"}`)
	conv = c.settled(conv["id"].(string))
	msgs := conv["messages"].([]any)
	reply := msgs[len(msgs)-1].(map[string]any)
	if strings.Contains(model.last(), `"investigation"`) || reply["checks"] != nil || reply["error"] == nil {
		t.Fatalf("no lookups are offered or run when switched off: %+v", reply)
	}
}

func TestLookupsFollowLinksBelowTheHostRoot(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs symbolic links")
	}
	a, z := lookupAgent(t)
	root := a.sensorRoot
	for link, target := range map[string]string{
		"etc/alternatives-helper":               "/tmp/helper_selftest.py",
		"var/run":                               "/tmp",
		"tmp/relative":                          "helper_selftest.py",
		"tmp/passwords":                         "/etc/shadow",
		"tmp/loop":                              "/tmp/loop",
		"etc/systemd/system/vendor.service":     "/usr/lib/systemd/system/vendor.service",
		"usr/lib/systemd/system/vendor.service": "",
	} {
		full := filepath.Join(root, filepath.FromSlash(link))
		_ = os.MkdirAll(filepath.Dir(full), 0755)
		if target == "" {
			_ = os.WriteFile(full, []byte("[Service]\nExecStart=/usr/bin/vendor\n"), 0644)
		} else if err := os.Symlink(target, full); err != nil {
			t.Fatal(err)
		}
	}
	for request, says := range map[string]string{
		`{"tool":"read_file","path":"/etc/alternatives-helper"}`:    "第 1–6 行",
		`{"tool":"read_file","path":"/var/run/helper_selftest.py"}`: "第 1–6 行",
		`{"tool":"read_file","path":"/tmp/relative"}`:               "第 1–6 行",
		`{"tool":"read_file","path":"/tmp/passwords"}`:              "没有读取内容",
		`{"tool":"read_file","path":"/tmp/loop"}`:                   "符号链接",
		`{"tool":"file_info","path":"/tmp/relative"}`:               "符号链接",
		`{"tool":"list_dir","path":"/var/run"}`:                     "项",
		`{"tool":"service","name":"vendor.service"}`:                "有定义文件",
	} {
		result, check := look(t, a, z, request)
		if check.Failed || !strings.Contains(check.Result, says) {
			t.Errorf("%s: %+v %+v", request, check, result)
		}
	}
	if result, _ := look(t, a, z, `{"tool":"service","name":"vendor.service"}`); result["definition_file"] != "/usr/lib/systemd/system/vendor.service" || result["origin"] != "随软件包安装的" {
		t.Fatalf("%+v", result)
	}
	if result, _ := look(t, a, z, `{"tool":"read_file","path":"/etc/alternatives-helper"}`); result["is_link_to"] != "/tmp/helper_selftest.py" {
		t.Fatalf("%+v", result)
	}
}

package hostagent

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"donghuang/hostweb"
	"donghuang/internal/inventory"
	"donghuang/internal/vuln"
)

// Local-only browser harness. Captured production evidence is read-only; the
// separate synthetic scenario uses a simulated executor for UI action tests.
func TestWorkspaceConsole(t *testing.T) {
	descriptor := os.Getenv("DONGHUANG_WORKSPACE_DESCRIPTOR")
	if descriptor == "" {
		t.Skip("explicit local browser harness not requested")
	}
	dir := filepath.Dir(descriptor)
	c := DefaultConfig()
	c.ManagementAllowlist = []string{"192.0.2.99/32"}
	a, err := NewWithConfig(c, filepath.Join(dir, "state"), false, filepath.Join(dir, "host.json"))
	if err != nil {
		t.Fatal(err)
	}
	runner := &transactionRunner{}
	capture := os.Getenv("DONGHUANG_WORKSPACE_CAPTURE")
	if capture != "" {
		var data struct {
			Inventory inventory.Snapshot `json:"inventory"`
			Status    Status             `json:"status"`
			State     *State             `json:"state"`
			Details   []struct {
				Alert    AlertItem       `json:"alert"`
				Evidence []Event         `json:"evidence"`
				Actions  []ActionReceipt `json:"actions"`
			} `json:"details"`
		}
		b, err := os.ReadFile(capture)
		if err != nil {
			t.Fatal(err)
		}
		if err = json.Unmarshal(b, &data); err != nil {
			t.Fatal(err)
		}
		a.inventory = data.Inventory
		a.inventoryState = data.Inventory.Status
		a.status = data.Status
		a.status.Replay = true
		seen := map[string]bool{}
		actions := map[string]bool{}
		for _, d := range data.Details {
			alert := d.Alert.Alert
			alert.Evidence = []string{}
			for _, e := range d.Evidence {
				alert.Evidence = append(alert.Evidence, e.ID)
				if !seen[e.ID] {
					seen[e.ID] = true
					a.state.Events = append(a.state.Events, e)
				}
			}
			a.state.Alerts = append(a.state.Alerts, alert)
			a.state.Reviews[alert.ID] = d.Alert.Review
			for _, r := range d.Actions {
				if !actions[r.ID] {
					actions[r.ID] = true
					a.state.Actions = append(a.state.Actions, r)
				}
			}
		}
		if data.State != nil {
			a.state = *data.State
		}
	} else {
		if err = a.InitNetwork(context.Background(), runner); err != nil {
			t.Fatal(err)
		}
		now := time.Now().UTC()
		asset := inventory.Asset{ID: "workspace-nginx", ObservedType: "nginx", Protocol: "tcp", Port: 8080, Address: "0.0.0.0", BindScope: "all_interfaces", Namespace: "host", Processes: []inventory.Process{{PID: 100, Executable: "/usr/sbin/nginx", Unit: "nginx.service"}}}
		asset.Packages = []inventory.Package{}
		asset.Dependencies = []inventory.Dependency{}
		asset.EvidenceIDs = []string{"workspace-process"}
		a.inventory = inventory.Snapshot{Status: "ready", CollectedAt: now, Assets: []inventory.Asset{asset}, Packages: []inventory.Package{}, Warnings: []string{}, OS: map[string]string{"PRETTY_NAME": "隔离浏览器测试场景"}}
		a.inventoryState = "ready"
		a.state.Events = []Event{{ID: "workspace-event", Kind: "web_probe", Source: "198.51.100.20", Time: now, Port: 8080, Protocol: "TCP", AssetIDs: []string{asset.ID}, Summary: "隔离测试：服务出现路径探测", Detail: "无害自建样本；未运行漏洞载荷"}}
		a.state.Alerts = []Alert{{ID: "workspace-alert", Kind: "web_probe", Source: "198.51.100.20", Time: now, Severity: "high", Summary: "隔离测试：版本风险与探测并存", Evidence: []string{"workspace-event"}, AssetIDs: []string{asset.ID}, AssetContext: []AssetContext{{ID: asset.ID, Type: "nginx", Address: "0.0.0.0", Protocol: "tcp", Port: 8080, BindScope: "all_interfaces", ObservedAt: now}}, RiskEvidence: []RiskEvidence{{FindingID: "workspace-risk", CVE: "CVE-TEST-ONLY", Status: "suspected", Component: "nginx", Relationship: "same_directly_running_asset", At: now}}, Action: "observe", Compromise: "unconfirmed"}}
		a.CollectorState("connected", "隔离夹具，非真实 Linux 采集")
		// Opt-in: a simulated stop helper, so the stop and restore screens can
		// be exercised without touching any real service.
		if os.Getenv("DONGHUANG_WORKSPACE_SERVICES") != "" {
			a.services = &fakeServices{available: true}
		}
		// Opt-in: what a server on the public internet looks like after a few
		// days, for the automatic-blocking screens.
		// Opt-in: a directory standing in for the host's files, with a script
		// that ran from /tmp, so the assistant's own lookups can be watched.
		if root := os.Getenv("DONGHUANG_WORKSPACE_ROOT"); root != "" {
			a.sensorRoot = root
			e := Event{ID: "workspace-script", Kind: "temporary_script", Source: "local", Time: now.Add(-35 * time.Minute), Path: "/tmp/helper_selftest.py", Summary: "临时目录里的脚本被运行", Detail: "解释器 /usr/bin/python3 运行了 /tmp 下的脚本"}
			a.state.Events = append(a.state.Events, e)
			a.state.Alerts = append(a.state.Alerts, Alert{ID: "workspace-script-alert", Kind: "temporary_script", Source: "local", Severity: "high", Time: e.Time, FirstSeen: e.Time, Summary: "临时目录里的脚本被运行", Evidence: []string{e.ID}, Count: 1, Action: "observe", Compromise: "unconfirmed"})
		}
		if scene := os.Getenv("DONGHUANG_WORKSPACE_SCENE"); scene == "internet" || scene == "speed" {
			c.ManagementAllowlist = []string{}
			a.config = c.Clone()
			seedInternetScene(a, asset.ID, now)
			// Opt-in: the same server while an attack program is at work on
			// it, and with the basics it would have found left undone.
			if scene == "speed" {
				seedSpeedScene(a, asset.ID, now)
			}
		}
		if err = SaveConfig(filepath.Join(dir, "host.json"), c); err != nil {
			t.Fatal(err)
		}
		if err = a.commitEvidence(a.state, now); err != nil {
			t.Fatal(err)
		}
	}
	address := "127.0.0.1:0"
	publishTestReadModels(t, a)
	a.StartReadModels(context.Background())
	if value := os.Getenv("DONGHUANG_WORKSPACE_LISTEN"); value != "" {
		host, _, splitErr := net.SplitHostPort(value)
		if ip := net.ParseIP(host); splitErr != nil || ip == nil || !ip.IsLoopback() {
			t.Fatal("the browser harness listens on loopback only")
		}
		address = value
	}
	listener, err := net.Listen("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	random := make([]byte, 32)
	if _, err = rand.Read(random); err != nil {
		t.Fatal(err)
	}
	token := hex.EncodeToString(random)
	if value := os.Getenv("DONGHUANG_WORKSPACE_TOKEN"); len(value) >= 32 && len(value) <= 256 {
		token = value
	}
	handler := hostHandler(a, token, listener.Addr().String(), hostweb.Assets, runner)
	server := &http.Server{ReadHeaderTimeout: time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if capture != "" && r.Method != "GET" && r.Method != "HEAD" {
			http.Error(w, "Captured evidence console is read-only", 405)
			return
		}
		handler.ServeHTTP(w, r)
	})}
	defer server.Close()
	b, _ := json.Marshal(map[string]any{"address": listener.Addr().String(), "token": token, "pid": os.Getpid(), "captured": capture != ""})
	if err = os.WriteFile(descriptor, b, 0600); err != nil {
		t.Fatal(err)
	}
	if err = server.Serve(listener); err != nil && err != http.ErrServerClosed {
		t.Fatal(err)
	}
}

func seedInternetScene(a *Agent, assetID string, now time.Time) {
	login := func(i int, source, user string, ago time.Duration) {
		e := Event{ID: "scene-login-" + itoa(i), Kind: "ssh_success", Source: source, User: user, Auth: "publickey", Time: now.Add(-ago), Summary: "SSH 认证成功；不代表已确认入侵"}
		a.state.Events = append(a.state.Events, e)
		recordLogin(&a.state.Sensors, e)
	}
	login(1, "203.0.113.149", "root", 40*time.Minute)
	login(2, "203.0.113.149", "root", 26*time.Hour)
	login(3, "203.0.113.149", "deploy", 50*time.Hour)
	login(4, "192.168.1.20", "root", 6*24*time.Hour)
	observe := func(id, kind, source, severity string, count int, ago time.Duration) {
		e := Event{ID: id + "-e", Kind: kind, Source: source, Time: now.Add(-ago), Summary: kindLabel(kind)}
		a.state.Events = append(a.state.Events, e)
		a.state.Alerts = append(a.state.Alerts, Alert{ID: id, Kind: kind, Source: source, Severity: severity, Time: now.Add(-ago), FirstSeen: now.Add(-ago - time.Minute), Summary: kindLabel(kind), Evidence: []string{e.ID}, Count: count, Action: "observe", ActionDetail: "观察模式，仅告警", AssetIDs: []string{assetID}})
	}
	for i, source := range []string{"203.0.113.150", "203.0.113.151", "203.0.113.152", "203.0.113.153", "203.0.113.154", "203.0.113.155"} {
		observe("scene-brute-"+itoa(i), "ssh_bruteforce", source, "high", 1, time.Duration(i+1)*47*time.Minute)
	}
	observe("scene-web-1", "web_probe", "203.0.113.156", "medium", 14, 3*time.Hour)
	observe("scene-web-2", "web_probe", "10.0.0.5", "medium", 31, 5*time.Hour)
	observe("scene-scan-1", "port_scan", "203.0.113.157", "high", 1, 9*time.Hour)
	// Two addresses blocked while automatic blocking was on last week.
	for i, source := range []string{"203.0.113.158", "203.0.113.159"} {
		id := "scene-blocked-" + itoa(i)
		at := now.Add(-time.Duration(30+i*9) * time.Hour)
		e := Event{ID: id + "-e", Kind: "ssh_failure", Source: source, Time: at, Summary: "SSH 认证失败"}
		a.state.Events = append(a.state.Events, e)
		a.state.Alerts = append(a.state.Alerts, Alert{ID: id, Kind: "ssh_bruteforce", Source: source, Severity: "high", Time: at, Summary: kindLabel("ssh_bruteforce"), Evidence: []string{e.ID}, Count: 1, Action: "blocked", ActionDetail: "nftables 已接受该来源的临时丢弃规则；到期由内核移除", Expires: at.Add(10 * time.Minute)})
	}
	a.state.BlockEffects = map[string]BlockEffect{
		"203.0.113.158": {Packets: 412, Since: now.Add(-30 * time.Hour), Updated: now.Add(-30*time.Hour + 9*time.Minute)},
		"203.0.113.159": {Packets: 0, Since: now.Add(-39 * time.Hour), Updated: now.Add(-39 * time.Hour)},
		"203.0.113.139": {Packets: 1873, Raw: 1873, Since: now.Add(-6 * time.Minute), Updated: now.Add(-20 * time.Second)},
	}
	// A scan with two open vulnerabilities, and the answers to two retests.
	a.vulnState = vuln.Empty()
	a.vulnState.State, a.vulnState.Completed, a.vulnState.Detail = "ready", now.Add(-20*time.Minute), "已核对 412 个系统包、3 项精确依赖"
	a.vulnState.Findings = []vuln.Finding{
		{ID: "scene-minimist", Vulnerability: "GHSA-xvch-5gv4-984h", Component: "minimist", Ecosystem: "npm", Installed: "1.2.0", Fixed: "1.2.6", Status: "affected", Severity: "critical", Path: "osv", Priority: 60, Summary: "minimist 原型污染", Reason: "OSV 按实际安装的精确版本返回受影响", Remediation: "升级到修复版本后重启应用并复扫", AssetIDs: []string{assetID}, FirstSeen: now.Add(-50 * time.Hour), LastSeen: now.Add(-20 * time.Minute)},
		{ID: "scene-openssl", Vulnerability: "CVE-2026-31337", Component: "openssl", Ecosystem: "ubuntu", Installed: "3.0.13-0ubuntu3.4", Fixed: "3.0.13-0ubuntu3.6", Status: "affected", Severity: "high", Path: "osv", Priority: 40, Summary: "OpenSSL 握手处理缺陷", Reason: "安装版本低于发行版修复版本", Remediation: "升级到发行版修复版本，重启服务并复扫", Command: "sudo apt-get update && sudo apt-get install --only-upgrade openssl libssl3t64", FirstSeen: now.Add(-50 * time.Hour), LastSeen: now.Add(-20 * time.Minute)},
	}
	a.retests = []Retest{
		{FindingID: "scene-lodash", Vulnerability: "GHSA-35jh-r3h4-6jhm", Component: "lodash", Before: "4.17.15", Requested: now.Add(-22 * time.Minute), Outcome: "fixed", Detail: "复测通过：现在安装的是 4.17.21，不受这个漏洞影响。", Finished: now.Add(-20 * time.Minute)},
		{FindingID: "scene-openssl", Vulnerability: "CVE-2026-31337", Component: "openssl", Before: "3.0.13-0ubuntu3.4", Requested: now.Add(-22 * time.Minute), Outcome: "still", Detail: "仍然检测到 openssl 3.0.13-0ubuntu3.4，需要升级到 3.0.13-0ubuntu3.6 或更高。", Finished: now.Add(-20 * time.Minute)},
	}
	a.state.ManualBlocks = map[string]time.Time{"203.0.113.139": now.Add(24 * time.Minute)}
	// What the checks find on a typical small cloud server: a cache open to
	// everyone, password logins left on by the image, a kernel update waiting.
	a.inventory.OS["ID"] = "ubuntu"
	a.inventory.Packages = []inventory.Package{{Name: "unattended-upgrades", Version: "2.9.1"}}
	a.inventory.Assets = append(a.inventory.Assets, inventory.Asset{ID: "scene-redis", ObservedType: "redis", Protocol: "tcp", Port: 6379, Address: "0.0.0.0", BindScope: "all_interfaces", Namespace: "host",
		Processes: []inventory.Process{{PID: 812, Executable: "/usr/bin/redis-check-rdb", Unit: "redis-server.service"}}, Packages: []inventory.Package{}, Dependencies: []inventory.Dependency{}, EvidenceIDs: []string{"scene-redis-process"}})
	a.posture = postureFacts{at: now, sshd: "read", sshdComplete: true, sshdDropIn: true, updates: "on", reboot: "yes", rebootPackage: []string{"linux-image-6.8.0-60-generic"},
		sshdValue:  map[string]string{"passwordauthentication": "yes"},
		sshdSource: map[string]string{"passwordauthentication": "/etc/ssh/sshd_config.d/50-cloud-init.conf"}}
	a.state.Actions = append(a.state.Actions, ActionReceipt{ID: "scene-manual-block", Kind: "block", Source: "203.0.113.139", Reason: "反复扫描后台登录页", Status: "applied", Detail: "操作已执行并记录", Time: now.Add(-6 * time.Minute), Expires: now.Add(24 * time.Minute), Origin: "manual"})
}

func seedSpeedScene(a *Agent, assetID string, now time.Time) {
	session := []ProcessEvidence{{PID: 4310, PPID: 4301, UID: "0", Executable: "/usr/bin/curl"}, {PID: 4301, PPID: 4290, UID: "0", Executable: "/usr/bin/bash"}, {PID: 4290, PPID: 1022, UID: "0", Executable: "/usr/sbin/sshd"}}
	observe := func(id, kind, source, severity, summary, action string, ago time.Duration, e Event) {
		e.ID, e.Kind, e.Time, e.Summary = id+"-e", kind, now.Add(-ago), summary
		if e.Source == "" {
			e.Source = source
		}
		a.state.Events = append(a.state.Events, e)
		a.state.Alerts = append(a.state.Alerts, Alert{ID: id, Kind: kind, Source: source, Severity: severity, Time: e.Time, FirstSeen: e.Time, Summary: summary, Evidence: []string{e.ID}, Count: 1, Action: "observe", ActionDetail: action, Compromise: "unconfirmed"})
	}
	login := Event{ID: "speed-login", Kind: "ssh_success", Source: "203.0.113.160", User: "root", Auth: "password", Time: now.Add(-9 * time.Minute), Summary: "SSH 认证成功；不代表已确认入侵"}
	a.state.Events = append(a.state.Events, login)
	recordLogin(&a.state.Sensors, login)
	observe("speed-spray", "ssh_spray", "multiple", "medium", "7 个地址在 120 秒内一共猜了 26 次 SSH 密码，每个地址都没到单独告警的次数", "来源分散，每个地址都没到自动封禁的次数；关闭 SSH 密码登录可以让这类尝试全部失效", 12*time.Minute, Event{User: "root"})
	observe("speed-guessed", "ssh_success_after_spray", "203.0.113.160", "high", "6 个地址轮流猜了账号 root 的密码 19 次，随后一个没有在这里登录过的地址用密码登录成功；需要核对是不是本人", "观察模式，仅告警", 9*time.Minute, Event{User: "root", Auth: "password"})
	observe("speed-pace", "machine_speed", "203.0.113.160", "high", "账号 root 在以机器的速度执行命令", "记录证据，管理员核对后处置", 6*time.Minute, Event{Sensor: "auditd", User: "root", UID: "0", PID: 4310, PPID: 4301, ProcessChain: session,
		Detail: "账号 root 在最近 5 分钟里有 118 秒在启动新命令，共 131 条，分布在 3 次登录里。人在键盘前通常一小时只执行几十条。运行最多的程序：curl ×31、cat ×24、find ×17、id ×9、ss ×8、mysql ×6。这些命令都不是在交互终端里输入的。这个账号最近一次登录来自 203.0.113.160（密码登录，这个地址是最近 24 小时内才第一次登录的）。只记录了程序名，没有保存命令内容。"})
	observe("speed-tunnel", "tunnel_tool", "local", "medium", "隧道或内网穿透程序在运行：frp", "记录证据，管理员核对后处置", 4*time.Minute, Event{Path: "/var/tmp/.cache/frpc", PID: 4502, PPID: 1, UID: "0", Detail: "按程序文件名识别，改过名字的隧道程序认不出来；仅保存进程身份与执行路径，不采集命令行参数"})
	observe("speed-lateral", "lateral_scan", "local", "high", "这台服务器在 10 分钟内连接了内网 23 台机器的管理或数据库端口（SSH 22、Redis 6379、MySQL 3306），由账号 root 的程序发起", "只记录和提醒，没有拦截这些连接", 2*time.Minute, Event{Destination: "10.0.3.41", Port: 22, Protocol: "TCP", UID: "0"})

	a.inventory.Assets = append(a.inventory.Assets, inventory.Asset{ID: "scene-mysql", ObservedType: "mysql", Protocol: "tcp", Port: 3306, Address: "127.0.0.1", BindScope: "loopback", Namespace: "host",
		Processes: []inventory.Process{{PID: 901, Executable: "/usr/sbin/mysqld", Unit: "mysql.service"}}, Packages: []inventory.Package{}, Dependencies: []inventory.Dependency{}, EvidenceIDs: []string{"scene-mysql-process"}})
	a.posture.probes, a.posture.shadow, a.posture.emptyPasswords = true, "read", []string{"test"}
	a.posture.stores = map[string]storeAuth{
		"redis:6379": {kind: "redis", port: 6379, scope: "all_interfaces", asset: "scene-redis", state: "open", at: now},
		"mysql:3306": {kind: "mysql", port: 3306, scope: "loopback", asset: "scene-mysql", state: "open", at: now},
	}
	a.posture.webAt, a.posture.webPorts = now, "8080"
	a.posture.web = []webExposure{{port: 8080, asset: assetID, what: "git", item: "/.git/HEAD"}, {port: 8080, asset: assetID, what: "backup", item: "/backup.zip"}, {port: 8080, asset: assetID, what: "backup", item: "shop.example.com/db.sql"}, {port: 8080, asset: assetID, what: "listing", item: "/uploads/"}}
	a.posture.shares = []openShare{{key: shareKey("nfs", "/srv/share"), service: "nfs", port: 2049, writable: true, title: "NFS 把目录 /srv/share 共享给了任何机器", evidence: "/etc/exports 里 /srv/share 的共享对象是所有机器"}}
	a.inventory.Assets = append(a.inventory.Assets, inventory.Asset{ID: "scene-nfs", ObservedType: "unknown", Protocol: "tcp", Port: 2049, Address: "0.0.0.0", BindScope: "all_interfaces", Namespace: "host", Processes: []inventory.Process{}, Packages: []inventory.Package{}, Dependencies: []inventory.Dependency{}, EvidenceIDs: []string{"scene-nfs-socket"}})
}

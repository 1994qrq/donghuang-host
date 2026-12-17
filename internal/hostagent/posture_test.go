package hostagent

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"donghuang/internal/inventory"
)

// hostFiles lays out a host root holding the given files; a name ending in a
// slash becomes a directory.
func hostFiles(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for name, body := range files {
		full := filepath.Join(root, filepath.FromSlash(name))
		if strings.HasSuffix(name, "/") {
			if err := os.MkdirAll(full, 0755); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

const sshdMain = "# vendor defaults\nInclude /etc/ssh/sshd_config.d/*.conf\nKbdInteractiveAuthentication no\nUsePAM yes\n"

func listener(id, exe string, port uint16, scope string) inventory.Asset {
	return inventory.Asset{ID: id, Protocol: "tcp", Port: port, BindScope: scope, ObservedType: "unknown", Processes: []inventory.Process{{PID: int(port), Executable: exe}}}
}

// postureAgent is an Ubuntu host with the given files and listeners.
func postureAgent(t *testing.T, files map[string]string, assets ...inventory.Asset) *Agent {
	t.Helper()
	a, _ := newConfiguredAgent(t)
	a.mu.Lock()
	a.sensorRoot = hostFiles(t, files)
	a.inventory = inventory.Snapshot{Status: "ready", CollectedAt: time.Now().UTC(), OS: map[string]string{"ID": "ubuntu"}, Assets: assets, Packages: []inventory.Package{{Name: "unattended-upgrades"}, {Name: "openssh-server"}}}
	a.mu.Unlock()
	a.CollectPosture(time.Now())
	return a
}

func postureOf(a *Agent, id string) PostureCheck {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, check := range a.postureLocked(time.Now()) {
		if check.ID == id {
			return check
		}
	}
	return PostureCheck{}
}

func TestSSHDSettingsFollowTheFirstValueSSHDReads(t *testing.T) {
	for name, tc := range map[string]struct {
		files            map[string]string
		password, source string
		dropIn, complete bool
	}{
		"earliest drop-in wins over a later one and the main file": {map[string]string{
			"etc/ssh/sshd_config":                        sshdMain + "PasswordAuthentication yes\n",
			"etc/ssh/sshd_config.d/10-hardening.conf":    "PasswordAuthentication no\n",
			"etc/ssh/sshd_config.d/50-cloud-init.conf":   "PasswordAuthentication yes\n",
			"etc/ssh/sshd_config.d/60-not-a-config.bak":  "PasswordAuthentication yes\n",
			"etc/ssh/sshd_config.d/05-not-a-file.conf/x": "",
		}, "no", "/etc/ssh/sshd_config.d/10-hardening.conf", true, true},
		"a value before the include wins over every drop-in": {map[string]string{
			"etc/ssh/sshd_config":                     "PasswordAuthentication=yes\nInclude /etc/ssh/sshd_config.d/*.conf\n",
			"etc/ssh/sshd_config.d/10-hardening.conf": "PasswordAuthentication no\n",
		}, "yes", "/etc/ssh/sshd_config", false, true},
		"a match block decides nothing for everyone else": {map[string]string{
			"etc/ssh/sshd_config": "Match User backup\n  PasswordAuthentication yes\n",
		}, "", "", false, true},
		"a relative include is read from /etc/ssh": {map[string]string{
			"etc/ssh/sshd_config": "include local.conf\n",
			"etc/ssh/local.conf":  "passwordauthentication \"No\"\n",
		}, "no", "/etc/ssh/local.conf", false, true},
		"an include that cannot be read leaves the answer open": {map[string]string{
			"etc/ssh/sshd_config":      "Include /etc/ssh/secret.conf\n",
			"etc/ssh/secret.conf/keep": "",
		}, "", "", false, false},
	} {
		facts := readPostureFacts(hostFiles(t, tc.files), time.Now())
		if facts.sshd != "read" || facts.sshdValue["passwordauthentication"] != tc.password || facts.sshdSource["passwordauthentication"] != tc.source || facts.sshdDropIn != tc.dropIn || facts.sshdComplete != tc.complete {
			t.Errorf("%s: %+v", name, facts)
		}
	}
	if facts := readPostureFacts(hostFiles(t, map[string]string{"etc/": ""}), time.Now()); facts.sshd != "absent" {
		t.Fatalf("no sshd_config means no SSH server: %+v", facts)
	}
}

func TestExposedDataStoresAreFoundByTheProgramThatListens(t *testing.T) {
	a := postureAgent(t, nil,
		listener("redis", "/usr/bin/redis-check-rdb", 6379, "all_interfaces"),
		listener("redis-v6", "/usr/bin/redis-check-rdb", 6379, "all_interfaces"),
		listener("mysql", "/usr/sbin/mysqld", 3306, "loopback"),
		listener("pg-container", "/usr/bin/docker-proxy", 5432, "all_interfaces"),
		listener("web-container", "/usr/bin/docker-proxy", 8080, "all_interfaces"),
		listener("app-on-db-port", "/usr/bin/node", 27017, "all_interfaces"),
	)
	check := postureOf(a, "exposed_store")
	if check.State != "fail" || len(check.Findings) != 2 {
		t.Fatalf("one finding per exposed port, and only for data stores: %+v", check)
	}
	redis, container := check.Findings[0], check.Findings[1]
	if redis.Key != "exposed_store:tcp/6379" || redis.Severity != "high" || !redis.Restrictable || redis.AssetID != "redis" || !strings.Contains(redis.Title, "Redis") || !strings.Contains(strings.Join(redis.Steps, ""), "bind 127.0.0.1") {
		t.Fatalf("redis: %+v", redis)
	}
	if container.Key != "exposed_store:tcp/5432" || container.Restrictable || !strings.Contains(container.Evidence, "没有核对") || !strings.Contains(strings.Join(container.Steps, ""), "127.0.0.1:5432:5432") {
		t.Fatalf("a published container port is named by its port and says so: %+v", container)
	}

	// A port restriction of this product covers the exposure for as long as it lasts.
	a.mu.Lock()
	a.config.NetworkMonitor = true
	a.config.ManagementAllowlist = []string{"198.51.100.7/32"}
	a.state.PortRestrictions = map[string]PortRestriction{"0123456789abcdef0123456789abcdef": {ID: "0123456789abcdef0123456789abcdef", AssetID: "redis", Protocol: "tcp", Port: 6379, AllowedSources: []string{"198.51.100.7/32"}, Expires: time.Now().Add(30 * time.Minute), Mode: portModeAllow}}
	active := len(a.activePortRestrictionsLocked(time.Now()))
	open := []PostureFinding{}
	for _, f := range a.openPostureLocked(time.Now()) {
		if f.Check == "exposed_store" {
			open = append(open, f)
		}
	}
	a.mu.Unlock()
	if active != 1 || len(open) != 1 || open[0].Key != "exposed_store:tcp/5432" {
		t.Fatalf("restricted redis no longer needs the owner, the container port does: active=%d %+v", active, open)
	}
	if check = postureOf(a, "exposed_store"); check.State != "fail" || !check.Findings[0].Covered {
		t.Fatalf("%+v", check)
	}

	quiet := postureAgent(t, nil, listener("mysql", "/usr/sbin/mysqld", 3306, "loopback"))
	if check = postureOf(quiet, "exposed_store"); check.State != "pass" || !strings.Contains(check.Detail, "都只对本机开放") {
		t.Fatalf("%+v", check)
	}
	blind, _ := newConfiguredAgent(t)
	if check = postureOf(blind, "exposed_store"); check.State != "unknown" {
		t.Fatalf("no inventory yet is not a pass: %+v", check)
	}
}

func TestSSHPasswordCheckSpeaksToHowTheOwnerLogsIn(t *testing.T) {
	cloud := map[string]string{"etc/ssh/sshd_config": sshdMain, "etc/ssh/sshd_config.d/50-cloud-init.conf": "PasswordAuthentication yes\n"}
	a := postureAgent(t, cloud)
	check := postureOf(a, "ssh_password")
	if check.State != "fail" || len(check.Findings) != 1 {
		t.Fatalf("%+v", check)
	}
	f := check.Findings[0]
	if f.Severity != "medium" || !strings.Contains(f.Evidence, "50-cloud-init.conf") || f.Commands[0] != "echo 'PasswordAuthentication no' | sudo tee /etc/ssh/sshd_config.d/00-donghuang-password.conf" || f.Commands[1] != "sudo sshd -t && sudo systemctl reload ssh" || !strings.Contains(f.Steps[0], "先确认你能用密钥登录") {
		t.Fatalf("%+v", f)
	}

	// Password guessing on record makes it urgent; key logins on record make it safe to do.
	now := time.Now().UTC()
	if err := a.Process(context.Background(), journalLine(1, now, "Accepted publickey for devuser from 93.184.216.34 port 50000 ssh2: ED25519 SHA256:test", nil), now); err != nil {
		t.Fatal(err)
	}
	seedAlerts(t, a, Alert{ID: "guess", Kind: "ssh_bruteforce", Source: "93.184.216.99", Severity: "high", Time: now, Count: 3})
	f = postureOf(a, "ssh_password").Findings[0]
	if f.Severity != "high" || !strings.Contains(f.Explain, "3 次猜密码") || !strings.Contains(f.Steps[0], "都是用密钥登录的") {
		t.Fatalf("%+v", f)
	}
	a.mu.Lock()
	method := a.state.Sensors.Logins["93.184.216.34"].Method
	a.mu.Unlock()
	if method != "publickey" {
		t.Fatalf("login method not recorded: %q", method)
	}

	for name, tc := range map[string]struct {
		files map[string]string
		state string
		says  string
	}{
		"keys only":                   {map[string]string{"etc/ssh/sshd_config": sshdMain + "PasswordAuthentication no\n"}, "pass", "只能用密钥登录"},
		"default is to allow":         {map[string]string{"etc/ssh/sshd_config": sshdMain}, "fail", "可以用密码登录"},
		"no ssh server":               {map[string]string{"etc/": ""}, "pass", "没有安装 SSH"},
		"deciding file is unreadable": {map[string]string{"etc/ssh/sshd_config": "Include /etc/ssh/secret.conf\n", "etc/ssh/secret.conf/keep": ""}, "unknown", "读不到"},
	} {
		if check := postureOf(postureAgent(t, tc.files), "ssh_password"); check.State != tc.state || !strings.Contains(check.Detail, tc.says) {
			t.Errorf("%s: %+v", name, check)
		}
	}

	// Without the drop-in directory the line goes to the top of the main file,
	// and root logging in by password is its own finding.
	old := postureAgent(t, map[string]string{"etc/ssh/sshd_config": "PermitRootLogin yes\nPasswordAuthentication yes\n"})
	check = postureOf(old, "ssh_password")
	if len(check.Findings) != 2 || check.Findings[0].Commands[0] != "sudo sed -i '1i PasswordAuthentication no' /etc/ssh/sshd_config" || check.Findings[1].Key != "ssh_root_password" || check.Findings[1].Severity != "high" {
		t.Fatalf("%+v", check.Findings)
	}
}

func TestUpdateChecksReadWhatAptAndThePackageToolsLeft(t *testing.T) {
	on := "APT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"1\";\n"
	for name, tc := range map[string]struct {
		files           map[string]string
		updates, reboot string
	}{
		"on, nothing pending":          {map[string]string{"etc/apt/apt.conf.d/20auto-upgrades": on, "run/": ""}, "pass", "pass"},
		"a later file turns it off":    {map[string]string{"etc/apt/apt.conf.d/20auto-upgrades": on, "etc/apt/apt.conf.d/99local": "APT::Periodic::Unattended-Upgrade \"0\";\n", "run/": ""}, "fail", "pass"},
		"never configured":             {map[string]string{"etc/apt/apt.conf.d/01autoremove": "APT::NeverAutoRemove {};\n", "run/": ""}, "fail", "pass"},
		"kernel waiting for a restart": {map[string]string{"etc/apt/apt.conf.d/20auto-upgrades": on, "run/reboot-required": "*** System restart required ***\n", "run/reboot-required.pkgs": "linux-image-6.8.0-60-generic\nlinux-base\nlinux-base\n"}, "pass", "fail"},
	} {
		a := postureAgent(t, tc.files)
		updates, reboot := postureOf(a, "auto_updates"), postureOf(a, "reboot_required")
		if updates.State != tc.updates || reboot.State != tc.reboot {
			t.Errorf("%s: updates=%+v reboot=%+v", name, updates, reboot)
		}
		if reboot.State == "fail" && !strings.Contains(reboot.Findings[0].Evidence, "linux-image-6.8.0-60-generic、linux-base") {
			t.Errorf("%s: %+v", name, reboot.Findings[0])
		}
	}

	// The switch can be on while the package that does the work is gone.
	a := postureAgent(t, map[string]string{"etc/apt/apt.conf.d/20auto-upgrades": on})
	a.mu.Lock()
	a.inventory.Packages = []inventory.Package{{Name: "openssh-server"}}
	a.mu.Unlock()
	if check := postureOf(a, "auto_updates"); check.State != "fail" || !strings.Contains(check.Findings[0].Evidence, "没有安装 unattended-upgrades") {
		t.Fatalf("%+v", check)
	}
	// Another distribution is not judged by Debian's files.
	a.mu.Lock()
	a.inventory.OS = map[string]string{"ID": "rocky"}
	a.mu.Unlock()
	if updates, reboot := postureOf(a, "auto_updates"), postureOf(a, "reboot_required"); updates.State != "unknown" || reboot.State != "unknown" {
		t.Fatalf("%+v %+v", updates, reboot)
	}
}

func TestOwnerCanDeclareAPostureFindingIntended(t *testing.T) {
	a := postureAgent(t, map[string]string{"etc/ssh/sshd_config": sshdMain}, listener("redis", "/usr/bin/redis-server", 6379, "all_interfaces"))
	a.mu.Lock()
	revision := a.revision
	a.mu.Unlock()
	if err := a.AcceptPosture("exposed_store:tcp/6379", "", true, revision+7); err != ErrHostConfigConflict {
		t.Fatalf("a stale revision must be refused: %v", err)
	}
	if err := a.AcceptPosture("exposed_store:tcp/1", "x", true, revision); err == nil {
		t.Fatal("a finding that does not exist cannot be accepted")
	}
	if err := a.AcceptPosture("exposed_store:tcp/6379", " 只给内网的报表机用，安全组已限制 ", true, revision); err != nil {
		t.Fatal(err)
	}
	check := postureOf(a, "exposed_store")
	if check.State != "accepted" || check.Findings[0].Accepted == nil || check.Findings[0].Reason != "只给内网的报表机用，安全组已限制" {
		t.Fatalf("%+v", check)
	}
	a.mu.Lock()
	summary := a.postureSummaryLocked(time.Now())
	last := a.state.Actions[len(a.state.Actions)-1]
	next := a.revision
	a.mu.Unlock()
	if summary["open"] != 2 || summary["high"] != 0 || last.Kind != "posture_accept" || !strings.Contains(last.Detail, "Redis") || next == revision {
		t.Fatalf("summary=%+v receipt=%+v", summary, last)
	}

	// The decision is on disk, and survives the finding's absence for a while.
	a.mu.Lock()
	path, config, dir := a.configPath, a.config.Clone(), filepath.Dir(a.path)
	a.mu.Unlock()
	b, err := NewWithConfig(config, dir, false, path)
	if err != nil {
		t.Fatal(err)
	}
	if record := b.state.Sensors.Posture["exposed_store:tcp/6379"]; record.Accepted.IsZero() || record.First.IsZero() {
		t.Fatalf("not persisted: %+v", b.state.Sensors.Posture)
	}

	if err := a.AcceptPosture("exposed_store:tcp/6379", "", false, next); err != nil {
		t.Fatal(err)
	}
	if check = postureOf(a, "exposed_store"); check.State != "fail" || check.Findings[0].Accepted != nil {
		t.Fatalf("withdrawn acceptance must bring the finding back: %+v", check)
	}
}

func TestPostureRemembersFirstSightingAndForgetsAfterAMonth(t *testing.T) {
	a := postureAgent(t, map[string]string{"etc/ssh/sshd_config": sshdMain})
	first := postureOf(a, "ssh_password").Findings[0].First
	a.CollectPosture(time.Now().Add(3 * time.Hour))
	a.mu.Lock()
	record := a.state.Sensors.Posture["ssh_password"]
	a.mu.Unlock()
	if !record.First.Equal(first) || !record.Last.After(first.Add(2*time.Hour)) {
		t.Fatalf("first sighting is kept, last sighting moves: %+v", record)
	}
	// Fixed: the record stays for a month in case it comes back, then goes.
	a.mu.Lock()
	root := a.sensorRoot
	a.mu.Unlock()
	if err := os.WriteFile(filepath.Join(root, "etc", "ssh", "sshd_config"), []byte(sshdMain+"PasswordAuthentication no\n"), 0644); err != nil {
		t.Fatal(err)
	}
	a.CollectPosture(time.Now().Add(10 * 24 * time.Hour))
	a.mu.Lock()
	_, kept := a.state.Sensors.Posture["ssh_password"]
	a.mu.Unlock()
	if check := postureOf(a, "ssh_password"); check.State != "pass" || !kept {
		t.Fatalf("kept=%v %+v", kept, check)
	}
	a.CollectPosture(time.Now().Add(40 * 24 * time.Hour))
	a.mu.Lock()
	_, kept = a.state.Sensors.Posture["ssh_password"]
	a.mu.Unlock()
	if kept {
		t.Fatal("a finding gone for more than a month is forgotten")
	}
}

func TestPostureIsServedAndReachesTheSummaryAndTheAssistant(t *testing.T) {
	a := postureAgent(t, map[string]string{"etc/ssh/sshd_config": sshdMain, "run/": ""}, listener("redis", "/usr/bin/redis-server", 6379, "all_interfaces"))
	rec := httptest.NewRecorder()
	a.serveV1(rec, httptest.NewRequest("GET", "/api/v1/posture", nil), nil)
	var listed struct {
		Checks   []PostureCheck `json:"checks"`
		Revision uint64         `json:"revision"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &listed); err != nil || len(listed.Checks) != 10 || listed.Revision == 0 {
		t.Fatalf("%v %s", err, rec.Body.String())
	}
	states := map[string]string{}
	for _, check := range listed.Checks {
		states[check.ID] = check.State
	}
	if states["exposed_store"] != "fail" || states["ssh_password"] != "fail" || states["auto_updates"] != "fail" || states["reboot_required"] != "pass" {
		t.Fatalf("%+v", states)
	}

	rec = httptest.NewRecorder()
	r := httptest.NewRequest("POST", "/api/v1/posture/accept", strings.NewReader(`{"key":"ssh_password","reason":"堡垒机要求"}`))
	r.Header.Set("If-Match", `"`+itoa(int(listed.Revision))+`"`)
	a.serveV1(rec, r, nil)
	if rec.Code != 200 {
		t.Fatalf("%d %s", rec.Code, rec.Body.String())
	}

	summary := a.Summary()["posture"].(map[string]any)
	top := summary["top"].([]map[string]string)
	if summary["open"] != 2 || summary["high"] != 1 || summary["checks"] != 10 || summary["passed"] != 3 || summary["unknown"] != 4 || top[0]["key"] != "exposed_store:tcp/6379" {
		t.Fatalf("%+v", summary)
	}
	a.mu.Lock()
	overview := a.hostOverviewLocked(time.Now(), newAliaser(nil, nil))
	a.mu.Unlock()
	risks := overview["configuration_risks"].([]map[string]string)
	if len(risks) != 2 || risks[0]["severity"] != "high" || !strings.Contains(risks[0]["title"], "Redis") {
		t.Fatalf("the assistant is told the open findings, most serious first: %+v", risks)
	}
}

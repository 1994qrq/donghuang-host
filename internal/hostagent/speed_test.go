package hostagent

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"donghuang/internal/inventory"
)

// chainOf builds a process chain, leaf first, as the kernel reports it.
func chainOf(exes ...string) []ProcessEvidence {
	out := []ProcessEvidence{}
	for i, exe := range exes {
		out = append(out, ProcessEvidence{PID: 9000 + i, PPID: 9001 + i, Executable: exe, UID: "1000"})
	}
	return out
}

func TestOnlyCommandsALoginStartsItselfAreCounted(t *testing.T) {
	for name, tc := range map[string]struct {
		chain []ProcessEvidence
		want  bool
	}{
		"typed in an SSH shell": {chainOf("/usr/bin/curl", "/usr/bin/bash", "/usr/sbin/sshd"), true},
		"run as an SSH command": {chainOf("/usr/bin/bash", "/usr/sbin/sshd", "/usr/sbin/sshd"), true},
		"newer sshd":            {chainOf("/usr/bin/id", "/usr/bin/zsh", "/usr/lib/openssh/sshd-session"), true},
		"typed after sudo -i":   {chainOf("/usr/bin/cat", "/usr/bin/bash", "/usr/bin/sudo", "/usr/bin/bash", "/usr/sbin/sshd"), true},
		"inside tmux":           {chainOf("/usr/bin/ls", "/usr/bin/bash", "/usr/bin/tmux"), true},
		"compiler under make":   {chainOf("/usr/bin/gcc", "/usr/bin/make", "/usr/bin/bash", "/usr/sbin/sshd"), false},
		"line of a script":      {chainOf("/usr/bin/sed", "/usr/bin/bash", "/usr/bin/bash", "/usr/sbin/sshd"), false},
		"cron job":              {chainOf("/usr/bin/php", "/usr/bin/dash", "/usr/sbin/cron"), false},
		"web shell":             {chainOf("/usr/bin/id", "/usr/bin/dash", "/usr/sbin/php-fpm8.3"), false},
		"parent unknown":        {chainOf("/usr/bin/id"), false},
	} {
		if got := sessionCommand(tc.chain); got != tc.want {
			t.Errorf("%s: counted=%v", name, got)
		}
	}
}

// paceRun feeds commands of one login account to the pace counter.
type paceRun struct {
	a     *Agent
	state State
	n     int
}

func newPaceRun(t *testing.T) *paceRun {
	t.Helper()
	a, _ := lookupAgent(t)
	a.state.Sensors.Initialized = true
	a.state.Sensors.LearningUntil = time.Time{}
	return &paceRun{a: a, state: a.stateCopyLocked("")}
}

func (p *paceRun) run(uid string, at time.Time, chain []ProcessEvidence, times int) {
	for i := 0; i < times; i++ {
		p.n++
		p.a.observePaceLocked(&p.state, AuditRecord{BootID: strings.Repeat("a", 32), Time: at, Key: "donghuang_user_exec", Type: "exec", Success: true, LoginUID: uid, PID: 5000 + p.n, Exe: chain[0].Executable, Chain: chain},
			fmt.Sprint("record-", p.n), "7", false, at)
	}
}

func (p *paceRun) alerts(kind string) []Alert {
	out := []Alert{}
	for _, alert := range p.state.Alerts {
		if alert.Kind == kind {
			out = append(out, alert)
		}
	}
	return out
}

func TestAPersonABuildAndAPasteAreNotMachineSpeed(t *testing.T) {
	p := newPaceRun(t)
	start := time.Now().Add(-2 * time.Hour)
	typed := chainOf("/usr/bin/ls", "/usr/bin/bash", "/usr/sbin/sshd")
	// A busy hour at the keyboard: a command every twenty seconds, each with
	// the three helpers a fancy prompt runs.
	for i := 0; i < 180; i++ {
		p.run("1000", start.Add(time.Duration(i)*20*time.Second), typed, 4)
	}
	// A build: thousands of programs, none of them started by the session.
	for i := 0; i < 3000; i++ {
		p.run("1000", start.Add(time.Hour+time.Duration(i)*40*time.Millisecond), chainOf("/usr/bin/gcc", "/usr/bin/make", "/usr/bin/bash", "/usr/sbin/sshd"), 1)
	}
	// A pasted block and a shell start-up: many commands inside two seconds.
	p.run("1000", start.Add(90*time.Minute), typed, 150)
	p.run("1000", start.Add(90*time.Minute+time.Second), typed, 150)
	if len(p.state.Alerts) != 0 {
		t.Fatalf("%+v", p.state.Alerts)
	}
}

func TestAProgramDrivingALoginIsReported(t *testing.T) {
	p := newPaceRun(t)
	start := time.Now().Add(-20 * time.Minute)
	programs := []string{"/usr/bin/curl", "/usr/bin/cat", "/usr/bin/id", "/usr/bin/find"}
	// One command every two seconds, the pace quoted for attack agents.
	step := func(i int) {
		p.run("1000", start.Add(time.Duration(i)*2*time.Second), chainOf(programs[i%len(programs)], "/usr/bin/bash", "/usr/sbin/sshd"), 1)
	}
	for i := 0; i < 59; i++ {
		step(i)
	}
	if len(p.state.Alerts) != 0 {
		t.Fatal("fifty-nine seconds of commands is still under the line")
	}
	step(59)
	told := p.alerts("machine_speed")
	// The alert carries the address the account last logged in from, so the
	// owner can block it from the alert.
	if len(told) != 1 || told[0].Severity != "medium" || told[0].Source != "240.0.0.142" || !strings.Contains(told[0].Summary, "账号 devuser") {
		t.Fatalf("reported two minutes in: %+v", p.state.Alerts)
	}
	var ev Event
	for _, e := range p.state.Events {
		if e.Kind == "machine_speed" {
			ev = e
		}
	}
	for _, want := range []string{"60 秒在启动新命令", "共 60 条", "curl ×15", "不是在交互终端里输入的", "240.0.0.142（密钥登录）", "没有保存命令内容"} {
		if !strings.Contains(ev.Detail, want) {
			t.Errorf("detail lacks %q: %s", want, ev.Detail)
		}
	}
	if ev.User != "devuser" || len(ev.ProcessChain) != 3 {
		t.Fatalf("the event names the account and the session it came through: %+v", ev)
	}
	// It keeps going: one more report each five minutes, merged into the alert.
	for i := 60; i < 300; i++ {
		step(i)
	}
	if told = p.alerts("machine_speed"); len(told) != 1 || told[0].Count != 2 {
		t.Fatalf("%+v", told)
	}
	// The inbox does not file it under "what the account did after logging
	// in", which is how every other change from a login session is filed.
	p.a.state = p.state
	groups := p.a.inboxLocked(time.Now())
	if len(groups) != 1 || groups[0].Kind != "machine_speed" || groups[0].Risk != riskAttention || !strings.Contains(groups[0].Advice, "修改这个账号的密码") {
		t.Fatalf("%+v", groups)
	}
}

func TestMachineSpeedFromAGuessedPasswordIsSerious(t *testing.T) {
	p := newPaceRun(t)
	start := time.Now().Add(-10 * time.Minute)
	p.state.Events = append(p.state.Events, Event{ID: "login", Kind: "ssh_success", Source: "240.0.0.139", User: "devuser", Auth: "password", Time: start.Add(-time.Minute)})
	p.state.Sensors.Logins = map[string]LoginRecord{"240.0.0.139": {User: "devuser", First: start.Add(-time.Minute), Last: start.Add(-time.Minute), Count: 1, Method: "password"}}
	for i := 0; i < 60; i++ {
		p.run("1000", start.Add(time.Duration(i)*2*time.Second), chainOf("/usr/bin/wget", "/usr/sbin/sshd", "/usr/sbin/sshd"), 1)
	}
	told := p.alerts("machine_speed")
	if len(told) != 1 || told[0].Severity != "high" || told[0].Source != "240.0.0.139" {
		t.Fatalf("%+v", p.state.Alerts)
	}
	// A management source is named in the detail but never offered for blocking.
	m := newPaceRun(t)
	m.a.config.ManagementAllowlist = []string{"240.0.0.142/32"}
	for i := 0; i < 60; i++ {
		m.run("1000", start.Add(time.Duration(i)*2*time.Second), chainOf("/usr/bin/wget", "/usr/sbin/sshd", "/usr/sbin/sshd"), 1)
	}
	if told = m.alerts("machine_speed"); len(told) != 1 || told[0].Source != "local" || told[0].Severity != "medium" {
		t.Fatalf("%+v", told)
	}
	told = p.alerts("machine_speed")
	detail := p.state.Events[len(p.state.Events)-1].Detail
	if !strings.Contains(detail, "240.0.0.139（密码登录，这个地址是最近 24 小时内才第一次登录的）") {
		t.Fatal(detail)
	}
	p.a.state = p.state
	if groups := p.a.inboxLocked(time.Now()); len(groups) != 1 || groups[0].Risk != riskDanger {
		t.Fatalf("%+v", groups)
	}

	// The same pace from the address the owner always uses, with a key, during
	// a declared maintenance window is the owner's own tooling.
	q := newPaceRun(t)
	q.state.Sensors.Maintenance = &MaintenanceWindow{Started: start.Add(-time.Minute), Until: start.Add(time.Hour), Reason: "部署"}
	for i := 0; i < 60; i++ {
		q.run("1000", start.Add(time.Duration(i)*2*time.Second), chainOf("/usr/bin/rsync", "/usr/sbin/sshd", "/usr/sbin/sshd"), 1)
	}
	if len(q.alerts("machine_speed")) != 0 || len(q.alerts("maintenance_change")) != 1 || q.state.Alerts[0].Severity != "info" {
		t.Fatalf("%+v", q.state.Alerts)
	}
}

func TestManyAddressesGuessingTogetherAreOneMatter(t *testing.T) {
	d := NewDetector(DefaultConfig())
	now := time.Now()
	told := []*Alert{}
	n := 0
	fail := func(source, user string) {
		n++
		ev := Event{ID: fmt.Sprint("f", n), Kind: "ssh_failure", Source: source, User: user, Time: now}
		if d.Observe(ev, now) != nil {
			t.Fatal("no single address reaches the per-source count in this test")
		}
		if alert := d.Spray(ev, now, false); alert != nil {
			told = append(told, alert)
		}
	}
	// Six addresses, four tries each.
	for round := 0; round < 4; round++ {
		for s := 1; s <= 6; s++ {
			fail(fmt.Sprintf("203.0.113.%d", s), "root")
		}
	}
	if len(told) != 1 || told[0].Kind != "ssh_spray" || told[0].Source != "multiple" || told[0].Severity != "medium" || !strings.Contains(told[0].Summary, "6 个地址") || !strings.Contains(told[0].Summary, "20 次") || len(told[0].Evidence) != 20 {
		t.Fatalf("%+v", told)
	}

	login := func(source, user, auth string, established bool) *Alert {
		n++
		return d.Spray(Event{ID: fmt.Sprint("s", n), Kind: "ssh_success", Source: source, User: user, Auth: auth, Time: now}, now, established)
	}
	if login("240.0.0.142", "root", "password", true) != nil {
		t.Fatal("the owner logging in from a known address is not a guessed password")
	}
	if login("240.0.0.148", "root", "publickey", false) != nil {
		t.Fatal("a key cannot be guessed")
	}
	if login("240.0.0.148", "deploy", "password", false) != nil {
		t.Fatal("nobody was guessing that account")
	}
	alert := login("240.0.0.148", "root", "password", false)
	if alert == nil || alert.Kind != "ssh_success_after_spray" || alert.Source != "240.0.0.148" || alert.Severity != "high" || alert.Evidence[len(alert.Evidence)-1] != fmt.Sprint("s", n) || !strings.Contains(alert.Summary, "账号 root") {
		t.Fatalf("%+v", alert)
	}
}

func outboundLine(id int, at time.Time, dst string, port int) []byte {
	message := fmt.Sprintf("DH-OUT IN= OUT=ens33 SRC=192.168.200.128 DST=%s LEN=60 TOS=0x00 PREC=0x00 TTL=64 ID=1 DF PROTO=TCP SPT=40000 DPT=%d WINDOW=64240 RES=0x00 SYN URGP=0 UID=33 GID=33", dst, port)
	return journalLine(id, at, message, map[string]string{"_TRANSPORT": "kernel"})
}

func TestThisHostSweepingTheInternalNetworkIsReported(t *testing.T) {
	a, _ := lookupAgent(t)
	now := time.Now()
	for i, line := range [][]byte{
		outboundLine(1, now, "240.0.0.8", 22), // not an internal machine
		journalLine(2, now, "DH-OUT IN= OUT=ens33 SRC=192.168.200.128 DST=10.0.0.9 PROTO=TCP SPT=1 DPT=22 UID=0", nil), // a program writing to the log
	} {
		if ev, _, _ := ParseJournal(line); ev.Kind != "" {
			t.Fatalf("line %d accepted: %+v", i, ev)
		}
	}
	// An application and its database: one machine, however often.
	for i := 0; i < 30; i++ {
		if err := a.Process(context.Background(), outboundLine(100+i, now, "10.0.0.5", 3306), now); err != nil {
			t.Fatal(err)
		}
	}
	for i := 1; i <= 6; i++ {
		if err := a.Process(context.Background(), outboundLine(200+i, now, fmt.Sprintf("10.0.0.%d", 10+i), 22), now); err != nil {
			t.Fatal(err)
		}
	}
	if len(a.state.Alerts) != 0 {
		t.Fatalf("seven machines is under the line: %+v", a.state.Alerts)
	}
	if err := a.Process(context.Background(), outboundLine(300, now, "10.0.0.99", 445), now); err != nil {
		t.Fatal(err)
	}
	if len(a.state.Alerts) != 1 {
		t.Fatalf("%+v", a.state.Alerts)
	}
	alert := a.state.Alerts[0]
	if alert.Kind != "lateral_scan" || alert.Source != "local" || alert.Severity != "high" || alert.Action != "observe" || !strings.Contains(alert.ActionDetail, "没有拦截") {
		t.Fatalf("%+v", alert)
	}
	for _, want := range []string{"内网 8 台机器", "SSH 22", "MySQL 3306", "文件共享 445", "账号 www-data"} {
		if !strings.Contains(alert.Summary, want) {
			t.Errorf("summary lacks %q: %s", want, alert.Summary)
		}
	}
	if groups := a.inboxLocked(now); len(groups) != 1 || groups[0].Risk != riskDanger || groups[0].Kind != "lateral_scan" {
		t.Fatalf("%+v", groups)
	}
}

func TestSprayThroughTheJournalKeepsItsOwnWording(t *testing.T) {
	a, _ := lookupAgent(t)
	now := time.Now()
	id := 0
	for round := 0; round < 4; round++ {
		for s := 1; s <= 6; s++ {
			id++
			if err := a.Process(context.Background(), journalLine(id, now, fmt.Sprintf("Failed password for root from 203.0.113.%d port 50000 ssh2", s), nil), now); err != nil {
				t.Fatal(err)
			}
		}
	}
	if len(a.state.Alerts) != 1 || a.state.Alerts[0].Kind != "ssh_spray" || a.state.Alerts[0].Action != "observe" || !strings.Contains(a.state.Alerts[0].ActionDetail, "关闭 SSH 密码登录") {
		t.Fatalf("%+v", a.state.Alerts)
	}
	groups := a.inboxLocked(now)
	if len(groups) != 1 || groups[0].Risk != riskAttention || !strings.Contains(groups[0].Advice, "体检") {
		t.Fatalf("%+v", groups)
	}
	// With password login off the guesses cannot succeed, and the inbox says so.
	a.posture = postureFacts{sshd: "read", sshdValue: map[string]string{"passwordauthentication": "no"}}
	if groups = a.inboxLocked(now); groups[0].Risk != riskRoutine || !strings.Contains(groups[0].Explain, "猜不进来") {
		t.Fatalf("%+v", groups)
	}
}

func TestTunnelProgramsAndForwardedPortsAreReportedOnce(t *testing.T) {
	a, _ := lookupAgent(t)
	now := time.Now()
	process := func(pid, ppid int, exe string) processObservation {
		return processObservation{Fingerprint: fmt.Sprintf("%d|%d|0|%s|77", pid, ppid, exe), PID: pid, PPID: ppid, UID: "1000", Exe: exe}
	}
	processes := []processObservation{
		process(100, 1, "/usr/sbin/sshd"),   // the daemon
		process(200, 100, "/usr/sbin/sshd"), // a login, privileged half
		process(300, 200, "/usr/sbin/sshd"), // a login, the user's half
		process(400, 350, "/usr/bin/ssh"),
		process(500, 1, "/opt/tools/frpc_0.58.1_linux_amd64"),
		process(600, 1, "/usr/sbin/nginx"),
		process(700, 1, "/usr/local/bin/new"), // "new" is not "ew"
	}
	held := func(id, address string, port uint16, scope string, pid int, exe string) inventory.Asset {
		return inventory.Asset{ID: id, Protocol: "tcp", Address: address, Port: port, BindScope: scope, Processes: []inventory.Process{{PID: pid, Executable: exe}}}
	}
	a.inventory = inventory.Snapshot{CollectedAt: now, Assets: []inventory.Asset{
		held("ssh", "0.0.0.0", 22, "all_interfaces", 100, "/usr/sbin/sshd"),
		held("reverse", "0.0.0.0", 8022, "all_interfaces", 300, "/usr/sbin/sshd"),
		held("x11", "127.0.0.1", 6010, "loopback", 300, "/usr/sbin/sshd"),
		held("socks", "127.0.0.1", 1080, "loopback", 400, "/usr/bin/ssh"),
		held("web", "0.0.0.0", 80, "all_interfaces", 600, "/usr/sbin/nginx"),
		held("gone", "0.0.0.0", 9000, "all_interfaces", 999, "/usr/sbin/sshd"),
	}}
	seen := map[string]time.Time{}
	events := a.tunnelEventsLocked(processes, seen, now)
	got := map[string]string{}
	for _, e := range events {
		got[e.Kind+" "+e.Path+" "+itoa(int(e.Port))] = e.Summary + e.Detail
	}
	if len(events) != 3 || !strings.Contains(got["tunnel_tool /opt/tools/frpc_0.58.1_linux_amd64 0"], "frp") ||
		!strings.Contains(got["ssh_forward /usr/sbin/sshd 8022"], "SSH 登录会话在 0.0.0.0:8022") || !strings.Contains(got["ssh_forward /usr/sbin/sshd 8022"], "所有网卡") ||
		!strings.Contains(got["ssh_forward /usr/bin/ssh 1080"], "ssh 客户端在 127.0.0.1:1080") {
		t.Fatalf("%v", got)
	}
	a.seenProcesses = seen
	if again := a.tunnelEventsLocked(processes, map[string]time.Time{}, now.Add(time.Minute)); len(again) != 0 {
		t.Fatalf("still running is not news: %+v", again)
	}
	for _, name := range []string{"/usr/bin/chisel", "/tmp/ew_for_linux64", "/home/u/ngrok-stable", "/usr/local/bin/cloudflared"} {
		if tunnelTool(name) == "" {
			t.Errorf("%s not recognised", name)
		}
	}
	for _, name := range []string{"/usr/bin/ssh", "/usr/bin/newgrp", "/usr/bin/npm", "/usr/bin/gostat"} {
		if tunnelTool(name) != "" {
			t.Errorf("%s taken for a tunnel", name)
		}
	}
}

// outdatedRunner is an nft that cannot add to a set from the packet path.
type outdatedRunner struct{ fakeRunner }

func (r *outdatedRunner) Run(ctx context.Context, args []string, input string) ([]byte, error) {
	if len(args) > 0 && args[0] == "--check" && strings.Contains(input, "out_seen") {
		return nil, fmt.Errorf("syntax error, unexpected add")
	}
	return r.fakeRunner.Run(ctx, args, input)
}

func TestOutboundWatchIsLoggedNeverDroppedAndOptional(t *testing.T) {
	f := &Firewall{Config: DefaultConfig(), Runner: &fakeRunner{}}
	rules := f.Rules(false)
	for _, want := range []string{
		"set out_seen { type ipv4_addr . inet_service; flags dynamic,timeout; timeout 10m; size 4096; }",
		"chain output { type filter hook output priority -5; policy accept;",
		`oifname "lo" return`,
		"ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 }",
		"tcp dport { 22, 23, 135, 139, 445, 1433, 1521, 2375, 2379, 3306, 3389, 5432, 5900, 5985, 6379, 9200, 11211, 27017 }",
		`ip daddr . tcp dport != @out_seen limit rate 20/second burst 40 packets add @out_seen { ip daddr . tcp dport } log prefix "DH-OUT " flags skuid`,
	} {
		if !strings.Contains(rules, want) {
			t.Errorf("rules lack %q", want)
		}
	}
	output := rules[strings.Index(rules, "chain output"):]
	if strings.Contains(output, "drop") || strings.Contains(output, "reject") {
		t.Fatalf("the outbound watch must not stop anything: %s", output)
	}

	t.Cleanup(func() { noEgressWatch.Store(false) })
	old := &Firewall{Config: DefaultConfig(), Runner: &outdatedRunner{}}
	reduced, err := old.Prepare(context.Background(), nil)
	if err != nil || strings.Contains(reduced, "out_seen") || strings.Contains(reduced, "chain output") || !noEgressWatch.Load() || plainBlockSets.Load() {
		t.Fatalf("fallback without the watch: %v %s", err, reduced)
	}
	if !strings.Contains(reduced, "chain input") || !strings.Contains(reduced, "counter;") {
		t.Fatal("everything else stays")
	}
}

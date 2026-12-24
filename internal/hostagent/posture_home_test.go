package hostagent

import (
	"strings"
	"testing"
	"time"

	"donghuang/internal/inventory"
)

func running(id, exe, unit string, port uint16) inventory.Asset {
	asset := listener(id, exe, port, "all_interfaces")
	asset.Processes[0].Unit = unit
	return asset
}

// The advice has to name the file and the restart this host has. MySQL built
// by 宝塔 used to be sent to a Debian path that does not exist there.
func TestStoreAdviceNamesTheFilesThisHostHas(t *testing.T) {
	for name, tc := range map[string]struct {
		files      map[string]string
		asset      inventory.Asset
		says, omit []string
	}{
		"Debian package": {map[string]string{"etc/mysql/mysql.conf.d/mysqld.cnf": "", "etc/my.cnf": ""}, running("m", "/usr/sbin/mysqld", "mysql.service", 3306),
			[]string{"在 /etc/mysql/mysql.conf.d/mysqld.cnf 里找到 [mysqld] 一节", "sudo systemctl restart mysql。"}, []string{"宝塔"}},
		"Red Hat package": {map[string]string{"etc/my.cnf.d/mysql-server.cnf": "", "etc/my.cnf": ""}, running("m", "/usr/libexec/mysqld", "mysqld.service", 3306),
			[]string{"/etc/my.cnf.d/mysql-server.cnf", "sudo systemctl restart mysqld。"}, []string{"/etc/mysql/"}},
		"panel build started by its script": {map[string]string{"etc/my.cnf": "", "etc/init.d/mysqld": "", "etc/mysql/mysql.conf.d/mysqld.cnf": ""}, running("m", "/www/server/mysql/bin/mysqld", "", 3306),
			[]string{"在 /etc/my.cnf 里", "sudo /etc/init.d/mysqld restart", "宝塔面板"}, []string{"systemctl", "/etc/mysql/"}},
		"panel Redis": {map[string]string{"www/server/redis/redis.conf": "", "etc/init.d/redis": ""}, running("r", "/www/server/redis/src/redis-server", "redis.service", 6379),
			[]string{"在 /www/server/redis/redis.conf 里把 bind 一行改成 bind 127.0.0.1", "sudo /etc/init.d/redis restart"}, []string{"-::1", "/etc/redis/"}},
		"a unit that only contains it is not restarted": {map[string]string{"etc/redis.conf": ""}, running("r", "/usr/bin/redis-server", "user@1000.service", 6379),
			[]string{"在 /etc/redis.conf 里", "保存后重启 Redis"}, []string{"user@1000", "systemctl"}},
		"nothing found is said in general words": {nil, running("m", "/opt/mysql/bin/mysqld", "", 3306),
			[]string{"MySQL 的配置文件（通常叫 my.cnf）", "保存后重启 MySQL"}, []string{"/etc/", "systemctl"}},
		"Debian PostgreSQL by version": {map[string]string{"etc/postgresql/16/main/postgresql.conf": ""}, running("p", "/usr/lib/postgresql/16/bin/postgres", "postgresql@16-main.service", 5432),
			[]string{"在 /etc/postgresql/16/main/postgresql.conf 里", "sudo systemctl restart postgresql@16-main"}, nil},
		"Red Hat memcached": {map[string]string{"etc/sysconfig/memcached": ""}, running("c", "/usr/bin/memcached", "memcached.service", 11211),
			[]string{`在 /etc/sysconfig/memcached 里把 OPTIONS 一行改成 OPTIONS="-l 127.0.0.1"`}, nil},
	} {
		check := postureOf(postureAgent(t, tc.files, tc.asset), "exposed_store")
		if len(check.Findings) != 1 {
			t.Fatalf("%s: %+v", name, check)
		}
		steps := strings.Join(check.Findings[0].Steps, "\n")
		for _, want := range tc.says {
			if !strings.Contains(steps, want) {
				t.Errorf("%s: %q is missing from\n%s", name, want, steps)
			}
		}
		for _, bad := range tc.omit {
			if strings.Contains(steps, bad) {
				t.Errorf("%s: %q does not belong in\n%s", name, bad, steps)
			}
		}
	}
}

func TestStoreCommandsOnlyTouchFilesThatWereSeen(t *testing.T) {
	seen := storeHome{config: "/www/server/redis/redis.conf", restart: "sudo /etc/init.d/redis restart", panel: true}
	steps, commands := storeAuthAdvice("redis", seen)
	if len(commands) != 2 || !strings.Contains(commands[0], "tee -a /www/server/redis/redis.conf") || commands[1] != seen.restart || !strings.Contains(strings.Join(steps, ""), "tail -n 1 /www/server/redis/redis.conf") {
		t.Fatalf("%v %v", steps, commands)
	}
	if steps, commands = storeAuthAdvice("redis", storeHome{}); len(commands) != 0 || strings.Contains(strings.Join(steps, ""), "/etc/") || strings.Contains(strings.Join(steps, ""), "第一条命令") {
		t.Fatalf("no file was seen, so there is nothing to run: %v %v", steps, commands)
	}
	// 宝塔 keeps the root password itself; changing it behind its back locks it out.
	if steps, commands = storeAuthAdvice("mysql", storeHome{panel: true}); len(commands) != 0 || !strings.Contains(steps[0], "root密码") {
		t.Fatalf("%v %v", steps, commands)
	}
	if _, commands = storeAuthAdvice("mongodb", storeHome{config: "/etc/mongod.conf"}); len(commands) != 1 {
		t.Fatalf("no restart command is known: %v", commands)
	}
	for kind := range storeAuthCopy {
		if steps, _ := storeAuthAdvice(kind, storeHome{}); len(steps) < 3 {
			t.Errorf("%s: %v", kind, steps)
		}
	}
}

func TestWebAdviceSpeaksToTheServerBehindThePort(t *testing.T) {
	nginx, panel := webHome{kind: "nginx"}, webHome{kind: "nginx", panel: true}
	apache, debian := webHome{kind: "apache"}, webHome{kind: "apache", debian: true}
	for _, tc := range []struct {
		home       webHome
		what       string
		says, omit string
	}{
		{nginx, "git", "sudo nginx -s reload", "Apache"},
		{panel, "env", "设置 → 配置文件", "nginx -t"},
		{debian, "git", "systemctl reload apache2", "nginx"},
		{apache, "git", "systemctl reload httpd", "apache2"},
		{webHome{kind: "apache", panel: true}, "svn", "/etc/init.d/httpd reload", "systemctl"},
		{debian, "listing", "a2dismod", "autoindex on"},
		{apache, "listing", "Indexes 去掉", "a2dismod"},
		{webHome{}, "git", "反向代理", "systemctl"},
	} {
		steps := strings.Join(webExposureSteps(tc.what, tc.home), "\n")
		if !strings.Contains(steps, tc.says) || strings.Contains(steps, tc.omit) {
			t.Errorf("%+v %s: %s", tc.home, tc.what, steps)
		}
	}
	for what := range webExposureCopy {
		if len(webExposureSteps(what, nginx)) < 2 {
			t.Errorf("%s has no steps", what)
		}
	}
	a := postureAgent(t, nil, listener("shop", "/www/server/nginx/sbin/nginx", 80, "all_interfaces"))
	a.mu.Lock()
	home := a.webHomeLocked("shop")
	a.mu.Unlock()
	if home.kind != "nginx" || !home.panel {
		t.Fatalf("%+v", home)
	}
}

func rpmAgent(t *testing.T, id string, files map[string]string, kernel *inventory.Kernel) *Agent {
	t.Helper()
	a := postureAgent(t, files)
	a.mu.Lock()
	a.inventory.OS, a.inventory.Kernel = map[string]string{"ID": id}, kernel
	a.mu.Unlock()
	a.CollectPosture(time.Now())
	return a
}

func TestUpdatesOnRPMSystemsAreJudgedByTheirOwnTool(t *testing.T) {
	const wants, conf = "etc/systemd/system/timers.target.wants/", "[commands]\nupgrade_type = security\ndownload_updates = yes\n"
	dnf := func(extra map[string]string) map[string]string {
		out := map[string]string{"etc/dnf/dnf.conf": "[main]\n"}
		for name, body := range extra {
			out[name] = body
		}
		return out
	}
	for name, tc := range map[string]struct {
		id, state, says string
		files           map[string]string
	}{
		"nothing installed":                  {"alinux", "fail", "没有安装 dnf-automatic", dnf(nil)},
		"installed and left as shipped":      {"alinux", "fail", "没有设成自动安装更新", dnf(map[string]string{"etc/dnf/automatic.conf": conf + "apply_updates = no\n", wants + "dnf-automatic.timer": ""})},
		"set to install but never started":   {"rocky", "fail", "没有设成自动安装更新", dnf(map[string]string{"etc/dnf/automatic.conf": conf + "apply_updates = yes\n"})},
		"set and started":                    {"alinux", "pass", "", dnf(map[string]string{"etc/dnf/automatic.conf": conf + "apply_updates = yes\n", wants + "dnf-automatic.timer": ""})},
		"the timer that installs regardless": {"alinux", "pass", "", dnf(map[string]string{"etc/dnf/automatic.conf": conf + "apply_updates = no\n", wants + "dnf-automatic-install.timer": ""})},
		"older system with yum":              {"centos", "fail", "没有安装 yum-cron", map[string]string{"etc/yum.conf": "[main]\n"}},
		"older system, switched on":          {"centos", "pass", "", map[string]string{"etc/yum.conf": "[main]\n", "etc/yum/yum-cron.conf": "apply_updates = yes\n", "etc/systemd/system/multi-user.target.wants/yum-cron.service": ""}},
	} {
		check := postureOf(rpmAgent(t, tc.id, tc.files, nil), "auto_updates")
		if check.State != tc.state || tc.state == "fail" && !strings.Contains(check.Findings[0].Evidence, tc.says) {
			t.Errorf("%s: %+v", name, check)
		}
	}
	// Without marked security fixes, asking for those alone would install nothing.
	stream := postureOf(rpmAgent(t, "centos", dnf(nil), nil), "auto_updates").Findings[0]
	alinux := postureOf(rpmAgent(t, "alinux", dnf(nil), nil), "auto_updates").Findings[0]
	if !strings.Contains(stream.Commands[1], "upgrade_type = default") || !strings.Contains(stream.Steps[1], "全部更新") || !strings.Contains(alinux.Commands[1], "upgrade_type = security") {
		t.Fatalf("%+v\n%+v", stream, alinux)
	}
}

func TestPendingKernelOnRPMSystems(t *testing.T) {
	kernel := func(running, boots, state string) *inventory.Kernel {
		return &inventory.Kernel{State: "verified", DefaultState: state, Release: running, DefaultRelease: boots,
			Package: &inventory.Package{Name: "kernel", Version: "0:" + running}, DefaultPackage: &inventory.Package{Name: "kernel", Version: "0:" + boots}}
	}
	files := map[string]string{"etc/dnf/dnf.conf": "[main]\n"}
	for name, tc := range map[string]struct {
		kernel *inventory.Kernel
		state  string
	}{
		"same":                            {kernel("5.10.134-20.3.al8", "5.10.134-20.3.al8", "verified"), "pass"},
		"newer one waits":                 {kernel("5.10.134-9.al8", "5.10.134-20.3.al8", "verified"), "fail"},
		"owner went back to an older one": {kernel("5.10.134-20.3.al8", "5.10.134-9.al8", "verified"), "pass"},
		"boot settings not verified":      {kernel("5.10.134-9.al8", "5.10.134-20.3.al8", "unknown"), "unknown"},
		"not collected":                   {nil, "unknown"},
	} {
		check := postureOf(rpmAgent(t, "alinux", files, tc.kernel), "reboot_required")
		if check.State != tc.state {
			t.Errorf("%s: %+v", name, check)
		}
		if tc.state == "fail" && !strings.Contains(check.Findings[0].Evidence, "正在运行的内核是 5.10.134-9.al8，重启后会启动已经装好的 5.10.134-20.3.al8") {
			t.Errorf("%s: %+v", name, check.Findings[0])
		}
	}
}

func TestAnonymousFTPOnRedHatPaths(t *testing.T) {
	ftp := inventory.Asset{ID: "ftp", Protocol: "tcp", Port: 21, BindScope: "all_interfaces", Processes: []inventory.Process{}}
	check := postureOf(postureAgent(t, map[string]string{"etc/vsftpd/vsftpd.conf": "anonymous_enable=YES\n"}, ftp), "open_share")
	if len(check.Findings) != 1 || !strings.Contains(check.Findings[0].Evidence, "/etc/vsftpd/vsftpd.conf") {
		t.Fatalf("%+v", check)
	}
}

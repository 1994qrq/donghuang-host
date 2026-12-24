package hostagent

import (
	"os"
	"strings"

	"donghuang/internal/vuln"
)

// Security updates and pending restarts on systems with RPM packages. Which
// tool applies is read from the files the host has, not from a list of
// distribution names.

// unitWanted reports whether systemd starts a unit by itself.
func unitWanted(fs *os.Root, unit string) bool {
	for _, target := range []string{"timers", "multi-user", "basic"} {
		if _, err := fs.Lstat("etc/systemd/system/" + target + ".target.wants/" + unit); err == nil {
			return true
		}
	}
	return false
}

// iniSetting returns the last value a plain "key = value" file gives a key.
func iniSetting(body []byte, key string) string {
	found := ""
	for _, raw := range strings.Split(string(body), "\n") {
		if k, value, ok := iniValue(stripComment(raw)); ok && k == key {
			found = value
		}
	}
	return found
}

// readRPMUpdates notes whether dnf-automatic, or yum-cron on older systems,
// installs updates without being asked.
func readRPMUpdates(root string, facts *postureFacts) {
	fs, err := os.OpenRoot(root)
	if err != nil {
		return
	}
	defer fs.Close()
	settings, timers := "", []string{}
	switch {
	case hostFileExists(root, "/etc/dnf/dnf.conf"):
		facts.updateTool, settings, timers = "dnf-automatic", "/etc/dnf/automatic.conf", []string{"dnf-automatic.timer", "dnf5-automatic.timer"}
	case hostFileExists(root, "/etc/yum.conf"):
		facts.updateTool, settings, timers = "yum-cron", "/etc/yum/yum-cron.conf", []string{"yum-cron.service"}
	default:
		return
	}
	facts.updates, facts.updateToolMissing = "", false
	// This timer installs whatever the settings file says.
	if unitWanted(fs, "dnf-automatic-install.timer") {
		facts.updates = "on"
		return
	}
	body, err := sensorRead(root, settings, 256<<10)
	if err != nil {
		if os.IsNotExist(err) {
			facts.updates, facts.updateToolMissing = "off", true
		}
		return
	}
	facts.updates = "off"
	for _, timer := range timers {
		if yes(iniSetting(body, "apply_updates")) && unitWanted(fs, timer) {
			facts.updates = "on"
		}
	}
}

func (a *Agent) rpmUpdatesLocked(check PostureCheck) PostureCheck {
	tool := a.posture.updateTool
	switch a.posture.updates {
	case "on":
		check.State, check.Detail = "pass", "系统会自己安装更新"
		return check
	case "off":
	default:
		check.Detail = tool + " 的配置读不到，无法判断"
		return check
	}
	evidence := tool + " 装了，但没有设成自动安装更新（apply_updates 不是 yes，或者没有随系统启动）"
	if a.posture.updateToolMissing {
		evidence = "没有安装 " + tool
	}
	// CentOS never published which updates are security fixes, so asking for
	// those alone installs nothing there.
	kind, scope := "security", "它只装安全更新，不会升级大版本。个别更新（例如内核）装完要重启才生效，体检会另外提醒。"
	if a.inventory.OS["ID"] == "centos" {
		kind, scope = "default", "CentOS 的软件源没有标出哪些是安全更新，所以它会安装全部更新，但不会升级大版本。个别更新（例如内核）装完要重启才生效，体检会另外提醒。"
	}
	commands := []string{"sudo dnf install -y dnf-automatic",
		`sudo sed -i -E 's/^#?\s*upgrade_type\s*=.*/upgrade_type = ` + kind + `/; s/^#?\s*apply_updates\s*=.*/apply_updates = yes/' /etc/dnf/automatic.conf`,
		"sudo systemctl enable --now dnf-automatic.timer"}
	if tool == "yum-cron" {
		commands = []string{"sudo yum install -y yum-cron",
			`sudo sed -i -E 's/^#?\s*update_cmd\s*=.*/update_cmd = ` + kind + `/; s/^#?\s*apply_updates\s*=.*/apply_updates = yes/' /etc/yum/yum-cron.conf`,
			"sudo systemctl enable --now yum-cron"}
	}
	check.Findings = append(check.Findings, PostureFinding{Key: "auto_updates", Check: check.ID, Severity: "medium", Title: "安全更新没有自动安装", Evidence: evidence, Explain: updatesExplain,
		Steps:    []string{"依次运行下面三条命令：装上自动更新，设成自动安装，让它每天运行。", scope, checkAgain},
		Commands: commands,
	})
	check.State, check.Detail = "fail", "要靠手动升级才能修复系统软件的漏洞"
	return check
}

// rpmRebootLocked compares the running kernel with the one the boot settings
// would start. Nothing on these systems leaves a marker the way Debian does.
func (a *Agent) rpmRebootLocked(check PostureCheck) PostureCheck {
	k := a.inventory.Kernel
	if k == nil || k.Package == nil || k.State != "verified" {
		check.Detail = "还没有核实正在运行的是哪个内核"
		return check
	}
	if k.DefaultPackage == nil || k.DefaultState != "verified" {
		check.Detail = "没能核实重启后会启动哪个内核，无法判断"
		return check
	}
	order, err := vuln.CompareRPM(k.DefaultPackage.Version, k.Package.Version)
	if err != nil {
		check.Detail = "内核版本无法比较，无法判断"
		return check
	}
	if order <= 0 {
		check.State, check.Detail = "pass", "没有等待重启才能生效的内核更新"
		return check
	}
	check.Findings = append(check.Findings, PostureFinding{Key: "reboot_required", Check: check.ID, Severity: "medium", Title: "有更新要重启服务器才生效",
		Evidence: "正在运行的内核是 " + k.Release + "，重启后会启动已经装好的 " + k.DefaultRelease,
		Explain:  rebootExplain, Steps: rebootSteps, Commands: []string{"sudo reboot"},
	})
	check.State, check.Detail = "fail", "更新已安装，但还在运行旧版本"
	return check
}

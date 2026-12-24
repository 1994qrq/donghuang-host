package hostagent

import (
	"path"
	"regexp"
	"strings"
	"time"
)

// auditFinding files what one system call showed. A call arrives as several
// records, so each finding carries a tag and is filed once.
type auditFinding struct {
	a            *Agent
	state        *State
	record       *AuditRecord
	key, auditID string
	assets       []string
	now          time.Time
}

func (f auditFinding) emit(tag, kind, summary, severity, p string) {
	a, state, r, assets, now := f.a, f.state, f.record, f.assets, f.now
	if stringIn(r.Emitted, tag) {
		return
	}
	r.Emitted = appendString(r.Emitted, tag)
	ev := Event{ID: sensorID("audit", f.key, tag), AuditID: f.auditID, Time: r.Time, Kind: kind, Sensor: "auditd", Source: "local", PID: r.PID, PPID: r.PPID, UID: r.UID, Path: p, AssetIDs: assets, ProcessChain: r.Chain, CausalIDs: []string{f.key}, Summary: summary, Detail: "来自内核审计及实际父进程链；不保存命令正文"}
	op := r.Operation
	if op == "" && len(assets) == 0 {
		op = deploymentOperation(state.Sensors, r.Chain, p, now)
	}
	if op == "" && len(assets) == 0 {
		op = windowOperation(state.Sensors, kind, p, r.Time)
	}
	if op != "" && kind != "web_shell" {
		ev.Category = "maintenance"
		ev.Detail += "；维护依据：" + op
		severity = "info"
	}
	if (kind == "web_shell" || kind == "web_egress") && assistantCaused(a.assetPortsLocked(assets), r.Time) {
		ev.Category = "assistant_check"
		ev.Summary = "AI 巡检向这个服务发验证请求的同一时刻：" + ev.Summary
		ev.Detail += "；时间与 AI 巡检发出的请求吻合"
		severity = "low"
	}
	if kind == "web_egress" {
		ev.Destination = r.Address
		ev.Port = r.Port
		for _, allow := range a.config.Sensors.ExpectedEgress {
			if stringIn(assets, allow.AssetID) && allow.Destination == r.Address && allow.Port == r.Port {
				ev.Category = "expected_dependency"
				ev.Summary = "Web 服务访问已登记的依赖目标"
				severity = ""
			}
		}
	}
	if filed := a.fileObservationLocked(state, ev, severity, now); kind == "web_script_write" {
		a.correlateUploadLocked(state, filed, now)
	}
}

func shellProgram(exe string) bool {
	switch path.Base(strings.TrimSuffix(exe, " (deleted)")) {
	case "sh", "bash", "dash":
		return true
	}
	return false
}

// shell reports a command interpreter started by a web service. Handing a letter
// to the mail program is the one use that says what it is.
func (f auditFinding) shell() {
	r := f.record
	if r.Type != "exec" || !r.Success || len(f.assets) == 0 || !shellProgram(r.Exe) {
		return
	}
	if r.Mail {
		f.emit("shell", webMailKind, "网站通过系统的发信程序寄出邮件", "", r.Exe)
		return
	}
	f.emit("shell", "web_shell", "Web 服务进程派生了 shell；需核对是否为应用预期行为", "high", r.Exe)
}

// reportLateShellLocked is for a shell whose arguments never arrived: the kernel
// drops records when it is flooded, and the first one is enough to report it.
func (a *Agent) reportLateShellLocked(state *State, key string, r *AuditRecord, now time.Time) {
	if r.Complete || r.Type != "exec" || r.PID <= 0 || len(r.Exe) >= 1024 || !shellProgram(r.Exe) || stringIn(r.Emitted, "shell") {
		return
	}
	auditID := ""
	for i := len(state.Events) - 1; i >= 0; i-- {
		if state.Events[i].ID == key {
			auditID = state.Events[i].AuditID
			break
		}
	}
	auditFinding{a: a, state: state, record: r, key: key, auditID: auditID, assets: a.chainAssetsLocked(r.Chain, r.Time), now: now}.shell()
}

const webMailKind = "web_mail"

// A mail program counts as one only where the system or its owner installs it.
const mailProgramPath = `/(?:usr/(?:local/)?(?:s?bin|lib)|var/qmail/bin)/(?:sendmail(?:\.[a-z]+)?|msmtp|ssmtp|esmtp|exim4?)`

var mailProgram = regexp.MustCompile(`^` + mailProgramPath + `$`)

// PHP's mail() starts a shell with the mail program and nothing else in it. Only
// that exact form counts: the options that say who the letter is from and that it
// comes on standard input, and no character the shell would act on. Options that
// write a log or read another configuration do not qualify; they have been used to
// turn mail() into code execution. The other way, a library that the script names
// in the environment, does not show in the arguments. What such a library then
// starts or connects to is a system call of its own and is judged as one.
var mailInvocation = func() *regexp.Regexp {
	const word = `[A-Za-z0-9][A-Za-z0-9._+=@-]*`
	return regexp.MustCompile(`^` + mailProgramPath + `(?: +-(?:t|i|ti|oi|oem|[fr] *(?:` + word + `|'` + word + `'|"` + word + `")))* *$`)
}()

// mailCommand reads the arguments of a shell: -c and the command, or since glibc
// 2.38 -c, -- and the command. The command itself is not kept.
func mailCommand(argc, a1, a2, a3 string) bool {
	command := a2
	switch {
	case a1 != "-c":
		return false
	case argc == "4" && a2 == "--":
		command = a3
	case argc != "3":
		return false
	}
	return len(command) < 512 && mailInvocation.MatchString(command)
}

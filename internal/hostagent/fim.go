package hostagent

import (
	"strconv"
	"strings"
	"time"
)

// The attacker's first move after getting in is almost never the loud one. It
// is a line appended to authorized_keys, a job dropped into /etc/cron.d, a
// sudoers stanza that survives a reboot. None of that is visible in a web log
// and none of it is visible in a connection count; the only place it shows is
// the file itself.
//
// This watches a small, named set of files rather than a tree. Watching a tree
// is how file-integrity tools become the reason a host is slow, and it is also
// how they end up watched by nobody: too much noise to read. What is here is
// the set whose change always means something a person should see, and nothing
// else claims to be covered.
//
// A change is reported with the path and the time. It does not claim to know
// who wrote it: inotify carries no process identity. When a recent actor is
// already on record for that path, the summary says so; otherwise it says the
// writer was not identified, which is the truth and is more useful than a
// plausible guess.

const (
	// fimCredential is an account database. A change here is who can log in.
	fimCredential = "credential"
	// fimAuthorization is a key or policy file. A change here is who may log in
	// without a password, which is the same thing with no prompt attached.
	fimAuthorization = "authorization"
	// fimScheduled is a job the host will run later, by itself.
	fimScheduled = "scheduled"
)

// fimTarget is one watched path and why it is watched.
type fimTarget struct {
	Path string `json:"path"`
	Kind string `json:"kind"`
	Why  string `json:"why"`
}

// fimRootFiles are watched directly.
var fimRootFiles = []fimTarget{
	{"/etc/passwd", fimCredential, "账号数据库：新增或改名一个可登录账号"},
	{"/etc/shadow", fimCredential, "口令哈希：改密码或清空口令"},
	{"/etc/group", fimCredential, "组数据库：把账号塞进 sudo 或 docker 组"},
	{"/etc/gshadow", fimCredential, "组口令"},
	{"/etc/sudoers", fimAuthorization, "提权规则"},
	{"/etc/ssh/sshd_config", fimAuthorization, "远程登录策略：它可以放开口令登录或改端口"},
	{"/etc/crontab", fimScheduled, "系统计划任务"},
}

// fimRootDirs are watched as directories, so a new file inside is seen too.
var fimRootDirs = []fimTarget{
	{"/etc/sudoers.d", fimAuthorization, "提权规则片段"},
	{"/etc/ssh/sshd_config.d", fimAuthorization, "远程登录策略片段"},
	{"/etc/cron.d", fimScheduled, "计划任务片段"},
	{"/etc/cron.daily", fimScheduled, "每日计划任务"},
	{"/etc/cron.hourly", fimScheduled, "每小时计划任务"},
	{"/etc/cron.weekly", fimScheduled, "每周计划任务"},
	{"/etc/cron.monthly", fimScheduled, "每月计划任务"},
	{"/var/spool/cron", fimScheduled, "用户计划任务"},
	{"/var/spool/cron/crontabs", fimScheduled, "用户计划任务"},
}

// fimTargets builds the watch list for one host. homes come from the passwd
// file the inventory already reads; an authorized_keys outside those homes is
// not watched, and the console says which homes were covered.
func fimTargets(homes []string) []fimTarget {
	out := make([]fimTarget, 0, len(fimRootFiles)+len(fimRootDirs)+2*len(homes))
	out = append(out, fimRootFiles...)
	out = append(out, fimRootDirs...)
	seen := map[string]bool{}
	for _, home := range homes {
		home = strings.TrimSpace(home)
		if home == "" || !strings.HasPrefix(home, "/") {
			continue
		}
		if home == "/" || strings.Contains(home, "..") {
			continue
		}
		dir := strings.TrimSuffix(home, "/") + "/.ssh"
		if seen[dir] {
			continue
		}
		seen[dir] = true
		out = append(out, fimTarget{dir, fimAuthorization, "免密登录公钥目录"})
	}
	return out
}

// fimSeverity: everything on this list is a way to come back, so all of it is
// high. Calling a cron edit "medium" is how it gets read as noise.
func fimSeverity(t fimTarget) string {
	switch t.Kind {
	case fimCredential, fimAuthorization:
		return "high"
	case fimScheduled:
		return "high"
	}
	return "medium"
}

// fimChange is one observed change on a watched path.
type fimChange struct {
	Target fimTarget
	Path   string
	Action string
	At     time.Time
	// Actor is the process chain already on record for this path, when there is
	// one. Empty means the writer was not identified, and the text says so.
	Actor []ProcessEvidence
}

// fimChainNames renders the recorded process chain for a person: the chain is
// stored leaf first, but "python3 > sh" is how the sentence has to read, so it
// is reversed here. The kernel's suffix for a replaced binary is dropped.
func fimChainNames(chain []ProcessEvidence) []string {
	out := make([]string, 0, len(chain))
	for i := len(chain) - 1; i >= 0; i-- {
		name := strings.TrimSuffix(chain[i].Executable, " (deleted)")
		if name != "" {
			out = append(out, name)
		}
	}
	return out
}

// fimEvent renders a change as evidence. The summary names the file and the
// action; the detail bounds the claim, because a file change proves a file
// changed and nothing more.
func fimEvent(c fimChange) Event {
	summary := "自启动或登录凭据被" + c.Action + "：" + c.Path + "（" + c.Target.Why + "）"
	detail := "只读取了文件变更通知，没有读取文件内容；未确认写入者时不做归因。"
	if names := fimChainNames(c.Actor); len(names) > 0 {
		summary += "；近期该路径的写入进程：" + strings.Join(names, " > ")
		detail = "写入进程来自内核审计的实际父进程链；仍请核对这次变更是否是本人操作。"
	}
	return Event{
		ID:     sensorID("fim", c.Path, c.Action, strconv.FormatInt(c.At.UnixNano(), 10)),
		Time:   c.At.UTC(),
		Kind:   "file_integrity",
		Sensor: "fim",
		Source: "local",
		Path:   c.Path,
		Protocol: "LOCAL",
		Summary:  summary,
		Detail:   detail,
	}
}

// fimStatus is what the console shows about the watcher. Uncovered names are
// carried so a path that is not watched cannot be mistaken for a quiet one.
// fimTargetState is one watch-list entry and whether it is actually covered.
// The count on the first screen and the list behind it have to agree, so a
// target that does not exist on this host is named as absent rather than
// silently dropped from the report.
type fimTargetState struct {
	Path  string `json:"path"`
	Kind  string `json:"kind"`
	Why   string `json:"why"`
	State string `json:"state"` // watched | missing | unwatched
}

type fimStatus struct {
	State     string   `json:"state"`
	Detail    string   `json:"detail,omitempty"`
	Watched   int      `json:"watched"`
	Uncovered []string `json:"uncovered,omitempty"`
	// Targets is what is being watched and why, so the console can answer
	// "which files?" instead of printing a count with no way to open it.
	Targets []fimTargetState `json:"targets,omitempty"`
}

func (a *Agent) setFIMState(state, detail string, watched int, uncovered []string, targets []fimTargetState) {
	a.mu.Lock()
	a.fim = fimStatus{State: state, Detail: detail, Watched: watched, Uncovered: uncovered, Targets: targets}
	a.touchReadModelLocked()
	a.mu.Unlock()
}

func (a *Agent) fimStatusLocked() fimStatus { return a.fim }

// deploymentCoversLocked reports whether a declared maintenance approval covers
// this path, so an approved deploy is not reported as an intrusion.
func (a *Agent) deploymentCoversLocked(path string) bool {
	now := time.Now().UTC()
	for _, d := range a.state.Sensors.Deployments {
		if d.Expires.Before(now) {
			continue
		}
		for _, scope := range d.Paths {
			if scope != "" && strings.HasPrefix(path, strings.TrimSuffix(scope, "/")+"/") {
				return true
			}
		}
	}
	return false
}


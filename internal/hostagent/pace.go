package hostagent

import (
	"net/netip"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"
)

// 机器速度. A person at a keyboard runs a few dozen commands an hour. A program
// driving a login runs one every second or two and keeps going for minutes:
// an attack agent that got hold of a password does this, and so does the
// owner's own automation. The hour of the day and "slow and careful" say
// nothing about the former any more; the pace still does.
//
// What is counted is the commands a login session starts itself (a program
// whose parent is the session's shell, or the login daemon), not what those
// programs go on to run, so a build or an installer is one command. The
// measure is the number of seconds, out of the last five minutes, in which a
// command started: a prompt that runs helpers and a pasted block both land in
// one second and count once.

const (
	paceSpan = 5 * time.Minute
	// paceThreshold is how many of the span's 300 seconds must see a command
	// start. Sixty is one every five seconds for five minutes on end, about
	// eighteen times what a person does and half of what an agent does.
	paceThreshold = 60
	paceRepeat    = 5 * time.Minute
	maxPaceLogins = 64
	maxPaceTicks  = 4096
)

type paceTick struct {
	second   int64
	program  string
	session  string
	terminal bool
}

// pace is the recent commands of one login account.
type pace struct {
	ticks []paceTick
	told  time.Time
	seen  time.Time
}

func programName(exe string) string {
	return path.Base(strings.TrimSuffix(exe, " (deleted)"))
}

var loginShells = map[string]bool{"sh": true, "bash": true, "dash": true, "zsh": true, "fish": true, "ksh": true, "csh": true, "tcsh": true, "ash": true, "busybox": true}

// sessionOpener reports a program that hands a person a session: the SSH
// daemon, a console login, a change of user, a terminal multiplexer.
func sessionOpener(exe string) bool {
	if sshdProcess(exe) {
		return true
	}
	switch programName(exe) {
	case "login", "su", "sudo", "tmux", "screen", "script", "mosh-server":
		return true
	}
	return false
}

// sessionCommand reports a command a login session started itself. The chain
// is leaf first and kernel reported.
func sessionCommand(chain []ProcessEvidence) bool {
	if len(chain) < 2 {
		return false
	}
	if sessionOpener(chain[1].Executable) {
		return true
	}
	return len(chain) > 2 && loginShells[programName(chain[1].Executable)] && sessionOpener(chain[2].Executable)
}

// observePaceLocked counts one executed command against its login account
// and reports the account once it keeps a pace no person keeps.
func (a *Agent) observePaceLocked(state *State, r AuditRecord, key, session string, terminal bool, now time.Time) {
	// A login's command can also match a rule written for a service (a root
	// shell does); what makes it a login's is the login UID the kernel keeps.
	if r.Key != "donghuang_user_exec" && r.Key != "donghuang_service_exec" || r.Type != "exec" || !r.Success || !sessionCommand(r.Chain) {
		return
	}
	if r.LoginUID == "" || r.LoginUID == "4294967295" || r.LoginUID == "-1" {
		return
	}
	if a.paces == nil {
		a.paces = map[string]*pace{}
	}
	p := a.paces[r.LoginUID]
	if p == nil {
		if len(a.paces) >= maxPaceLogins {
			oldest := ""
			for uid, other := range a.paces {
				if oldest == "" || other.seen.Before(a.paces[oldest].seen) {
					oldest = uid
				}
			}
			delete(a.paces, oldest)
		}
		p = &pace{}
		a.paces[r.LoginUID] = p
	}
	p.seen = now
	at := r.Time.Unix()
	kept := p.ticks[:0]
	for _, tick := range p.ticks {
		if at-tick.second < int64(paceSpan/time.Second) && tick.second <= at {
			kept = append(kept, tick)
		}
	}
	p.ticks = append(kept, paceTick{second: at, program: programName(r.Exe), session: session, terminal: terminal})
	if len(p.ticks) > maxPaceTicks {
		p.ticks = append([]paceTick{}, p.ticks[len(p.ticks)-maxPaceTicks:]...)
	}
	if len(p.ticks) < paceThreshold || r.Time.Sub(p.told) < paceRepeat {
		return
	}
	seconds, sessions, programs, terminals := map[int64]bool{}, map[string]bool{}, map[string]int{}, 0
	for _, tick := range p.ticks {
		seconds[tick.second] = true
		programs[tick.program]++
		if tick.session != "" {
			sessions[tick.session] = true
		}
		if tick.terminal {
			terminals++
		}
	}
	if len(seconds) < paceThreshold {
		return
	}
	p.told = r.Time

	name := a.accountNamesLocked()[r.LoginUID]
	who := "账号 " + name
	if name == "" {
		who = "UID " + r.LoginUID
	}
	names := make([]string, 0, len(programs))
	for program := range programs {
		names = append(names, program)
	}
	sort.Slice(names, func(i, j int) bool {
		if programs[names[i]] != programs[names[j]] {
			return programs[names[i]] > programs[names[j]]
		}
		return names[i] < names[j]
	})
	if len(names) > 6 {
		names = names[:6]
	}
	for i, program := range names {
		names[i] = program + " ×" + itoa(programs[program])
	}
	detail := who + " 在最近 5 分钟里有 " + itoa(len(seconds)) + " 秒在启动新命令，共 " + itoa(len(p.ticks)) + " 条"
	if len(sessions) > 1 {
		detail += "，分布在 " + itoa(len(sessions)) + " 次登录里"
	}
	detail += "。人在键盘前通常一小时只执行几十条。运行最多的程序：" + strings.Join(names, "、") + "。"
	if terminals == 0 {
		detail += "这些命令都不是在交互终端里输入的。"
	}
	// The address the login came from is the one thing here that can be acted
	// on: blocking it cuts the session. A management source is never offered.
	severity, source := "medium", "local"
	if login, ok := lastLogin(state, name, r.Time); ok {
		how := "密钥登录"
		if login.Auth == "password" {
			how = "密码登录"
		}
		detail += "这个账号最近一次登录来自 " + login.Source + "（" + how
		first := state.Sensors.Logins[login.Source].First
		ip, err := netip.ParseAddr(login.Source)
		fresh := !first.IsZero() && r.Time.Sub(first) < 24*time.Hour
		if fresh {
			detail += "，这个地址是最近 24 小时内才第一次登录的"
		}
		detail += "）。"
		// A password, from an address that has no history here, driving the
		// account at this pace is what a guessed or stolen password looks like.
		if err == nil && !a.config.Protected(ip) {
			source = ip.Unmap().String()
			if fresh && login.Auth == "password" {
				severity = "high"
			}
		}
	}
	detail += "只记录了程序名，没有保存命令内容。"
	ev := Event{ID: sensorID("pace", r.BootID, r.LoginUID, strconv.FormatInt(at, 10)), Time: r.Time, Kind: "machine_speed", Sensor: "auditd", Source: source, User: name, UID: r.LoginUID,
		PID: r.PID, PPID: r.PPID, ProcessChain: r.Chain, CausalIDs: []string{key}, Summary: who + " 在以机器的速度执行命令", Detail: detail}
	if op := windowOperation(state.Sensors, ev.Kind, "", r.Time); op != "" {
		ev.Category = "maintenance"
		ev.Detail += "维护依据：" + op
		severity = "info"
	}
	a.addObservationLocked(state, ev, severity)
}

// lastLogin finds the latest retained SSH login of an account before a time.
func lastLogin(state *State, user string, before time.Time) (Event, bool) {
	if user == "" {
		return Event{}, false
	}
	for i := len(state.Events) - 1; i >= 0; i-- {
		e := state.Events[i]
		if e.Kind == "ssh_success" && e.User == user && !e.Time.After(before) && before.Sub(e.Time) < 12*time.Hour {
			return e, true
		}
	}
	return Event{}, false
}

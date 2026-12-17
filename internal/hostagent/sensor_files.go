package hostagent

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

func sensorRead(root, name string, max int64) ([]byte, error) {
	r, err := os.OpenRoot(root)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	f, err := r.OpenFile(strings.TrimPrefix(filepath.ToSlash(name), "/"), behaviorReadFlags, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("传感器来源不是普通文件")
	}
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, errors.New("传感器读取超过预算")
	}
	return b, nil
}
func sensorTail(root, name string, max int64) ([]byte, error) {
	r, err := os.OpenRoot(root)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	f, err := r.OpenFile(strings.TrimPrefix(name, "/"), behaviorReadFlags, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || !sensorRootOwned(info) {
		return nil, errors.New("维护日志必须是 root 所有的普通文件")
	}
	start := maxInt64(0, info.Size()-max)
	if _, err = f.Seek(start, io.SeekStart); err != nil {
		return nil, err
	}
	b, err := io.ReadAll(io.LimitReader(f, max))
	if start > 0 {
		if i := strings.IndexByte(string(b), '\n'); i >= 0 {
			b = b[i+1:]
		}
	}
	return b, err
}
func maxInt64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}
func readProcessEvidence(root string, pid int) (ProcessEvidence, error) {
	p := ProcessEvidence{PID: pid}
	if pid <= 0 {
		return p, errors.New("invalid pid")
	}
	base := fmt.Sprintf("proc/%d/", pid)
	r, err := os.OpenRoot(root)
	if err != nil {
		return p, err
	}
	exe, err := r.Readlink(base + "exe")
	r.Close()
	if err != nil {
		return p, err
	}
	p.Executable = exe
	if strings.TrimSuffix(exe, " (deleted)") == "/usr/bin/node" || strings.TrimSuffix(exe, " (deleted)") == "/usr/local/bin/node" {
		if cmd, e := sensorRead(root, base+"cmdline", 16384); e == nil {
			fields := strings.Split(string(cmd), "\x00")
			if len(fields) > 1 {
				if trustedNPMCLI(root, fields[1]) {
					p.Tool = "npm"
				}
			}
		}
	}
	b, err := sensorRead(root, base+"stat", 16384)
	if err != nil {
		return p, err
	}
	end := strings.LastIndexByte(string(b), ')')
	if end < 0 {
		return p, errors.New("invalid process stat")
	}
	f := strings.Fields(string(b[end+1:]))
	if len(f) < 20 {
		return p, errors.New("missing process identity")
	}
	p.StartTicks = f[19]
	b, err = sensorRead(root, base+"status", 65536)
	if err != nil {
		return p, err
	}
	for _, line := range strings.Split(string(b), "\n") {
		v := strings.Fields(line)
		if len(v) < 2 {
			continue
		}
		if v[0] == "Uid:" {
			p.UID = v[1]
		}
		if v[0] == "PPid:" {
			p.PPID, _ = strconv.Atoi(v[1])
		}
	}
	if b, err = sensorRead(root, base+"cgroup", 65536); err == nil {
		for _, part := range strings.Split(strings.TrimSpace(string(b)), "/") {
			if strings.HasSuffix(part, ".service") {
				p.Unit = part
			}
		}
	}
	return p, nil
}
func trustedNPMCLI(root, name string) bool {
	if name != "/usr/bin/npm" && name != "/usr/share/nodejs/npm/bin/npm-cli.js" && name != "/usr/local/lib/node_modules/npm/bin/npm-cli.js" {
		return false
	}
	fs, err := os.OpenRoot(root)
	if err != nil {
		return false
	}
	defer fs.Close()
	info, err := fs.Stat(strings.TrimPrefix(name, "/"))
	return err == nil && info.Mode().IsRegular() && sensorRootOwned(info)
}

func enrichProcessTools(s SensorState, chain []ProcessEvidence, boot string) {
	for i, p := range chain {
		if p.StartTicks == "" {
			continue
		}
		proof, ok := s.Tools[strconv.Itoa(p.PID)+":"+p.StartTicks]
		if ok && proof.BootID == boot && proof.Process.UID == p.UID && proof.Process.Executable == p.Executable {
			chain[i].Tool = proof.Process.Tool
			chain[i].ToolEvidence = proof.Process.ToolEvidence
		}
	}
}
func processChain(root string, pid int) []ProcessEvidence {
	out := []ProcessEvidence{}
	seen := map[int]bool{}
	for len(out) < 12 && pid > 1 && !seen[pid] {
		seen[pid] = true
		p, err := readProcessEvidence(root, pid)
		if err != nil {
			break
		}
		out = append(out, p)
		pid = p.PPID
	}
	return out
}
func maintenanceOperation(chain []ProcessEvidence, loginUID string) string {
	interactive := loginUID != "" && loginUID != "4294967295" && loginUID != "-1"
	authorized, tool := false, ""
	for _, p := range chain {
		if p.Tool == "npm" {
			tool = "dependency_install"
		}
		exe := strings.TrimSuffix(p.Executable, " (deleted)")
		if p.Unit == "apt-daily-upgrade.service" || p.Unit == "unattended-upgrades.service" {
			authorized = true
		}
		if interactive && (exe == "/usr/bin/sudo" || exe == "/usr/sbin/sshd" || exe == "/usr/lib/openssh/sshd-session") {
			authorized = true
		}
		if p.UID == "0" {
			switch exe {
			case "/usr/bin/apt", "/usr/bin/apt-get", "/usr/bin/dpkg", "/usr/bin/unattended-upgrade":
				tool = "package_manager"
			case "/usr/bin/systemctl", "/bin/systemctl":
				if tool == "" {
					tool = "service_manager"
				}
			}
		}
	}
	if authorized {
		return tool
	}
	return ""
}

type packageOperation struct {
	Package, Version, Line string
	Time                   time.Time
}

func packageChanges(root string, now time.Time) map[string]packageOperation {
	out := map[string]packageOperation{}
	b, err := sensorTail(root, "/var/log/dpkg.log", 256<<10)
	if err != nil {
		return out
	}
	ops := map[string]packageOperation{}
	installed := map[string]string{}
	if data, e := sensorTail(root, "/var/lib/dpkg/status", 16<<20); e == nil {
		for _, block := range strings.Split(string(data), "\n\n") {
			name, version, arch, status := "", "", "", ""
			for _, line := range strings.Split(block, "\n") {
				k, v, ok := strings.Cut(line, ": ")
				if !ok {
					continue
				}
				switch k {
				case "Package":
					name = v
				case "Version":
					version = v
				case "Architecture":
					arch = v
				case "Status":
					status = v
				}
			}
			if status == "install ok installed" {
				installed[name] = version
				installed[name+":"+arch] = version
			}
		}
	}
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) != 6 || f[2] != "upgrade" && f[2] != "install" {
			continue
		}
		at, err := time.ParseInLocation("2006-01-02 15:04:05", f[0]+" "+f[1], time.Local)
		if err != nil || now.Sub(at) > 10*time.Minute || at.After(now.Add(time.Second)) {
			continue
		}
		name := strings.Split(f[3], ":")[0]
		if !simplePackageName(name) || len(ops) >= 64 {
			continue
		}
		ops[f[3]] = packageOperation{Package: name, Version: f[5], Line: line, Time: at}
	}
	for qualified, op := range ops {
		if installed[qualified] != op.Version {
			continue
		}
		for _, name := range []string{qualified, op.Package} {
			list, err := sensorTail(root, "/var/lib/dpkg/info/"+name+".list", 256<<10)
			if err != nil {
				continue
			}
			for _, p := range strings.Split(string(list), "\n") {
				if strings.HasPrefix(p, "/") && len(p) < 1024 && len(out) < 16000 {
					out[p] = op
				}
			}
			break
		}
	}
	return out
}
func simplePackageName(s string) bool {
	if s == "" || len(s) > 150 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || strings.ContainsRune("+.-", c)) {
			return false
		}
	}
	return true
}

func behaviorMaintenance(root string, ev Event, state SensorState, changes map[string]packageOperation) (string, string) {
	if strings.HasSuffix(ev.Path, "/authorized_keys") {
		return "", ""
	}
	if ev.Kind == "suspicious_process" && ev.PID > 0 {
		chain := processChain(root, ev.PID)
		if op := deploymentOperation(state, chain, ev.Path, ev.Time); op != "" {
			return op, strings.TrimPrefix(op, "approved_deployment:")
		}
		if op := buildOperation(root, chain); op != "" {
			return op, ""
		}
	}
	if actor, ok := state.PathActors[ev.Path]; ok && actor.Operation != "" && !actor.Time.After(ev.Time.Add(time.Second)) && ev.Time.Sub(actor.Time) < 2*time.Minute {
		return actor.Operation, actor.EvidenceID
	}
	if ev.Kind == "suspicious_process" && strings.HasSuffix(ev.Path, " (deleted)") {
		if op, ok := changes[strings.TrimSuffix(ev.Path, " (deleted)")]; ok {
			born := processBorn(root, ev.PID)
			if born.IsZero() || born.After(op.Time.Add(time.Second)) {
				return "", ""
			}
			return "package_upgrade", behaviorEventID("dpkg", op.Package, op.Line, op.Time)
		}
	}
	return windowOperation(state, ev.Kind, ev.Path, ev.Time), ""
}

func processBorn(root string, pid int) time.Time {
	p, err := readProcessEvidence(root, pid)
	if err != nil {
		return time.Time{}
	}
	ticks, err := strconv.ParseUint(p.StartTicks, 10, 64)
	if err != nil {
		return time.Time{}
	}
	b, err := sensorRead(root, "/proc/stat", 128<<10)
	if err != nil {
		return time.Time{}
	}
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) == 2 && f[0] == "btime" {
			boot, e := strconv.ParseInt(f[1], 10, 64)
			if e == nil {
				return time.Unix(boot, 0).Add(time.Duration(ticks) * 10 * time.Millisecond)
			}
		}
	}
	return time.Time{}
}

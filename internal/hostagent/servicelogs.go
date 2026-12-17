package hostagent

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Everything worth knowing about a host's non-HTTP services used to arrive one
// way: journald. That covers sshd, and it covers nothing that writes its own
// file — MySQL, vsftpd, Postfix and Dovecot all do.
//
// The service logs are the only place a repeated guess against those services is written
// down at all. Counting connections (session_ports.go) says somebody is
// knocking; the log says who they tried to be and whether it worked.
//
// What is borrowed here is the shape every log parser in this family converges
// on: a service, a source address, a user, an outcome. Each parser is anchored
// and narrow on purpose. A parser that guesses produces alerts that have to be
// argued with, and an alert that is argued with is an alert that gets ignored.
//
// Only services whose failure line actually carries the client address are
// here. Redis and Proftpd write an authentication failure without one, and a
// failure with no source cannot be attributed to anyone or rate-limited
// against anything, so they are left out rather than half-supported.

const (
	// serviceAuthFailure is a rejected credential. It is what a guessing attack
	// looks like from the service's side.
	serviceAuthFailure = "service_auth_failure"
	// serviceAuthSuccess after failures is the interesting one: it is the
	// difference between somebody guessing and somebody getting in.
	serviceAuthSuccess = "service_auth_success"
	// serviceAuthAttack is the alert a run of refusals produces.
	serviceAuthAttack = "service_auth_attack"
	// serviceLoginAfterFailures is the alert for a success that follows them.
	serviceLoginAfterFailures = "service_login_after_failures"
)

// A refused credential from the internet is somebody typing; six refusals from
// one address inside two minutes is a program. The window is short because the
// point is to say so while it is happening, not after.
const (
	serviceGuessWindow = 2 * time.Minute
	serviceGuessBurst  = 6
	// serviceEvidenceScan bounds the backward search through recorded events.
	// Ten thousand events are kept; reading all of them for every refusal
	// during a burst would be work proportional to the attack.
	serviceEvidenceScan = 2000
)

// serviceLine is one authentication-relevant line from a service log.
type serviceLine struct {
	Service string
	Time    time.Time
	Source  string
	User    string
	Success bool
	Detail  string
}

// serviceSourceIP pulls the client address out of a match, rejecting anything
// that is not plausibly an address. A parser returning "unknown" as a source
// would create an alert nobody can act on.
func serviceSourceIP(v string) string {
	v = strings.TrimSpace(v)
	v = strings.Trim(v, `"[]`)
	if len(v) < 7 || len(v) > 45 {
		return ""
	}
	for _, r := range v {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f' || r >= 'A' && r <= 'F' || r == '.' || r == ':') {
			return ""
		}
	}
	if !strings.Contains(v, ".") && !strings.Contains(v, ":") {
		return ""
	}
	return v
}

// The parsers. Each is anchored to the part of the line that identifies it, so
// a random line from another program cannot be read as an authentication event.
var (
	// MySQL/MariaDB: "Access denied for user 'root'@'203.0.113.9' (using password: YES)"
	mysqlAccessDenied = regexp.MustCompile(`Access denied for user '([^']{0,64})'@'([^']{0,64})'`)
	// MariaDB also records the client on an aborted connection.
	mysqlAborted = regexp.MustCompile(`Aborted connection [0-9]+ to db: '[^']*' user: '([^']{0,64})' host: '([^']{0,64})'`)

	// vsftpd: "Fri Nov 21 10:00:00 2026 [pid 1234] [bob] FAIL LOGIN: Client "203.0.113.9""
	vsftpdFail = regexp.MustCompile(`\[([^\]\r\n]{1,64})\] FAIL LOGIN: Client "([^"\r\n]{3,45})"`)
	// vsftpd: "[pid 1234] [bob] OK LOGIN: Client "203.0.113.9""
	vsftpdOK = regexp.MustCompile(`\[([^\]\r\n]{1,64})\] OK LOGIN: Client "([^"\r\n]{3,45})"`)

	// Postfix: "warning: unknown[203.0.113.9]: SASL LOGIN authentication failed: ..."
	postfixSASLFail = regexp.MustCompile(`\[([0-9A-Fa-f.:]{3,45})\]: SASL [A-Z0-9-]{1,20} authentication failed`)
	postfixSASLOK = regexp.MustCompile(`\[([0-9A-Fa-f.:]{3,45})\]: (?:client=|sasl_method=)[^\r\n]{0,200}(?:authentication succeeded|SASL [A-Z0-9-]{1,20} authentication successful)`)

	// Dovecot: "auth failed, 1 attempts in 2 secs): user=<bob>, method=PLAIN, rip=203.0.113.9, lip=..."
	dovecotFail = regexp.MustCompile(`auth failed[^\r\n]{0,200}rip=([0-9A-Fa-f.:]{3,45})`)
	dovecotUser = regexp.MustCompile(`user=<([^>\r\n]{1,64})>`)
)

// A log has to be recognised before it has anything to report. The production
// host's MySQL error log has never contained a single "Access denied" line, so
// classifying by authentication content alone could never find it — the file
// would stay unwatched until after the attack that made it interesting.
//
// These recognise the shape of a line, not its meaning. They only decide which
// file to follow; whether a particular line is evidence is still the job of the
// authentication parsers above.
var (
	mysqlLineFormat = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}[.\d]*(?:Z|[+-]\d{2}:\d{2})?\s+\d+\s+\[(?:Note|Warning|ERROR|System|ERROR)\]`)
	vsftpdFormat    = regexp.MustCompile(`^[A-Z][a-z]{2} [A-Z][a-z]{2} [ 0-9]\d \d{2}:\d{2}:\d{2} \d{4} \[pid \d+\]`)
	postfixFormat   = regexp.MustCompile(`^[A-Z][a-z]{2} [ 0-9]\d \d{2}:\d{2}:\d{2} \S+ postfix/\w+\[\d+\]:`)
	dovecotFormat   = regexp.MustCompile(`^[A-Z][a-z]{2} [ 0-9]\d \d{2}:\d{2}:\d{2} \S+ dovecot(?:-login)?: `)
)

// recognizeServiceLine names the service a line belongs to by its format.
func recognizeServiceLine(line []byte) string {
	text := string(line)
	switch {
	case mysqlLineFormat.MatchString(text):
		return "mysql"
	case vsftpdFormat.MatchString(text):
		return "vsftpd"
	case postfixFormat.MatchString(text):
		return "postfix"
	case dovecotFormat.MatchString(text):
		return "dovecot"
	}
	return ""
}

// parseServiceLine reads one line from a service log. service is the parser to
// use; an empty service tries every parser once, which is how discovery decides
// what a file actually is.
func parseServiceLine(line []byte, service string, now time.Time) (serviceLine, bool) {
	text := string(line)
	if service == "" {
		for _, candidate := range []string{"mysql", "vsftpd", "postfix", "dovecot"} {
			if parsed, ok := parseServiceLine(line, candidate, now); ok {
				return parsed, true
			}
		}
		return serviceLine{}, false
	}
	out := serviceLine{Service: service, Time: now}
	switch service {
	case "mysql":
		if m := mysqlAccessDenied.FindStringSubmatch(text); m != nil {
			if ip := serviceSourceIP(m[2]); ip != "" {
				out.Source, out.User, out.Detail = ip, m[1], "账号口令被拒绝"
				return out, true
			}
		}
		if m := mysqlAborted.FindStringSubmatch(text); m != nil {
			if ip := serviceSourceIP(m[2]); ip != "" {
				out.Source, out.User, out.Detail = ip, m[1], "连接在认证前后被中止"
				return out, true
			}
		}
		return serviceLine{}, false
	case "vsftpd":
		if m := vsftpdFail.FindStringSubmatch(text); m != nil {
			if ip := serviceSourceIP(m[2]); ip != "" {
				out.Source, out.User, out.Detail = ip, m[1], "FTP 登录被拒绝"
				return out, true
			}
		}
		if m := vsftpdOK.FindStringSubmatch(text); m != nil {
			if ip := serviceSourceIP(m[2]); ip != "" {
				out.Source, out.User, out.Success, out.Detail = ip, m[1], true, "FTP 登录成功"
				return out, true
			}
		}
		return serviceLine{}, false
	case "postfix":
		if m := postfixSASLFail.FindStringSubmatch(text); m != nil {
			if ip := serviceSourceIP(m[1]); ip != "" {
				out.Source, out.Detail = ip, "SMTP SASL 认证被拒绝"
				return out, true
			}
		}
		if m := postfixSASLOK.FindStringSubmatch(text); m != nil {
			if ip := serviceSourceIP(m[1]); ip != "" {
				out.Source, out.Success, out.Detail = ip, true, "SMTP SASL 认证成功"
				return out, true
			}
		}
		return serviceLine{}, false
	case "dovecot":
		if m := dovecotFail.FindStringSubmatch(text); m != nil {
			if ip := serviceSourceIP(m[1]); ip != "" {
				out.Source, out.Detail = ip, "邮件登录认证被拒绝"
				if u := dovecotUser.FindStringSubmatch(text); u != nil {
					out.User = u[1]
				}
				return out, true
			}
		}
		return serviceLine{}, false
	}
	return serviceLine{}, false
}

// serviceCatalog names the log formats this build can read, and the ones it
// cannot, so the console can say which services are covered on this host
// instead of leaving an operator to assume.
var serviceCatalog = []struct {
	Service string
	Why     string
}{
	{"mysql", "错误日志里的 Access denied 带客户端地址"},
	{"vsftpd", "FAIL LOGIN 行带客户端地址"},
	{"postfix", "smtpd 的 SASL 认证行带客户端地址"},
	{"dovecot", "认证失败行带 rip= 客户端地址"},
}

// serviceUnsupported names the services that do log authentication failures but
// without a client address. They are listed so their absence from the covered
// set is a stated gap, not an oversight.
var serviceUnsupported = []string{"redis", "proftpd"}

// A service log is recognised by what is inside it, not by where it is. The
// name and location of these files change with the distribution, the panel and
// the operator's own habits; a path list would be wrong on the next host and
// silent on this one. So the scan reads a sample of every plausible file under
// the log directory and asks the parsers whether they recognise anything.
//
// The cost is bounded on purpose: two directory levels, a fixed number of
// files, and only the tail of each. It runs on a slow beat, never per request.
const (
	serviceScanRoot   = "var/log"
	serviceSampleSize = 64 << 10
	serviceScanFiles  = 64
	serviceScanDepth  = 2
	// A process holds every one of its data files open. Sampling six of them and
	// moving on keeps one database from spending the whole pass.
	serviceFilesPerProcess = 6
	serviceFilesBuffered   = 128
	// Every process on the host is inspected, because the one that matters may
	// be the three-millionth PID. Descriptor listing is cheap; only sampling a
	// file costs, and that has its own budget. This cap exists so a fork bomb
	// cannot make the pass unbounded.
	serviceProcessBudget = 2048
)

// rotatedSuffix reports a file that is a dead copy of a live log. Following one
// wastes a source slot on a file that will never grow again.
func rotatedSuffix(name string) bool {
	for _, ext := range []string{".gz", ".xz", ".bz2", ".zst", ".zip", ".lz4", ".old", ".bak", "~"} {
		if strings.HasSuffix(name, ext) {
			return true
		}
	}
	if at := strings.LastIndex(name, "."); at > 0 {
		rest := name[at+1:]
		if rest != "" && strings.Trim(rest, "0123456789") == "" {
			return true // maillog.1, error.log.2
		}
	}
	// maillog-20261025: the dated rotation logrotate writes on this host.
	if at := strings.LastIndex(name, "-"); at > 0 {
		rest := name[at+1:]
		if len(rest) >= 6 && len(rest) <= 8 && strings.Trim(rest, "0123456789") == "" {
			return true
		}
	}
	return false
}

// sampleServiceFile reads the tail of one file and names it by the first
// recognisable line. It returns the offset the sample started at so the cursor
// can begin there: the lines that identified the file are exactly the lines
// worth keeping.
func sampleServiceFile(fs *os.Root, rel string, now time.Time) (string, int64, bool) {
	f, err := fs.Open(rel)
	if err != nil {
		return "", 0, false
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
		return "", 0, false
	}
	// A database's data files are held open exactly like its error log. One
	// short read tells them apart: a text log has no NUL in its first bytes.
	head := make([]byte, 256)
	if n, _ := f.ReadAt(head, 0); n > 0 {
		head = head[:n]
		if strings.IndexByte(string(head), 0) >= 0 {
			return "", 0, false
		}
	}
	start := info.Size() - serviceSampleSize
	if start < 0 {
		start = 0
	}
	buf := make([]byte, info.Size()-start)
	n, err := f.ReadAt(buf, start)
	if n == 0 {
		return "", 0, false
	}
	buf = buf[:n]
	if start > 0 {
		// The first line is almost certainly cut in half by the seek. Drop it
		// unless the sample begins at a line boundary.
		if at := strings.IndexByte(string(buf), '\n'); at >= 0 && at+1 < len(buf) {
			buf = buf[at+1:]
			start += int64(at + 1)
		}
	}
	for _, line := range strings.Split(string(buf), "\n") {
		if len(line) == 0 || len(line) > 16384 {
			continue
		}
		if parsed, ok := parseServiceLine([]byte(line), "", now); ok {
			return parsed.Service, start, true
		}
		if service := recognizeServiceLine([]byte(line)); service != "" {
			return service, start, true
		}
	}
	return "", 0, false
}

// discoverServiceLogs finds the logs under the host's log directory that a
// service parser recognises. Nothing is assumed about which services run: a
// host without MySQL simply has no file that parses as one.
func discoverServiceLogs(root string, now time.Time) []discoveredLog {
	fs, err := os.OpenRoot(root)
	if err != nil {
		return []discoveredLog{{Path: "service-logs", Error: "无法打开主机根目录：" + err.Error(), Service: "unknown"}}
	}
	defer fs.Close()
	var out []discoveredLog
	budget := serviceScanFiles
	var walk func(rel string, depth int)
	walk = func(rel string, depth int) {
		if budget <= 0 {
			return
		}
		f, err := fs.Open(rel)
		if err != nil {
			return
		}
		entries, err := f.ReadDir(512)
		f.Close()
		if err != nil && len(entries) == 0 {
			return
		}
		for _, entry := range entries {
			if budget <= 0 {
				return
			}
			if entry.Type()&os.ModeSymlink != 0 {
				continue
			}
			name := entry.Name()
			child := rel + "/" + name
			if entry.IsDir() {
				if depth < serviceScanDepth && name != "." && name != ".." {
					walk(child, depth+1)
				}
				continue
			}
			if !entry.Type().IsRegular() || rotatedSuffix(name) {
				continue
			}
			budget--
			service, at, ok := sampleServiceFile(fs, child, now)
			if !ok {
				continue
			}
			out = append(out, discoveredLog{Path: "/" + child, Format: "service", Service: service, SampleOffset: at})
		}
	}
	walk(serviceScanRoot, 1)
	return out
}

// serviceScanStats is what the last descriptor pass actually looked at. It is
// published so "no service logs found" can be told apart from "the scan never
// reached the process": one is a fact about the host, the other is a bug.
type serviceScanStats struct {
	Processes int
	Files     int
	Sampled   int
	Matched   int
	At        time.Time
}

// plausibleLogName is a cheap pre-filter, not a classification. Reading the
// contents of every file every process holds open would mean megabytes of
// database pages once a minute. A name only decides which files deserve the
// sample read; what a file means still comes from what is inside it.
func plausibleLogName(base string) bool {
	lower := strings.ToLower(base)
	if strings.Contains(lower, "log") || strings.Contains(lower, "err") {
		return true
	}
	for _, suffix := range []string{".out", ".txt", ".json"} {
		if strings.HasSuffix(lower, suffix) {
			return true
		}
	}
	return false
}

// discoverServiceLogsByProcess finds the logs a running service holds open.
//
// This is not driven by the asset list. The asset list covers what the internet
// can reach; the production host's MySQL binds to localhost and reaches the
// internet through a tunnel, so it is not an asset and its process was never
// walked. Walking /proc instead covers the service that has no public port and
// the one that does.
//
// Every open regular file is classified by what is inside it, so a database
// process holding its data files open produces no match and costs one sample
// read each.
func discoverServiceLogsByProcess(root string, now time.Time) ([]discoveredLog, serviceScanStats) {
	stats := serviceScanStats{At: now}
	fs, err := os.OpenRoot(root)
	if err != nil {
		return nil, stats
	}
	defer fs.Close()
	dir, err := fs.Open("proc")
	if err != nil {
		return nil, stats
	}
	entries, err := dir.ReadDir(8192)
	dir.Close()
	if err != nil && len(entries) == 0 {
		return nil, stats
	}
	pids := make([]int, 0, len(entries))
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid <= 0 {
			continue
		}
		pids = append(pids, pid)
	}
	// Stable order so a budget-limited scan covers the same processes each pass
	// instead of a different random subset.
	sort.Ints(pids)
	var out []discoveredLog
	seenPath := map[string]bool{}
	visited, budget := 0, serviceFilesBuffered
	for _, pid := range pids {
		if budget <= 0 || visited >= serviceProcessBudget {
			break
		}
		visited++
		stats.Processes++
		fdDir := "proc/" + strconv.Itoa(pid) + "/fd"
		f, e := fs.Open(fdDir)
		if e != nil {
			continue
		}
		fds, e := f.ReadDir(64)
		f.Close()
		if e != nil && len(fds) == 0 {
			continue
		}
		perProcess := 0
		for _, fd := range fds {
			if budget <= 0 || perProcess >= serviceFilesPerProcess {
				break
			}
			target, e := fs.Readlink(fdDir + "/" + fd.Name())
			// A socket or pipe reads back as "socket:[n]", and a deleted file
			// cannot be reopened by path. Normalise first: the kernel reports a
			// host path, which on Windows arrives with backslashes.
			link := filepath.ToSlash(target)
			if e != nil || !strings.HasPrefix(link, "/") || strings.HasSuffix(link, " (deleted)") {
				continue
			}
			if seenPath[link] {
				continue
			}
			seenPath[link] = true
			stats.Files++
			if !plausibleLogName(filepath.Base(link)) {
				continue
			}
			perProcess++
			budget--
			stats.Sampled++
			service, at, ok := sampleServiceFile(fs, filepath.FromSlash(link[1:]), now)
			if !ok {
				continue
			}
			stats.Matched++
			out = append(out, discoveredLog{Path: link, Format: "service", Service: service, SampleOffset: at})
		}
	}
	return out, stats
}

// retainServiceSources keeps a source that a later sample failed to re-classify.
// A log is only abandoned when it is gone: one quiet minute must not stop the
// reading of a file that was being written an hour ago.
func retainServiceSources(root string, previous, current []discoveredLog, now time.Time) []discoveredLog {
	if len(previous) == 0 {
		return current
	}
	have := make(map[string]bool, len(current))
	for _, source := range current {
		have[source.Path] = true
	}
	fs, err := os.OpenRoot(root)
	if err == nil {
		defer fs.Close()
	}
	for _, source := range previous {
		if have[source.Path] || source.Service == "" {
			continue
		}
		if fs != nil {
			if _, err := fs.Stat(filepath.FromSlash(strings.TrimPrefix(source.Path, "/"))); err != nil {
				continue
			}
		}
		source.SampleOffset = 0
		have[source.Path] = true
		current = append(current, source)
	}
	return current
}

// serviceQuietHint explains the one case where a followed log legitimately has
// nothing in it: the service is configured not to record failures. Without
// this, "0 records" reads as "nobody has tried", which is a different claim.
var serviceQuietHint = map[string]string{
	"mysql": "MySQL 在 log_error_verbosity=2（默认）下不把登录失败写进错误日志；要采集到这些记录需要把它设为 3，设置生效要重启 MySQL",
}

// serviceLogCoverageLocked says which services this host's logs are actually
// being read for, and which formats exist that are not covered. The second half
// matters as much as the first: an operator who runs Redis should be able to see
// that its refusals are not being collected, instead of reading silence as
// safety.
func (a *Agent) serviceLogCoverageLocked() map[string]any {
	if !a.config.Sensors.ServiceLogs {
		return map[string]any{
			"state":  "disabled",
			"detail": "服务日志采集已关闭：数据库、FTP、邮件服务自己的登录失败记录不会被读取",
		}
	}
	files := []map[string]any{}
	covered := map[string]bool{}
	for _, source := range a.sensorSources {
		if source.Service == "" {
			continue
		}
		covered[source.Service] = true
		entry := map[string]any{
			"path": source.Path, "service": source.Service, "state": source.State,
			"detail": source.Detail, "records": source.Lines, "unparsed": source.Unparsed, "last_read": source.LastRead,
		}
		if source.Lines == 0 {
			if hint := serviceQuietHint[source.Service]; hint != "" {
				entry["note"] = hint
			}
		}
		files = append(files, entry)
	}
	supported := []string{}
	for _, entry := range serviceCatalog {
		supported = append(supported, entry.Service)
	}
	uncovered := []string{}
	for _, service := range supported {
		if !covered[service] {
			uncovered = append(uncovered, service)
		}
	}
	scan := a.serviceScan
	result := map[string]any{
		"state": "active", "files": files, "services": supported,
		"not_found_on_this_host": uncovered, "unsupported_formats": serviceUnsupported,
		// What the descriptor pass actually reached. Without this, "nothing
		// found" cannot be told apart from "the walk never got there".
		"last_scan": map[string]any{
			"at": scan.At, "processes": scan.Processes, "files": scan.Files,
			"sampled": scan.Sampled, "matched": scan.Matched,
		},
	}
	if len(files) == 0 {
		// No findings is not the same as no problem. Say exactly what this
		// means: nothing under the log directory looked like a supported
		// service log, so nothing is being read.
		result["state"] = "idle"
		result["detail"] = "在日志目录下、以及运行中服务打开的文件里，都没有识别到受支持的登录失败记录；这不代表这些服务不存在，只代表它们目前没有把登录失败写进可读的文件"
	}
	return result
}

// mergeServiceSources appends the service logs that are not already covered.
// A file discovered both ways — a panel that writes its own access log under
// /var/log, say — keeps the web reading, because that one resolves the asset
// and the port, and the service reading would lose both.
func mergeServiceSources(web, service []discoveredLog) []discoveredLog {
	have := make(map[string]bool, len(web))
	for _, source := range web {
		have[source.Path] = true
	}
	for _, source := range service {
		if have[source.Path] {
			continue
		}
		have[source.Path] = true
		web = append(web, source)
	}
	return web
}

func (a *Agent) applyServiceObservation(ev Event, state *State, now time.Time, securityEvidence func()) {
	// The same staleness rule the web logs use. A file filled during a burst
	// and read minutes later says who was attacking then, not who holds that
	// address now, and nothing here is allowed to act on stale evidence.
	if ev.Time.After(now.Add(time.Minute)) || now.Sub(ev.Time) > 5*time.Minute {
		state.Sensors.StaleWeb++
		ev.Category = "delayed_log"
		ev.Summary += "；日志时间超出实时检测窗口，仅保留证据"
		a.mu.Lock()
		previousUrgent := a.urgentEvidence
		a.addObservationLocked(state, ev, "info")
		a.urgentEvidence = previousUrgent
		a.mu.Unlock()
		return
	}
	if ev.Kind == serviceAuthSuccess {
		a.recordServiceSuccessLocked(ev, state, securityEvidence)
		return
	}
	cutoff := ev.Time.Add(-serviceGuessWindow)
	failures := serviceFailureEvidence(state, ev.Source, cutoff, ev.ID)
	a.mu.Lock()
	previousUrgent := a.urgentEvidence
	// Every refusal is kept, whether or not it reaches the burst threshold: a
	// single refusal from an address is still a fact about that address, and
	// the count that matters may be spread over several log files.
	a.addObservationLocked(state, ev, "")
	burst := len(failures)+1 >= serviceGuessBurst
	if burst {
		alert := ev
		// One alert event per address per window bucket. The bursts inside a
		// bucket are one story, and mergeObservationAlert folds consecutive
		// buckets into a series that keeps its own count.
		alert.ID = sensorID("svc-burst", ev.Source, ev.Time.Truncate(serviceGuessWindow).UTC().Format(time.RFC3339Nano))
		alert.Kind = serviceAuthAttack
		alert.Summary = ev.Source + " 在两分钟内让服务连续拒绝了 " + itoa(len(failures)+1) + " 次登录"
		alert.Detail = "证据来自服务自己写的日志：" + itoa(len(failures)+1) + " 条拒绝记录；" + ev.Detail
		alert.CausalIDs = failures
		alert.Time = ev.Time
		a.addObservationLocked(state, alert, "high")
	}
	a.urgentEvidence = previousUrgent
	a.mu.Unlock()
	if burst {
		securityEvidence()
	}
}

// recordServiceSuccessLocked is the one of these events that could mean
// somebody got in. It is reported at critical and says plainly that it is a
// reason to look, not a conclusion.
func (a *Agent) recordServiceSuccessLocked(ev Event, state *State, securityEvidence func()) {
	cutoff := ev.Time.Add(-10 * time.Minute)
	failures := serviceFailureEvidence(state, ev.Source, cutoff, "")
	a.mu.Lock()
	previousUrgent := a.urgentEvidence
	a.addObservationLocked(state, ev, "medium")
	if len(failures) > 0 {
		alert := ev
		alert.ID = sensorID("svc-after", ev.Source, ev.Source, ev.Time.UTC().Format(time.RFC3339Nano))
		alert.Kind = serviceLoginAfterFailures
		alert.Summary = ev.Source + " 在被拒 " + itoa(len(failures)) + " 次之后登录成功了"
		alert.Detail = "同一地址先被拒绝、随后成功，顺序来自服务日志。" + ev.Detail + " 这只说明该地址最终拿到了凭据，不能证明它现在还在主机上做什么；需要核对账号权限与随后的行为。"
		alert.CausalIDs = failures
		a.addObservationLocked(state, alert, "critical")
	}
	a.urgentEvidence = previousUrgent
	a.mu.Unlock()
	securityEvidence()
}

// serviceFailureEvidence returns the ids of refusals from one address inside
// the window, newest first, up to a bounded number. Oldest are kept, because
// the first refusals are the part that shows the pattern started.
func serviceFailureEvidence(state *State, source string, cutoff time.Time, exclude string) []string {
	tail := state.Events
	if len(tail) > serviceEvidenceScan {
		tail = tail[len(tail)-serviceEvidenceScan:]
	}
	ids := []string{}
	for _, e := range tail {
		if e.Kind != serviceAuthFailure || e.Source != source || e.ID == exclude || e.Time.Before(cutoff) {
			continue
		}
		ids = appendString(ids, e.ID)
	}
	if len(ids) > 32 {
		ids = ids[len(ids)-32:]
	}
	return ids
}

// serviceEvent turns a parsed line into evidence. A failure is evidence; a
// success is evidence and a reason to look at what came before it.
func serviceEvent(line serviceLine, logPath string) Event {
	kind := serviceAuthFailure
	summary := line.Service + " 登录被拒绝"
	if line.Success {
		kind = serviceAuthSuccess
		summary = line.Service + " 登录成功"
	}
	if line.User != "" {
		summary += "：账号 " + line.User
	}
	summary += "，来自 " + line.Source
	detail := "来自服务自己的日志 " + logPath + "；" + line.Detail + "。只有服务自己写下的这条记录，没有读取口令内容。"
	return Event{
		ID:       sensorID("svc", line.Service, line.Source, line.User, line.Time.UTC().Format(time.RFC3339Nano)),
		Time:     line.Time.UTC(),
		Kind:     kind,
		Sensor:   "service_log",
		Source:   line.Source,
		Protocol: "TCP",
		Path:     logPath,
		Summary:  summary,
		Detail:   detail,
	}
}

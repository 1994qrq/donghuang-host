package hostagent

import (
	"context"
	"encoding/json"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// The assistant's eyes. A model that can only read the alert has to ask the
// owner to look at the file, the process or the login record for it, and the
// owner this product is built for cannot. So the model may ask the agent to
// look, and gets the answer back before it concludes.
//
// What it can do is a fixed list of read-only lookups carried out by this
// process: no shell, no command line, nothing written. Credential stores are
// never opened, secrets inside ordinary files are masked, and addresses and
// login names leave as the conversation's code names. Whatever comes back is
// evidence that an attacker may have written, so the prompt tells the model
// to treat it as data, and anything that would change the server still goes
// through the fixed actions and the owner's confirmation.

// ChatCheck is one lookup the assistant made, kept with its reply so the
// owner can see what the answer rests on.
type ChatCheck struct {
	Origin         string               `json:"origin,omitempty"`
	ExecutionFacts *checkExecutionFacts `json:"execution_facts,omitempty"`
	Fingerprint    string               `json:"file_sha256,omitempty"`
	ObservedIDs    []string             `json:"observed_ids,omitempty"`
	Tool           string               `json:"tool"`
	Target         string               `json:"target,omitempty"`
	Result         string               `json:"result"`
	Failed         bool                 `json:"failed,omitempty"`
	Running        bool                 `json:"running,omitempty"`
	RunID          string               `json:"run_id,omitempty"`
	Step           int                  `json:"step,omitempty"`
	ObservedAt     time.Time            `json:"observed_at,omitempty"`
	EvidenceID     string               `json:"evidence_id,omitempty"`
	ResultHash     string               `json:"result_hash,omitempty"`
	TargetIDs      []string             `json:"target_ids,omitempty"`
}

type checkRequest struct {
	Tool   string
	Path   string
	Name   string
	PID    int
	Line   int
	Around string
	Hours  int
	Kind   string
	Source string
	// For searching and for looking at this host's own services.
	Pattern string
	Depth   int
	Port    int
	Host    string
	Method  string
	Count   int
	Offset  int
}

const (
	maxCheckRounds    = 5
	maxChecksPerRound = 8
	maxCheckBytes     = 120 << 10
	maxFileLines      = 160
	maxFileBytes      = 12 << 10
	maxFileHead       = 256 << 10
)

// checkTools is what the model is told it can ask for.
func passiveChatTool(tool string) bool {
	switch tool {
	case "read_file", "file_info", "list_dir", "process", "service", "scheduled_tasks", "logins", "events", "listeners", "account", "package", "find_files", "search_text", "firewall_rules", "web_surface":
		return true
	}
	return false
}

var checkTools = []map[string]string{
	{"tool": "container_state", "args": "name(完整64位容器ID)", "use": "通过root执行器只读核查本地容器ID、镜像、名称和实际运行状态；不读取环境变量或执行处置"},
	{"tool": "read_file", "args": "path, start_line(可选)", "use": "看一个文本文件的内容（脚本、配置、日志），一次最多 160 行；二进制文件只返回类型和指纹"},
	{"tool": "file_info", "args": "path", "use": "文件或目录的属主、权限、修改时间、指纹，是不是某个软件包自带的，以及审计记录里是谁创建或修改了它"},
	{"tool": "list_dir", "args": "path", "use": "列出目录里有什么"},
	{"tool": "process", "args": "pid 或 name(按程序名、命令行查找)", "use": "进程是什么程序、完整命令行、以谁的身份运行、什么时候启动、由谁启动（父进程链）、在监听哪些端口"},
	{"tool": "service", "args": "name(如 nginx.service)", "use": "systemd 服务的定义文件内容、是否开机自启、是否在运行、监听的端口"},
	{"tool": "scheduled_tasks", "args": "无", "use": "所有定时任务（cron）和自定义的 systemd 定时器"},
	{"tool": "logins", "args": "around(可选，RFC3339 时间), hours(可选，前后几小时)", "use": "SSH 登录成功和失败的记录：时间、账号、来源、用密码还是密钥"},
	{"tool": "events", "args": "path / kind / source / around / hours（都可选）", "use": "在保留的事件记录里按文件路径、类型、来源地址或时间查找"},
	{"tool": "listeners", "args": "port(可选，精确端口), offset(可选，从0开始), count(可选，1到60)", "use": "查询本机监听、ss 与 /proc 的进程归属及应用协议证据。TCP/UDP 是传输层；代理程序名不等于转发的协议；配置声明也不证明历史访客使用该协议或登录失败。按 port 精确筛选；has_more 时按 next_offset 续查。"},
	{"tool": "account", "args": "name", "use": "账号能否登录、有没有可用密码、属于哪些组（是否有 sudo）、有几把 SSH 登录密钥"},
	{"tool": "package", "args": "name", "use": "某个软件包是否安装以及版本"},
	{"tool": "find_files", "args": "path(目录), pattern(文件名模式，如 *.map、*.sql、.env*，可选), depth(往下几层，默认 4，最多 8)", "use": "在一个目录下按文件名找文件"},
	{"tool": "search_text", "args": "path(文件或目录), pattern(要找的文字或正则), depth(可选)", "use": "在文本文件里搜索内容，返回所在文件、行号和那一行"},
	{"tool": "http_get", "args": "port, path, host, method(GET 或 HEAD), count", "use": "仅按主机管理员预先登记的请求核对本机站点。不得猜测目标或把拒绝、未验证当成检查通过。"},
	{"tool": "port_probe", "args": "port", "use": "从客户端一侧看本机的一个端口：它先说了什么、是不是 TLS（证书给谁、何时过期）、是不是 HTTP；如果是数据库或缓存，还会试一次不带密码能不能进"},
	{"tool": "firewall_rules", "args": "无", "use": "内核里的防火墙规则（nftables）"},
	{"tool": "web_surface", "args": "无", "use": "本机各网站的站点名、目录、上游后端，以及该网站的日志有没有被读取（log_state：reading 在读，shared 几个网站共用一份日志、分不清是哪个网站，partial 有一部分地址不记日志、见 not_logged，disabled 配置里关了日志，local 只对本机开放，unverified 没有确认）；是配置层的推断，不是流量证据，也不代表本机只有这些网站"},
}

var checkToolLabels = map[string]string{"container_state": "核查容器状态", "read_file": "查看文件", "file_info": "文件属性", "list_dir": "列出目录", "process": "查看进程", "service": "查看服务", "scheduled_tasks": "定时任务", "logins": "登录记录", "events": "相关记录", "listeners": "监听端口", "account": "账号信息", "package": "软件包",
	"find_files": "查找文件", "search_text": "搜索内容", "http_get": "请求本机网站", "port_probe": "探测本机端口", "firewall_rules": "防火墙规则", "web_surface": "网站与覆盖情况"}

// parseChecks reads the model's lookup requests leniently: models write
// numbers as strings and invent synonyms for argument names.
func parseChecks(raw json.RawMessage) []checkRequest {
	var items []map[string]json.RawMessage
	if json.Unmarshal(raw, &items) != nil {
		var one map[string]json.RawMessage
		if json.Unmarshal(raw, &one) != nil {
			return nil
		}
		items = []map[string]json.RawMessage{one}
	}
	out := []checkRequest{}
	for _, item := range items {
		if args, ok := item["args"]; ok {
			// {"tool": "...", "args": {...}} is as good as the flat form.
			var nested map[string]json.RawMessage
			if json.Unmarshal(args, &nested) == nil {
				for k, v := range nested {
					item[k] = v
				}
			}
		}
		text := func(keys ...string) string {
			for _, key := range keys {
				var s string
				if json.Unmarshal(item[key], &s) == nil && strings.TrimSpace(s) != "" {
					return strings.TrimSpace(s)
				}
				var n json.Number
				if json.Unmarshal(item[key], &n) == nil && n != "" {
					return n.String()
				}
			}
			return ""
		}
		number := func(keys ...string) int {
			n, _ := strconv.Atoi(text(keys...))
			return n
		}
		r := checkRequest{Tool: strings.ToLower(text("tool", "name_of_tool")), Path: text("path", "file", "dir", "url"), Name: text("name", "unit", "account", "match", "package"), PID: number("pid"), Line: number("start_line", "line", "from_line"), Around: text("around", "time"), Hours: number("hours"), Kind: text("kind", "type"), Source: text("source", "address"),
			Pattern: text("pattern", "query", "text", "regex", "glob"), Depth: number("depth", "max_depth"), Port: number("port"), Host: text("host", "vhost", "server_name"), Method: text("method"), Count: number("count", "repeat", "times"), Offset: number("offset")}
		if _, known := checkToolLabels[r.Tool]; known && len(out) < maxChecksPerRound {
			out = append(out, r)
		}
	}
	return out
}

func (r checkRequest) describe() map[string]any {
	out := map[string]any{"tool": r.Tool}
	if r.Tool == "http_get" {
		r.Path, _, _ = strings.Cut(r.Path, "?")
	}
	for key, value := range map[string]string{"path": r.Path, "name": r.Name, "around": r.Around, "kind": r.Kind, "source": r.Source, "pattern": r.Pattern, "host": r.Host} {
		if value != "" {
			out[key] = value
		}
	}
	for key, value := range map[string]int{"port": r.Port, "count": r.Count, "depth": r.Depth, "offset": r.Offset} {
		if value > 0 {
			out[key] = value
		}
	}
	if r.PID > 0 {
		out["pid"] = r.PID
	}
	if r.Line > 0 {
		out["start_line"] = r.Line
	}
	if r.Hours > 0 {
		out["hours"] = r.Hours
	}
	return out
}

// runCheck carries out one lookup. target and summary are for the owner; the
// result is what goes back to the model, already masked and renamed.
func (a *Agent) runCheckContext(ctx context.Context, r checkRequest, z *aliaser, progress func(ChatCheck)) (result map[string]any, check ChatCheck) {
	defer func() {
		facts := deriveCheckExecutionFacts(r.Tool, result, nil)
		if !check.Failed && facts != nil {
			check.ExecutionFacts = facts
			check.ObservedIDs = append([]string{}, facts.ContainerIDs...)
		}
	}()
	check = ChatCheck{Tool: r.Tool}
	fail := func(target, reason string) (map[string]any, ChatCheck) {
		check.Target, check.Result, check.Failed = target, reason, true
		return map[string]any{"error": reason}, check
	}
	if ctx.Err() != nil {
		return fail("", "本次核查已取消或达到时间预算")
	}
	a.mu.Lock()
	root := a.sensorRoot
	a.mu.Unlock()
	if root == "" {
		return fail("", "这个环境读不到服务器上的文件和进程")
	}
	files := hostView(root)
	var summary string
	switch r.Tool {
	case "container_state":
		return a.inspectContainer(ctx, z.reveal(r.Name), z)
	case "read_file", "file_info", "list_dir", "find_files", "search_text":
		p, err := hostPath(z.reveal(r.Path))
		if err != nil {
			return fail(r.Path, err.Error())
		}
		check.Target = z.text(p)
		report := func(detail string) {
			if progress != nil {
				current := check
				current.Result, current.Running = detail, true
				progress(current)
			}
		}
		switch r.Tool {
		case "read_file":
			result, summary, err = a.checkReadFile(ctx, files, p, r.Line, z, report)
		case "file_info":
			result, summary, err = a.checkFileInfo(ctx, files, p, z, report)
		case "find_files":
			check.Target = clipRunes(check.Target+" "+r.Pattern, 120)
			result, summary, err = a.checkFindFiles(files, p, r.Pattern, r.Depth, z)
		case "search_text":
			check.Target = clipRunes(check.Target+" 「"+r.Pattern+"」", 120)
			result, summary, err = a.checkSearchText(files, p, z.reveal(r.Pattern), r.Depth, z)
		default:
			result, summary, err = a.checkListDir(files, p, z)
		}
		if err != nil {
			return fail(check.Target, err.Error())
		}
		if r.Tool == "read_file" || r.Tool == "file_info" {
			if exists, ok := result["exists"].(bool); ok {
				nativeFacts(result, &checkExecutionFacts{Paths: []string{p}, Exists: factBool(exists)})
			}
		}
	case "http_get":
		var err error
		plainPath, _, _ := strings.Cut(r.Path, "?")
		check.Target = clipRunes("端口 "+itoa(r.Port)+" "+strings.TrimSpace(r.Host+" "+plainPath), 120)
		if result, summary, err = a.checkHTTP(ctx, r, z); err != nil {
			return fail(check.Target, err.Error())
		}
	case "port_probe":
		var err error
		check.Target = "端口 " + itoa(r.Port)
		if result, summary, err = a.checkPort(r.Port, z); err != nil {
			return fail(check.Target, err.Error())
		}
	case "firewall_rules":
		var err error
		if result, summary, err = a.checkFirewallContext(ctx, z); err != nil {
			return fail("", err.Error())
		}
	case "process":
		var err error
		if r.PID > 0 {
			check.Target = "PID " + strconv.Itoa(r.PID)
			result, summary, err = a.checkProcess(root, r.PID, z)
		} else {
			check.Target = clipRunes(r.Name, 60)
			result, summary, err = a.checkFindProcess(root, z.reveal(r.Name), z)
		}
		if err != nil {
			return fail(check.Target, err.Error())
		}
	case "service":
		var err error
		check.Target = clipRunes(r.Name, 80)
		if result, summary, err = a.checkService(files, z.reveal(r.Name), z); err != nil {
			return fail(check.Target, err.Error())
		}
	case "scheduled_tasks":
		result, summary = a.checkScheduled(files, z)
	case "logins":
		result, summary = a.checkLogins(r, z)
	case "events":
		check.Target = clipRunes(strings.TrimSpace(r.Path+" "+r.Kind+" "+r.Source), 80)
		result, summary = a.checkEvents(r, z)
	case "listeners":
		if r.Port < 0 || r.Port > 65535 || r.Offset < 0 || r.Offset > 100000 || r.Count < 0 || r.Count > 60 {
			return fail("", "监听查询需要有效端口、非负offset和1～60条分页数量")
		}
		result, summary = a.checkListenersPage(r, z)
	case "account":
		var err error
		check.Target = clipRunes(r.Name, 40)
		if result, summary, err = a.checkAccount(files, z.reveal(r.Name), z); err != nil {
			return fail(check.Target, err.Error())
		}
	case "package":
		check.Target = clipRunes(r.Name, 60)
		result, summary = a.checkPackage(z.reveal(r.Name))
	case "web_surface":
		result, summary = a.checkWebSurface(z)
	default:
		return fail("", "没有这个核查方法")
	}
	check.Result = summary
	return result, check
}

// hostView is where file lookups read. The agent's own view of the
// filesystem is not the host's: the service runs with a private /tmp, so a
// script dropped in /tmp, the very thing most worth reading, does not exist
// for it. The root of PID 1 is the real one, and the agent holds the
// capability to look through it.
func hostView(root string) string {
	if root != "/" {
		return root
	}
	const real = "/proc/1/root"
	if fs, err := os.OpenRoot(real); err == nil {
		_, err = fs.Lstat("etc")
		fs.Close()
		if err == nil {
			return real
		}
	}
	return root
}

// hostPath accepts only a plain absolute path outside the kernel's trees.
func hostPath(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || !strings.HasPrefix(raw, "/") || len(raw) > 512 || strings.ContainsRune(raw, 0) || !utf8.ValidString(raw) {
		return "", chatError("需要一个以 / 开头的完整路径")
	}
	p := path.Clean(raw)
	// The mount table is a link to the reader's own; the host's is init's.
	if p == "/proc/mounts" {
		p = "/proc/1/mounts"
	}
	// Kernel settings and a few facts about the system are plain reading.
	if strings.HasPrefix(p, "/proc/sys/") || p == "/proc/sys" || kernelFacts[p] {
		return p, nil
	}
	for _, tree := range []string{"/proc", "/sys", "/dev"} {
		if p == tree || strings.HasPrefix(p, tree+"/") {
			return "", chatError("这里是内核的虚拟目录；进程信息请用 process，内核参数在 /proc/sys 下")
		}
	}
	return p, nil
}

var kernelFacts = map[string]bool{"/proc/version": true, "/proc/1/mounts": true, "/proc/meminfo": true, "/proc/loadavg": true, "/proc/uptime": true, "/proc/cmdline": true}

var (
	secretTrees = []string{"/etc/donghuang/", "/var/lib/donghuang-host/", "/etc/ssl/private/", "/etc/wireguard/", "/etc/letsencrypt/archive/", "/etc/letsencrypt/live/", "/etc/letsencrypt/accounts/"}
	secretFiles = map[string]bool{"/etc/shadow": true, "/etc/shadow-": true, "/etc/gshadow": true, "/etc/gshadow-": true, "/etc/security/opasswd": true}
	secretNames = map[string]bool{".netrc": true, ".pgpass": true, ".my.cnf": true, ".git-credentials": true, ".htpasswd": true, "wallet.dat": true, "credentials": true, "credentials.json": true, "kubeconfig": true}
	secretTails = []string{".key", ".p12", ".pfx", ".jks", ".keystore", ".kdbx", ".ovpn"}
)

// secretPath names files whose whole purpose is to hold a credential. Their
// content is never read for the model; their metadata still is.
func secretPath(p string) bool {
	if secretFiles[p] {
		return true
	}
	for _, tree := range secretTrees {
		if strings.HasPrefix(p, tree) {
			return true
		}
	}
	base := path.Base(p)
	if secretNames[base] || strings.HasPrefix(base, "id_") && !strings.HasSuffix(base, ".pub") || strings.HasPrefix(base, "ssh_host_") && strings.HasSuffix(base, "_key") {
		return true
	}
	for _, tail := range secretTails {
		if strings.HasSuffix(base, tail) {
			return true
		}
	}
	dir := path.Base(path.Dir(p))
	return dir == ".aws" || dir == ".kube" && base == "config" || dir == ".docker" && base == "config.json" || dir == ".gnupg"
}

var (
	privateKeyBlock       = regexp.MustCompile(`(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(-----END [A-Z ]*PRIVATE KEY-----|\z)`)
	secretAssign          = regexp.MustCompile(`(?i)([\w.-]*(?:pass(?:word|wd|phrase)?|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credential)[\w.-]*["']?[ \t]*[:=][ \t]*)("[^"\n]*"|'[^'\n]*'|[^\s"',;]+)`)
	authorization         = regexp.MustCompile(`(?i)(authorization["']?[ \t]*[:=][ \t]*)[^\n"']+`)
	bearerHeader          = regexp.MustCompile(`(?i)\b((?:bearer|basic)[ \t]+)[A-Za-z0-9._~+/=-]{12,}`)
	flagSecret            = regexp.MustCompile(`(?i)(--?(?:pass(?:word|wd)?|pwd|token|secret|api-?key)[ \t]+)[^\s"'-][^\s"']*`)
	urlPassword           = regexp.MustCompile(`(://[^/\s:@]+:)[^@\s/]+@`)
	knownTokens           = regexp.MustCompile(`\b(?:sk-|ghp_|gho_|github_pat_|glpat-|xox[baprs]-|AKIA)[A-Za-z0-9_-]{12,}|\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`)
	envAssignment         = regexp.MustCompile(`^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=`)
	databaseSecretCommand = regexp.MustCompile(`(?im)^.*\b(?:mysql|mariadb|mysqldump|mariadb-dump)\b[^\n]*(?:[ \t]-p[^ \t\n]|--password\b)[^\n]*$`)
	appKeyAssignment      = regexp.MustCompile(`(?im)^([ \t]*(?:export[ \t]+)?APP_KEY[ \t]*=)[^\n]*$`)
)

const masked = "[已隐藏]"

// maskSecrets hides credentials inside text that is otherwise worth reading.
// It errs towards hiding: a masked value costs the analysis little, a leaked
// one cannot be taken back.
func maskSecrets(s string) string {
	s = databaseSecretCommand.ReplaceAllString(s, "[数据库命令含凭据，整行已隐藏]")
	s = appKeyAssignment.ReplaceAllString(s, "${1}"+masked)
	s = privateKeyBlock.ReplaceAllString(s, "[私钥内容已隐藏]")
	s = secretAssign.ReplaceAllStringFunc(s, func(m string) string {
		parts := secretAssign.FindStringSubmatch(m)
		// "password == x" and "token=$(...)" are code, not a stored secret.
		if strings.HasPrefix(parts[2], "=") || strings.HasPrefix(parts[2], "$") || parts[2] == `""` || parts[2] == `''` {
			return m
		}
		return parts[1] + masked
	})
	s = authorization.ReplaceAllString(s, "${1}"+masked)
	s = bearerHeader.ReplaceAllString(s, "${1}"+masked)
	s = flagSecret.ReplaceAllString(s, "${1}"+masked)
	s = urlPassword.ReplaceAllString(s, "${1}"+masked+"@")
	return knownTokens.ReplaceAllString(s, masked)
}

// Path-specific suppression happens before line clipping and search output.
// Multiline .env values and arbitrary shell history cannot be safely recovered
// by a list of known secret names; keep keys only, never their value/tail lines.
func maskFileSecrets(p, text string) string {
	base := strings.ToLower(path.Base(p))
	env := base == ".env" || strings.HasPrefix(base, ".env.") || strings.HasSuffix(base, ".env") || base == ".envrc"
	history := base == ".history" || strings.HasSuffix(base, "_history") || base == "fish_history"
	if !env && !history {
		return maskSecrets(text)
	}
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		if strings.TrimSpace(line) == "" {
			continue
		}
		if env {
			if m := envAssignment.FindStringSubmatch(line); m != nil {
				lines[i] = m[1] + "=" + masked
				continue
			}
		}
		lines[i] = masked
	}
	return strings.Join(lines, "\n")
}

// outbound prepares host text for the model: secrets masked first, then
// addresses and login names replaced by the conversation's code names.
func outbound(s string, z *aliaser) string { return z.text(maskSecrets(s)) }

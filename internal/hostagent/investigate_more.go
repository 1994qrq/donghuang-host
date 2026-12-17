package hostagent

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"os"
	"path"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"

	"donghuang/internal/inventory"
)

// Lookups for going over a whole server rather than answering one alert:
// finding files by name, searching inside them, and seeing this host's own
// services the way a client does. A model given only "read this path" can
// confirm what someone already suspected; to find what nobody listed in
// advance it has to be able to search and to try.
//
// They keep to the rule of investigate.go. Nothing is written and no command
// line is run. The requests go to this host's own listening ports and nowhere
// else, they are GET or HEAD without credentials (what any visitor may send),
// and a port is only ever sent the fixed greetings of posture_basics.go: a
// model that has read something hostile cannot be talked into sending a
// database a command of its own.

const (
	lookTime         = 4 * time.Second
	maxFindVisited   = 150000
	maxFindResults   = 120
	maxSearchFiles   = 1500
	maxSearchMatches = 60
	maxSearchFile    = 1 << 20
	maxHTTPRepeat    = 30
	maxHTTPBody      = 6 << 10
	// The assistant's requests to local websites, across all conversations.
	maxHTTPPerWindow = 300
	httpWindow       = 10 * time.Minute
)

// Trees a walk never descends into: the kernel's, and runtime state.
func skipTree(p string) bool {
	for _, tree := range []string{"/proc", "/sys", "/dev", "/run", "/snap"} {
		if p == tree || strings.HasPrefix(p, tree+"/") {
			return true
		}
	}
	return false
}

type walked struct {
	path string
	info os.FileInfo
}

// walkHost visits a directory tree below the host root, breadth first, and
// stops at the depth, entry and time limits. visit returns false to stop.
func walkHost(fs *os.Root, top string, depth int, visit func(walked) bool) (visited int, cut bool) {
	deadline := time.Now().Add(lookTime)
	type level struct {
		path  string
		depth int
	}
	queue := []level{{top, 0}}
	for len(queue) > 0 {
		dir := queue[0]
		queue = queue[1:]
		f, err := fs.Open(hostRel(dir.path))
		if err != nil {
			continue
		}
		entries, _ := f.ReadDir(4000)
		f.Close()
		sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
		for _, entry := range entries {
			if visited++; visited > maxFindVisited || time.Now().After(deadline) {
				return visited, true
			}
			full := path.Join(dir.path, entry.Name())
			info, err := entry.Info()
			if err != nil {
				continue
			}
			if !visit(walked{full, info}) {
				return visited, true
			}
			if info.IsDir() && dir.depth+1 < depth && !skipTree(full) {
				queue = append(queue, level{full, dir.depth + 1})
			}
		}
	}
	return visited, false
}

func walkDepth(asked int) int {
	if asked <= 0 {
		return 4
	}
	return min(asked, 8)
}

func (a *Agent) checkFindFiles(root, p, pattern string, depth int, z *aliaser) (map[string]any, string, error) {
	fs, err := os.OpenRoot(root)
	if err != nil {
		return nil, "", chatError("读不到服务器上的文件")
	}
	defer fs.Close()
	if p, err = followed(fs, p, true); err != nil {
		return nil, "", err
	}
	if pattern = strings.ToLower(strings.TrimSpace(pattern)); pattern == "" {
		pattern = "*"
	}
	if _, err := path.Match(pattern, "x"); err != nil || len(pattern) > 120 {
		return nil, "", chatError("文件名模式无效，请用 *.map 这样的写法")
	}
	if info, err := fs.Stat(hostRel(p)); missing(err) {
		return map[string]any{"exists": false}, "目录不存在", nil
	} else if err != nil || !info.IsDir() {
		return nil, "", chatError("需要一个目录")
	}
	matches := []map[string]any{}
	visited, cut := walkHost(fs, p, walkDepth(depth), func(w walked) bool {
		if ok, _ := path.Match(pattern, strings.ToLower(path.Base(w.path))); ok {
			matches = append(matches, map[string]any{"path": outbound(w.path, z), "type": fileKind(w.info.Mode()), "size_bytes": w.info.Size(), "modified": stamp(w.info.ModTime())})
		}
		return len(matches) < maxFindResults
	})
	result := map[string]any{"exists": true, "matches": matches, "entries_looked_at": visited}
	summary := "找到 " + itoa(len(matches)) + " 个"
	if cut {
		result["note"] = "没有看完：达到了数量、深度或时间上限。可以缩小目录或模式再查"
		summary += "（没有看完）"
	}
	return result, summary, nil
}

func (a *Agent) checkSearchText(root, p, pattern string, depth int, z *aliaser) (map[string]any, string, error) {
	fs, err := os.OpenRoot(root)
	if err != nil {
		return nil, "", chatError("读不到服务器上的文件")
	}
	defer fs.Close()
	if p, err = followed(fs, p, true); err != nil {
		return nil, "", err
	}
	if pattern = strings.TrimSpace(pattern); len(pattern) < 2 || len(pattern) > 200 {
		return nil, "", chatError("需要 2 到 200 个字符的搜索内容")
	}
	re, err := regexp.Compile("(?i)" + pattern)
	if err != nil {
		re = regexp.MustCompile("(?i)" + regexp.QuoteMeta(pattern))
	}
	top, err := fs.Stat(hostRel(p))
	if missing(err) {
		return map[string]any{"exists": false}, "文件或目录不存在", nil
	}
	if err != nil {
		return nil, "", chatError("读不到这个位置")
	}
	matches, files, hits := []map[string]any{}, 0, 0
	search := func(w walked) bool {
		if !w.info.Mode().IsRegular() || w.info.Size() == 0 || w.info.Size() > maxSearchFile || secretPath(w.path) {
			return true
		}
		if files++; files > maxSearchFiles {
			return false
		}
		head, err := sensorHead(fs, w.path, maxSearchFile)
		if err != nil {
			return true
		}
		if _, binary := binaryFormat(head); binary {
			return true
		}
		found := 0
		for n, line := range strings.Split(string(head), "\n") {
			if !re.MatchString(line) {
				continue
			}
			if found == 0 {
				hits++
			}
			if found++; found > 8 {
				break
			}
			matches = append(matches, map[string]any{"file": outbound(w.path, z), "line": n + 1, "text": outbound(clipRunes(maskFileSecrets(w.path, strings.ToValidUTF8(line, "")), 300), z)})
			if len(matches) >= maxSearchMatches {
				return false
			}
		}
		return true
	}
	cut := false
	if top.IsDir() {
		_, cut = walkHost(fs, p, walkDepth(depth), search)
	} else {
		search(walked{p, top})
	}
	result := map[string]any{"exists": true, "matches": matches, "files_with_matches": hits, "files_searched": min(files, maxSearchFiles)}
	summary := itoa(hits) + " 个文件里找到 " + itoa(len(matches)) + " 处"
	if cut {
		result["note"] = "没有搜完：达到了数量、深度或时间上限。可以缩小目录再查"
		summary += "（没有搜完）"
	}
	return result, summary, nil
}

// ownListener finds the local TCP listener on a port and where to reach it
// from this host.
func (a *Agent) ownListener(port int) (inventory.Asset, string, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	var found *inventory.Asset
	for i, asset := range a.inventory.Assets {
		// A port can be open on loopback and on a public address at once; the
		// one outsiders reach is the one that matters.
		if asset.Protocol == "tcp" && int(asset.Port) == port && port > 0 && (found == nil || found.BindScope == "loopback" && asset.BindScope != "loopback") {
			found = &a.inventory.Assets[i]
		}
	}
	if found == nil {
		return inventory.Asset{}, "", false
	}
	return *found, localAddress(found.Address), true
}

// assistantAsked remembers when the assistant sent requests to which of this
// host's ports. A request that proves a hole is real can make the web
// service start a shell; that record is then the product's own doing and
// must not read as an intruder's.
var assistantAsked struct {
	sync.Mutex
	spans []askedSpan
}

type askedSpan struct {
	port     int
	from, to time.Time
}

func noteAssistantRequest(port int, from, to time.Time) {
	assistantAsked.Lock()
	defer assistantAsked.Unlock()
	if assistantAsked.spans = append(assistantAsked.spans, askedSpan{port, from, to}); len(assistantAsked.spans) > 256 {
		assistantAsked.spans = assistantAsked.spans[len(assistantAsked.spans)-256:]
	}
}

// assistantCaused reports whether the assistant was asking one of these
// ports at that moment. The window is the request itself and a breath on
// either side, so that an intruder cannot hide behind a check made minutes
// earlier.
func assistantCaused(ports []int, at time.Time) bool {
	assistantAsked.Lock()
	defer assistantAsked.Unlock()
	for _, span := range assistantAsked.spans {
		for _, port := range ports {
			if port == span.port && !at.Before(span.from.Add(-time.Second)) && !at.After(span.to.Add(2*time.Second)) {
				return true
			}
		}
	}
	return false
}

const notOwnPort = chatError("这个端口上没有这台服务器自己的监听服务；这个工具只访问本机的端口，先用 listeners 看有哪些")

// The assistant may ask what any visitor could ask and nothing more. A
// service that listens on loopback alone is out of every visitor's reach;
// asking it on the assistant's say-so would make the assistant the way in
// for whoever managed to put words in front of it.
const loopbackOnly = chatError("这个端口只对本机开放，外面的访客连不上它，所以这个工具不替你请求它。可以用 port_probe 看它是什么、读它的配置和代码；如果它是经由前面的网站对外提供的，就从那个网站的端口请求")

var lookedHTTP struct {
	sync.Mutex
	since time.Time
	used  int
}

// spendHTTP takes n requests from the assistant's allowance.
func spendHTTP(n int, now time.Time) bool {
	lookedHTTP.Lock()
	defer lookedHTTP.Unlock()
	if now.Sub(lookedHTTP.since) > httpWindow {
		lookedHTTP.since, lookedHTTP.used = now, 0
	}
	if lookedHTTP.used+n > maxHTTPPerWindow {
		return false
	}
	lookedHTTP.used += n
	return true
}

var (
	httpHost     = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,120})(:[0-9]{1,5})?$`)
	shownHeaders = []string{"Server", "Content-Type", "Content-Length", "Location", "Www-Authenticate", "X-Powered-By", "Access-Control-Allow-Origin", "Strict-Transport-Security", "Content-Security-Policy", "X-Frame-Options", "X-Content-Type-Options", "Retry-After", "X-Ratelimit-Limit", "X-Ratelimit-Remaining", "Cache-Control", "Via"}
)

// checkHTTP sends this host's own web service the request an anonymous
// visitor could send, once or a few times in a row, and reports the answer.
func (a *Agent) checkHTTP(parent context.Context, r checkRequest, z *aliaser) (map[string]any, string, error) {
	asset, address, ok := a.ownListener(r.Port)
	if !ok {
		return nil, "", notOwnPort
	}
	if id := asset.Listener(); id.Program == "frps" || id.Program == "frpc" {
		return nil, "", chatError("该端口由 frp 持有，主动请求可能穿过隧道抵达其他主机；使用 listeners 查看本机进程、配置和被动协议证据")
	}
	if asset.BindScope == "loopback" {
		return nil, "", loopbackOnly
	}
	target := r.Path
	if target == "" {
		target = "/"
	}
	if !strings.HasPrefix(target, "/") || len(target) > 600 || strings.IndexFunc(target, func(c rune) bool { return unicode.IsSpace(c) || unicode.IsControl(c) }) >= 0 {
		return nil, "", chatError("path 需要以 / 开头，不能有空格")
	}
	if r.Host != "" && !httpHost.MatchString(r.Host) {
		return nil, "", chatError("host 需要是一个站点名")
	}
	method := strings.ToUpper(r.Method)
	if method == "" {
		method = http.MethodGet
	}
	count := max(r.Count, 1)
	scheme, err := approvedHTTPScheme(address, r.Port, r.Host, method, target, count)
	if err != nil {
		return nil, "", err
	}
	now := time.Now()
	if !spendHTTP(count, now) {
		return nil, "", chatError("这段时间向本机网站发的请求已经够多了，请根据已有结果判断")
	}
	plain, _, _ := strings.Cut(target, "?")
	noteOwnPath(plain, now)
	defer func() { noteAssistantRequest(r.Port, now, time.Now()) }()
	client := probeClient()
	ctx, cancel := context.WithTimeout(parent, 20*time.Second)
	defer cancel()
	send := func(scheme string) (*http.Response, []byte, error) {
		request, err := http.NewRequestWithContext(ctx, method, scheme+"://"+net.JoinHostPort(address, itoa(r.Port))+target, nil)
		if err != nil {
			return nil, nil, err
		}
		request.Header.Set("User-Agent", "Donghuang-Assistant/1 (local read-only check)")
		if r.Host != "" {
			request.Host = r.Host
		}
		response, err := client.Do(request)
		if err != nil {
			return nil, nil, err
		}
		body, _ := io.ReadAll(io.LimitReader(response.Body, maxHTTPBody+1))
		response.Body.Close()
		return response, body, nil
	}
	response, body, err := send(scheme)
	if err != nil {
		return nil, "", chatError("登记的 HTTP 核查目标没有回应，未尝试其他协议")
	}
	headers := map[string]string{}
	for _, name := range shownHeaders {
		if value := response.Header.Get(name); value != "" {
			headers[strings.ToLower(name)] = outbound(clipRunes(value, 300), z)
		}
	}
	cookies := []string{}
	for _, c := range response.Cookies() {
		// The name and its protections matter; the value is a session secret.
		flags := c.Name
		if c.HttpOnly {
			flags += "; HttpOnly"
		}
		if c.Secure {
			flags += "; Secure"
		}
		if c.SameSite != 0 && c.SameSite != http.SameSiteDefaultMode {
			flags += "; SameSite"
		}
		cookies = append(cookies, flags)
	}
	result := map[string]any{"url": scheme + "://本机:" + itoa(r.Port) + outbound(plain, z), "method": method, "status": response.StatusCode, "headers": headers}
	if len(cookies) > 0 {
		result["sets_cookies"] = cookies
	}
	cut := len(body) > maxHTTPBody
	if cut {
		body = body[:maxHTTPBody]
	}
	if format, binary := binaryFormat(body); binary {
		result["body_binary"] = format
	} else if len(body) > 0 {
		result["body"] = outbound(strings.ToValidUTF8(string(body), ""), z)
		if cut {
			result["body_note"] = "只取了开头 6 KiB"
		}
	}
	summary := "返回 " + itoa(response.StatusCode)
	if count > 1 {
		statuses, started := map[string]int{itoa(response.StatusCode): 1}, time.Now()
		for i := 1; i < count; i++ {
			again, _, err := send(scheme)
			if err != nil {
				statuses["没有回应"]++
				continue
			}
			statuses[itoa(again.StatusCode)]++
		}
		result["repeated"], result["statuses"], result["seconds"] = count, statuses, time.Since(started).Round(10*time.Millisecond).Seconds()
		parts := []string{}
		for status, n := range statuses {
			parts = append(parts, status+" ×"+itoa(n))
		}
		sort.Strings(parts)
		summary = "连续 " + itoa(count) + " 次：" + strings.Join(parts, "、")
	}
	return result, summary, nil
}

func printable(b []byte) string {
	return strings.TrimSpace(strings.Map(func(c rune) rune {
		if c == unicode.ReplacementChar || unicode.IsControl(c) && c != '\n' {
			return '.'
		}
		return c
	}, strings.ToValidUTF8(string(b), ".")))
}

// checkPort looks at one of this host's listening ports from the client
// side: what it says first, whether it speaks TLS or HTTP, and, for the data
// stores the posture checks know, whether it lets a client in without a
// password.
func (a *Agent) checkPort(port int, z *aliaser) (map[string]any, string, error) {
	asset, address, ok := a.ownListener(port)
	if !ok {
		return nil, "", notOwnPort
	}
	where := net.JoinHostPort(address, itoa(port))
	result := map[string]any{"handle": listenerHandle(asset.ID), "port": port, "protocol": asset.Protocol, "namespace": asset.Namespace, "bind_scope": asset.BindScope}
	result["listener_identity"] = asset.Listener()
	nativeFacts(result, &checkExecutionFacts{Ports: []uint16{uint16(port)}, AssetIDs: []string{asset.ID}})
	if id := asset.Listener(); id.Program == "frps" || id.Program == "frpc" {
		// Reuse the collector's bounded, unauthenticated handshake. Do not
		// run database/HTTP posture probes against an unknown forwarded target.
		if id.ApplicationBasis == "local_protocol_handshake" {
			result["scope"] = "本机 FRP 入口转发的应用协议；核验时间见 listener_identity，不证明来访者认证成功或失败"
			return result, "FRP 入口已观测到 " + id.Application + " 协议响应", nil
		}
		return result, "已读取本机 frp 监听归属及协议证据", nil
	}
	if len(asset.Processes) > 0 {
		p := asset.Processes[0]
		result["program"] = outbound(strings.TrimSuffix(p.Executable, " (deleted)"), z)
		if p.UID != "" {
			result["runs_as"] = a.accountOf(p.UID, z)
		}
		if p.Unit != "" {
			result["service_unit"] = p.Unit
		}
		// What the program was started with and which package shipped it are
		// how one tells an Oracle listener from a test server without a table
		// of every product's port.
		a.mu.Lock()
		root := a.sensorRoot
		a.mu.Unlock()
		if root != "" {
			if line := commandLine(root, p.PID, z); line != "" {
				result["command_line"] = line
			}
			if pkg, known := dpkgOwner(root, strings.TrimSuffix(p.Executable, " (deleted)")); known {
				if pkg == "" {
					pkg = "不属于任何已安装的软件包"
				}
				result["program_from_package"] = pkg
			}
		}
	}
	said := []string{}
	if conn, err := net.DialTimeout("tcp", where, probeTimeout); err == nil {
		_ = conn.SetReadDeadline(time.Now().Add(700 * time.Millisecond))
		greeting := make([]byte, 512)
		n, _ := conn.Read(greeting)
		conn.Close()
		if n > 0 {
			result["greeting"] = outbound(clipRunes(printable(greeting[:n]), 300), z)
			said = append(said, "有问候语")
		}
	} else {
		return nil, "", chatError("连不上这个端口")
	}
	dialer := &net.Dialer{Timeout: 1200 * time.Millisecond}
	if conn, err := tls.DialWithDialer(dialer, "tcp", where, &tls.Config{InsecureSkipVerify: true}); err == nil {
		state := conn.ConnectionState()
		conn.Close()
		secure := map[string]any{"version": tls.VersionName(state.Version)}
		if len(state.PeerCertificates) > 0 {
			cert := state.PeerCertificates[0]
			names := cert.DNSNames
			if len(names) > 6 {
				names = names[:6]
			}
			secure["subject"], secure["issuer"], secure["names"] = cert.Subject.CommonName, cert.Issuer.CommonName, names
			secure["expires"], secure["days_left"] = stamp(cert.NotAfter), int(time.Until(cert.NotAfter).Hours()/24)
			secure["self_signed"] = cert.Subject.String() == cert.Issuer.String()
		}
		result["tls"] = secure
		said = append(said, "TLS")
	}
	if _, greeted := result["greeting"]; !greeted {
		request, _ := http.NewRequest(http.MethodHead, "http://"+where+"/", nil)
		if response, err := probeClient().Do(request); err == nil {
			response.Body.Close()
			result["http"] = map[string]any{"status": response.StatusCode, "server": response.Header.Get("Server")}
			said = append(said, "HTTP "+itoa(response.StatusCode))
		}
	}
	if kind, _ := dataStoreOf(asset); kind != "" {
		result["data_store"] = dataStores[kind].name
		if _, askable := storeRefresh[kind]; askable {
			switch probeStore(kind, address, uint16(port)) {
			case "open":
				result["lets_clients_in_without_a_password"] = true
				said = append(said, "不用密码就能进")
			case "auth":
				result["lets_clients_in_without_a_password"] = false
				said = append(said, "要密码")
			default:
				result["lets_clients_in_without_a_password"] = "无法判断"
			}
		}
	}
	if len(said) == 0 {
		return result, "连得上，没有主动回应", nil
	}
	return result, strings.Join(said, "，"), nil
}

// checkFirewall shows the packet filter rules the kernel holds.
func (a *Agent) checkFirewall(z *aliaser) (map[string]any, string, error) {
	return a.checkFirewallContext(context.Background(), z)
}

func (a *Agent) checkFirewallContext(ctx context.Context, z *aliaser) (map[string]any, string, error) {
	a.mu.Lock()
	firewall := a.firewall
	a.mu.Unlock()
	if firewall == nil || firewall.Runner == nil {
		return nil, "", chatError("这个环境读不到防火墙规则")
	}
	if err := ctx.Err(); err != nil {
		return nil, "", err
	}
	out, err := firewall.Runner.Run(ctx, []string{"list", "ruleset"}, "")
	result := map[string]any{"scope": "nft_ruleset", "coverage": "complete", "note": "仅观察本机 nftables（含 iptables-nft）规则。无法据此排除 iptables-legacy、云安全组、上游防火墙等限制，也不证明公网可达。"}
	if err != nil {
		if ctx.Err() != nil {
			return nil, "", ctx.Err()
		}
		result["ruleset_error"] = outbound(clipRunes(err.Error(), 500), z)
		// Some nft builds cannot decode ipset compatibility rules under the
		// agent's existing capabilities. Read only our table; never escalate.
		out, err = firewall.Runner.Run(ctx, []string{"list", "table", "inet", nftTable}, "")
		if err != nil {
			return nil, "", chatError("完整规则集读取失败，东皇钟规则表也不可读：" + outbound(clipRunes(err.Error(), 500), z))
		}
		if !ownsTextTable(string(out)) {
			return nil, "", chatError("完整规则集读取失败，同名规则表的东皇钟归属无法确认")
		}
		result["scope"], result["coverage"] = "owned_table", "partial"
		result["note"] = "完整 nft 规则集不可读；以下仅为经归属核验的东皇钟表。其他本机规则、iptables-legacy、云安全组与上游规则未核验，不能据此声称没有防火墙或端口已安全。"
	}
	text := strings.ToValidUTF8(string(out), "")
	lines := strings.Count(text, "\n")
	if len(text) > 12<<10 {
		text = text[:12<<10]
		result["cut"] = "规则很长，只给了前 12 KiB"
		result["coverage"] = "partial"
		result["truncated"] = true
	}
	result["ruleset"] = z.text(text)
	if strings.TrimSpace(text) == "" {
		return result, "未发现 nftables 规则；其他防火墙未核验", nil
	}
	if result["coverage"] == "partial" {
		return result, "已读取部分防火墙证据，其他规则未完整核验", nil
	}
	return result, itoa(lines) + " 行规则", nil
}

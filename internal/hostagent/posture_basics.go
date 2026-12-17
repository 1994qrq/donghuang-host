package hostagent

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// 基础项. What an automated attack tries first is not a software flaw: an
// account or a database that asks for no password, a file share open to
// anyone, a backup or a source tree left where the web server hands it out.
// No patch closes these. They are found by trying, which is what an attack
// program does all day and what these checks do from the inside.
//
// The checks that try something do it against this host only and read-only:
// one unauthenticated greeting to a local database port, a handful of GET
// requests to the local web server. What comes back is judged and dropped.

// ── facts ───────────────────────────────────────────────────

// storeAuth is the answer one local data store gave when asked without a
// password.
type storeAuth struct {
	kind      string
	port      uint16
	scope     string
	asset     string
	published bool
	// state is "open", "auth" or "unknown".
	state string
	// proc identifies the process that answered, so a restart asks again.
	proc string
	at   time.Time
}

// webExposure is something a local web server handed out that it should not.
type webExposure struct {
	port  uint16
	asset string
	what  string
	// item names the request for the owner: host and path.
	item string
}

// openShare is a file share or management interface that asks for nothing.
type openShare struct {
	key, service, title, evidence string
	writable                      bool
	// port must be listening for the finding to count.
	port uint16
}

// ── accounts without a password ─────────────────────────────

// readEmptyPasswords lists the accounts that may log in and whose password
// field is empty. Only the fact is kept; no hash leaves this function.
func readEmptyPasswords(root string, facts *postureFacts) {
	shadow, err := sensorRead(root, "/etc/shadow", 1<<20)
	if err != nil {
		facts.shadow = "unreadable"
		if os.IsNotExist(err) {
			facts.shadow = "absent"
		}
		return
	}
	facts.shadow = "read"
	shells := map[string]string{}
	if passwd, err := sensorRead(root, "/etc/passwd", 1<<20); err == nil {
		for _, line := range strings.Split(string(passwd), "\n") {
			if f := strings.Split(line, ":"); len(f) >= 7 {
				shells[f[0]] = strings.TrimSpace(f[6])
			}
		}
	}
	for _, line := range strings.Split(string(shadow), "\n") {
		f := strings.Split(line, ":")
		if len(f) < 2 || f[0] == "" || f[1] != "" || len(f[0]) > 64 {
			continue
		}
		shell := path.Base(shells[f[0]])
		if shell == "nologin" || shell == "false" || shell == "sync" || shell == "halt" || shell == "shutdown" {
			continue
		}
		if len(facts.emptyPasswords) < 8 {
			facts.emptyPasswords = append(facts.emptyPasswords, f[0])
		}
	}
	sort.Strings(facts.emptyPasswords)
}

func (a *Agent) emptyPasswordLocked() PostureCheck {
	check := PostureCheck{ID: "empty_password", State: "unknown", Title: "每个账号都要密码才能登录", Detail: "还没有读到账号信息", Findings: []PostureFinding{}}
	facts := a.posture
	switch facts.shadow {
	case "read":
	case "unreadable":
		check.Detail = "读不到 /etc/shadow，无法判断"
		return check
	default:
		return check
	}
	remote := facts.sshdValue["permitemptypasswords"] == "yes"
	if len(facts.emptyPasswords) == 0 {
		check.State, check.Detail = "pass", "没有发现空密码的账号"
		return check
	}
	root := stringIn(facts.emptyPasswords, "root")
	f := PostureFinding{Key: "empty_password", Check: check.ID, Severity: "medium", Title: itoa(len(facts.emptyPasswords)) + " 个账号没有设置密码",
		Evidence: "/etc/shadow 里有 " + itoa(len(facts.emptyPasswords)) + " 个可以登录的账号，密码一栏是空的", Items: append([]string{}, facts.emptyPasswords...),
		Explain: "密码一栏是空的，意思是不用输密码就能成为这个账号。服务器上任何一个程序（包括被人利用了漏洞的网站）都可以直接切换过去；攻击程序进来后第一件事就是找这样的账号。"}
	if remote {
		f.Severity = "high"
		f.Evidence += "；" + facts.sshdSource["permitemptypasswords"] + " 里还写着 PermitEmptyPasswords yes"
		f.Explain += "这台服务器的 SSH 还允许空密码登录：知道账号名的人从外面就能直接登录进来。"
	} else if root {
		f.Severity = "high"
		f.Explain += "其中有 root，它是权限最高的账号。"
	}
	f.Steps = []string{"对每个还要用的账号运行第一条命令，按提示输入两次新密码（把「账号名」换成下面列出的名字）。", "不再需要登录的账号用第二条命令锁住。", "点「重新检查」。"}
	f.Commands = []string{"sudo passwd 账号名", "sudo passwd -l 账号名"}
	if remote {
		f.Steps = append([]string{"先关掉 SSH 的空密码登录：把配置里的 PermitEmptyPasswords yes 改成 no，然后重新加载 SSH。"}, f.Steps...)
	}
	check.Findings = append(check.Findings, f)
	check.State, check.Detail = "fail", "有账号不用密码就能登录"
	return check
}

// ── data stores that ask for no password ────────────────────

const (
	probeTimeout   = 2 * time.Second
	maxStoreProbes = 8
	webRefresh     = 6 * time.Hour
	maxWebTargets  = 4
	maxWebHosts    = 3
)

// How long an answer stands. Asking Redis, MongoDB or Elasticsearch leaves
// nothing behind worth mentioning. Asking MySQL or PostgreSQL is a login
// attempt, so those are asked once per start of the database and whenever
// the owner asks for a fresh check.
var storeRefresh = map[string]time.Duration{"redis": 30 * time.Minute, "mongodb": 30 * time.Minute, "elasticsearch": 30 * time.Minute, "mysql": 0, "mariadb": 0, "postgresql": 0}

func localAddress(address string) string {
	switch address {
	case "0.0.0.0":
		return "127.0.0.1"
	case "::":
		return "::1"
	}
	return address
}

var scopeWidth = map[string]int{"loopback": 0, "specific_address": 1, "all_interfaces": 2}

type storeTarget struct {
	storeAuth
	address string
}

// storeTargetsLocked lists the local data stores that can be asked, one per
// kind and port, remembering the widest scope it listens on.
func (a *Agent) storeTargetsLocked() []storeTarget {
	byKey := map[string]*storeTarget{}
	order := []string{}
	for _, asset := range a.inventory.Assets {
		kind, published := dataStoreOf(asset)
		if _, askable := storeRefresh[kind]; !askable || asset.Protocol != "tcp" || asset.Port == 0 {
			continue
		}
		key := kind + ":" + itoa(int(asset.Port))
		proc := ""
		if len(asset.Processes) > 0 {
			proc = itoa(asset.Processes[0].PID) + ":" + asset.Processes[0].StartTicks
		}
		t, known := byKey[key]
		if !known {
			if len(order) >= maxStoreProbes {
				continue
			}
			t = &storeTarget{storeAuth: storeAuth{kind: kind, port: asset.Port, scope: asset.BindScope, asset: asset.ID, published: published, proc: proc}, address: localAddress(asset.Address)}
			byKey[key] = t
			order = append(order, key)
			continue
		}
		if scopeWidth[asset.BindScope] > scopeWidth[t.scope] {
			t.scope, t.asset = asset.BindScope, asset.ID
		}
	}
	out := make([]storeTarget, 0, len(order))
	for _, key := range order {
		out = append(out, *byKey[key])
	}
	return out
}

// probeStore asks a data store for something without offering a password.
func probeStore(kind, address string, port uint16) string {
	if kind == "elasticsearch" {
		return probeElastic(address, port)
	}
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(address, itoa(int(port))), probeTimeout)
	if err != nil {
		return "unknown"
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(probeTimeout))
	switch kind {
	case "redis":
		return probeRedis(conn)
	case "mysql", "mariadb":
		return probeMySQL(conn)
	case "postgresql":
		return probePostgres(conn)
	case "mongodb":
		return probeMongo(conn)
	}
	return "unknown"
}

func probeRedis(conn net.Conn) string {
	if _, err := conn.Write([]byte("PING\r\n")); err != nil {
		return "unknown"
	}
	b := make([]byte, 256)
	n, _ := conn.Read(b)
	switch reply := string(b[:n]); {
	case strings.HasPrefix(reply, "+PONG"):
		return "open"
	case strings.HasPrefix(reply, "-"):
		return "auth"
	}
	return "unknown"
}

func mysqlPacket(conn net.Conn) ([]byte, byte, error) {
	head := make([]byte, 4)
	if _, err := io.ReadFull(conn, head); err != nil {
		return nil, 0, err
	}
	n := int(head[0]) | int(head[1])<<8 | int(head[2])<<16
	if n == 0 || n > 4096 {
		return nil, 0, errors.New("unexpected packet")
	}
	body := make([]byte, n)
	_, err := io.ReadFull(conn, body)
	return body, head[3], err
}

var mysqlPlugin = regexp.MustCompile(`^[a-z0-9_]{4,40}$`)

// probeMySQL logs in as root with an empty password, the default of old
// installations. An empty password is empty under every authentication
// method, so nothing has to be computed.
func probeMySQL(conn net.Conn) string {
	greeting, _, err := mysqlPacket(conn)
	if err != nil {
		return "unknown"
	}
	if greeting[0] == 0xff {
		return "auth" // this address may not even connect
	}
	if greeting[0] != 10 {
		return "unknown"
	}
	plugin := "mysql_native_password"
	trimmed := bytes.TrimRight(greeting, "\x00")
	if i := bytes.LastIndexByte(trimmed, 0); i >= 0 && mysqlPlugin.Match(trimmed[i+1:]) {
		plugin = string(trimmed[i+1:])
	}
	// CLIENT_LONG_PASSWORD | CLIENT_PROTOCOL_41 | CLIENT_SECURE_CONNECTION |
	// CLIENT_PLUGIN_AUTH, a 16 MiB packet limit and utf8mb4.
	login := append([]byte{0x01, 0x82, 0x08, 0x00, 0, 0, 0, 1, 45}, make([]byte, 23)...)
	login = append(login, "root\x00"...)
	login = append(login, 0)
	login = append(login, plugin+"\x00"...)
	send := func(seq byte, body []byte) error {
		_, err := conn.Write(append([]byte{byte(len(body)), byte(len(body) >> 8), byte(len(body) >> 16), seq}, body...))
		return err
	}
	if send(1, login) != nil {
		return "unknown"
	}
	for step := 0; step < 3; step++ {
		reply, seq, err := mysqlPacket(conn)
		if err != nil {
			return "unknown"
		}
		switch reply[0] {
		case 0x00:
			_ = send(0, []byte{1}) // COM_QUIT
			return "open"
		case 0xff:
			return "auth"
		case 0xfe:
			// Asked to switch method: the answer is still the empty password.
			if send(seq+1, nil) != nil {
				return "unknown"
			}
		case 0x01:
			if len(reply) > 1 && reply[1] == 0x03 {
				continue // accepted from cache; the OK follows
			}
			return "auth"
		default:
			return "unknown"
		}
	}
	return "unknown"
}

// probePostgres starts a session as postgres and looks at what the server
// asks for: nothing (trust), or a password of some kind.
func probePostgres(conn net.Conn) string {
	body := append([]byte{0, 3, 0, 0}, "user\x00postgres\x00database\x00postgres\x00\x00"...)
	message := binary.BigEndian.AppendUint32(nil, uint32(len(body)+4))
	if _, err := conn.Write(append(message, body...)); err != nil {
		return "unknown"
	}
	reply := make([]byte, 9)
	if _, err := io.ReadFull(conn, reply[:1]); err != nil {
		return "unknown"
	}
	switch reply[0] {
	case 'E':
		return "auth"
	case 'R':
		if _, err := io.ReadFull(conn, reply[1:]); err != nil {
			return "unknown"
		}
		if binary.BigEndian.Uint32(reply[5:]) == 0 {
			_, _ = conn.Write([]byte{'X', 0, 0, 0, 4})
			return "open"
		}
		return "auth"
	}
	return "unknown"
}

func bsonElement(kind byte, name string, value []byte) []byte {
	return append(append([]byte{kind}, name+"\x00"...), value...)
}

// probeMongo asks for the list of databases, which an instance with
// authorization on refuses.
func probeMongo(conn net.Conn) string {
	elements := bytes.Join([][]byte{
		bsonElement(0x10, "listDatabases", []byte{1, 0, 0, 0}),
		bsonElement(0x08, "nameOnly", []byte{1}),
		bsonElement(0x02, "$db", append(binary.LittleEndian.AppendUint32(nil, 6), "admin\x00"...)),
	}, nil)
	doc := append(binary.LittleEndian.AppendUint32(nil, uint32(len(elements)+5)), elements...)
	doc = append(doc, 0)
	message := binary.LittleEndian.AppendUint32(nil, uint32(16+4+1+len(doc)))
	for _, v := range []uint32{1, 0, 2013, 0} { // request id, response to, OP_MSG, flags
		message = binary.LittleEndian.AppendUint32(message, v)
	}
	message = append(append(message, 0), doc...)
	if _, err := conn.Write(message); err != nil {
		return "unknown"
	}
	head := make([]byte, 16)
	if _, err := io.ReadFull(conn, head); err != nil || binary.LittleEndian.Uint32(head[12:]) != 2013 {
		return "unknown"
	}
	size := int(binary.LittleEndian.Uint32(head)) - 16
	if size < 5 || size > 4<<20 {
		return "unknown"
	}
	reply, _ := io.ReadAll(io.LimitReader(conn, int64(min(size, 256<<10))))
	ok := math.NaN()
	if i := bytes.Index(reply, []byte("\x01ok\x00")); i >= 0 && len(reply) >= i+12 {
		ok = math.Float64frombits(binary.LittleEndian.Uint64(reply[i+4:]))
	} else if i := bytes.Index(reply, []byte("\x10ok\x00")); i >= 0 && len(reply) >= i+8 {
		ok = float64(int32(binary.LittleEndian.Uint32(reply[i+4:])))
	}
	switch {
	case ok == 1 || bytes.Contains(reply, []byte("\x04databases\x00")):
		return "open"
	case ok == 0:
		return "auth"
	}
	return "unknown"
}

// probeClient talks to this host's own services: no proxy, no redirects, and
// a certificate nobody outside issued is expected on a loopback listener.
func probeClient() *http.Client {
	return &http.Client{Timeout: probeTimeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{Proxy: nil, DialContext: (&net.Dialer{Timeout: probeTimeout}).DialContext, TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, ResponseHeaderTimeout: probeTimeout, DisableKeepAlives: true}}
}

func probeElastic(address string, port uint16) string {
	client := probeClient()
	for _, scheme := range []string{"http", "https"} {
		response, err := client.Get(scheme + "://" + net.JoinHostPort(address, itoa(int(port))) + "/")
		if err != nil {
			continue
		}
		head, _ := io.ReadAll(io.LimitReader(response.Body, 4096))
		response.Body.Close()
		switch {
		case response.StatusCode == http.StatusOK && bytes.Contains(head, []byte(`"cluster_name"`)):
			return "open"
		case response.StatusCode == http.StatusUnauthorized || response.StatusCode == http.StatusForbidden:
			return "auth"
		}
	}
	return "unknown"
}

type storeCopy struct {
	open    string
	risk    string
	steps   []string
	command []string
}

var storeAuthCopy = map[string]storeCopy{
	"redis": {"Redis 不需要密码就能读写", "连得上它的程序都可以读写全部数据，还能借它往服务器上写文件、进而拿到控制权。",
		[]string{"先想好：设了密码以后，用 Redis 的程序（通常是网站）也要填上同一个密码，否则它会连不上。", "运行第一条命令：生成一个又长又乱的密码，写在 /etc/redis/redis.conf 的最后一行。第二条命令重启 Redis 让它生效。", "查看刚才生成的密码：sudo tail -n 1 /etc/redis/redis.conf，把它填进网站配置里 Redis 密码那一项。", "点「重新检查」。"},
		[]string{`echo "requirepass $(openssl rand -hex 24)" | sudo tee -a /etc/redis/redis.conf > /dev/null`, "sudo systemctl restart redis-server"}},
	"mysql": {"MySQL 的 root 账号没有密码", "任何连得上它的程序都能以最高权限进入数据库，读走、改掉或删掉全部数据。这是老版本安装后的默认状态，也是攻击程序最先试的一组账号密码。",
		[]string{"运行第一条命令给 root 设密码，把「换成你的新密码」换成一个又长又乱的密码。", "第二条命令会列出其他没有密码的数据库账号，逐个照第一条的写法设上密码，或者删掉不用的。", "网站如果是用 root 连数据库的，把新密码填进网站的配置。", "点「重新检查」。"},
		[]string{`sudo mysql -e "ALTER USER 'root'@'localhost' IDENTIFIED BY '换成你的新密码'; FLUSH PRIVILEGES;"`, `sudo mysql -e "SELECT user, host FROM mysql.user WHERE authentication_string = '' AND plugin NOT IN ('auth_socket', 'unix_socket');"`}},
	"postgresql": {"PostgreSQL 不验证密码就让 postgres 账号登录", "postgres 是数据库里权限最高的账号。现在从本机连接它不需要任何密码（pg_hba.conf 里的 trust）：服务器上任何一个程序都能读走、改掉或删掉全部数据，还能借数据库在服务器上执行命令。",
		[]string{"运行第一条命令给 postgres 设一个密码。", "第二条命令把 pg_hba.conf 里网络连接的 trust 改成 scram-sha-256（要求密码），第三条让它生效。", "用到数据库的程序如果没有填密码，现在要填上。", "点「重新检查」。"},
		[]string{`sudo -u postgres psql -c "ALTER USER postgres PASSWORD '换成你的新密码';"`, `sudo sed -i -E 's/^(host[[:space:]].*[[:space:]])trust[[:space:]]*$/\1scram-sha-256/' /etc/postgresql/*/main/pg_hba.conf`, "sudo systemctl reload postgresql"}},
	"mongodb": {"MongoDB 没有开启认证", "不用账号密码就能列出并读写全部数据库。没开认证的 MongoDB 被整库删除再勒索，是最常见的一类事故。",
		[]string{"运行第一条命令创建一个管理员账号，按提示输入密码。", "在 /etc/mongod.conf 里加上两行：第一行 security:，第二行前面空两格写 authorization: enabled。", "运行第二条命令重启 MongoDB，然后把账号密码填进用到它的程序。", "点「重新检查」。"},
		[]string{`mongosh admin --eval 'db.createUser({user: "admin", pwd: passwordPrompt(), roles: ["root"]})'`, "sudo systemctl restart mongod"}},
	"elasticsearch": {"Elasticsearch 没有开启认证", "不用账号密码就能读走或删掉全部索引。",
		[]string{"在 elasticsearch.yml 里把 xpack.security.enabled 设为 true，重启 Elasticsearch。", "运行 elasticsearch-reset-password -u elastic 得到管理员密码，填进用到它的程序。", "点「重新检查」。"}, nil},
}

func (a *Agent) storeAuthLocked() PostureCheck {
	check := PostureCheck{ID: "store_auth", State: "unknown", Title: "数据库和缓存要密码才能访问", Detail: "还没有采集到监听的服务", Findings: []PostureFinding{}}
	if a.inventory.CollectedAt.IsZero() {
		return check
	}
	targets := a.storeTargetsLocked()
	if !a.posture.probes && len(targets) > 0 {
		check.Detail = "这项检查要连接本机的数据库端口，当前没有进行（配置里关闭了本机探测，或者不是在真实主机上运行）"
		return check
	}
	asked, unknown := 0, 0
	for _, t := range targets {
		answer, known := a.posture.stores[t.kind+":"+itoa(int(t.port))]
		if !known {
			unknown++
			continue
		}
		asked++
		switch answer.state {
		case "unknown":
			unknown++
			continue
		case "auth":
			continue
		}
		name, copy, port := dataStores[t.kind].name, storeAuthCopy[t.kind], itoa(int(t.port))
		if t.kind == "mariadb" {
			copy = storeAuthCopy["mysql"]
			copy.open = "MariaDB 的 root 账号没有密码"
		}
		f := PostureFinding{Key: "store_auth:" + t.kind + ":" + port, Check: check.ID, Severity: "medium", AssetID: t.asset, Port: t.port, Protocol: "tcp",
			Title: copy.open + "（端口 " + port + "）", Evidence: "东皇钟从本机连接 " + port + " 端口，没有提供密码，" + name + " 就接受了", Steps: copy.steps, Commands: copy.command}
		f.Explain = copy.risk
		if t.scope == "loopback" {
			f.Explain += "它现在只对本机开放，外面的人不能直接连；但只要这台服务器上有一个程序被人利用（例如网站的漏洞），对方就能通过它拿到更多。"
		} else {
			f.Severity = "high"
			f.Explain += "而且它不只对本机开放：云防火墙或安全组没有拦住的话，网络上的其他机器可以直接连上来。"
		}
		if t.published {
			f.Steps = []string{"这个端口是 Docker 容器发布的，密码要在容器里设置：查看这个镜像的说明，在启动参数或 docker-compose.yml 里加上密码（Redis 是 --requirepass，MySQL 是 MYSQL_ROOT_PASSWORD）。", "重建容器后，把密码填进用到它的程序。", "点「重新检查」。"}
			f.Commands = nil
		}
		check.Findings = append(check.Findings, f)
	}
	switch {
	case len(check.Findings) > 0:
		check.State, check.Detail = "fail", itoa(len(check.Findings))+" 个数据库或缓存不用密码就能访问"
	case len(targets) == 0:
		check.State, check.Detail = "pass", "没有发现可以检查的数据库或缓存"
	case unknown > 0 && asked == 0:
		check.Detail = "还没有检查"
	case unknown > 0:
		check.Detail = itoa(unknown) + " 个没能判断（连不上，或者只接受加密连接）"
	default:
		check.State, check.Detail = "pass", "发现 "+itoa(len(targets))+" 个数据库或缓存，都要密码才能访问"
	}
	return check
}

// ── what the web server hands out ───────────────────────────

var (
	envLine      = regexp.MustCompile(`(?m)^\s*[A-Za-z_][A-Za-z0-9_]{1,60}\s*=`)
	gitHead      = regexp.MustCompile(`^(ref: refs/|[0-9a-f]{40}\s)`)
	passwordLine = regexp.MustCompile(`^[^:\s<]{1,64}:[$A-Za-z0-9./{]`)
)

func looksHTML(head []byte) bool {
	start := bytes.ToLower(bytes.TrimSpace(head[:min(len(head), 512)]))
	return bytes.HasPrefix(start, []byte("<!doctype")) || bytes.HasPrefix(start, []byte("<html")) || bytes.Contains(start, []byte("<head")) || bytes.Contains(start, []byte("<body"))
}

type webProbe struct {
	path, what string
	hit        func(head []byte) bool
}

func archive(head []byte) bool {
	return bytes.HasPrefix(head, []byte("PK\x03\x04")) || bytes.HasPrefix(head, []byte{0x1f, 0x8b})
}

func sqlDump(head []byte) bool {
	return !looksHTML(head) && (bytes.Contains(head, []byte("CREATE TABLE")) || bytes.Contains(head, []byte("INSERT INTO")) || bytes.Contains(head, []byte("-- MySQL dump")) || bytes.Contains(head, []byte("PostgreSQL database dump")))
}

func listing(head []byte) bool {
	return bytes.Contains(head, []byte("<title>Index of /")) || bytes.Contains(head, []byte("<h1>Index of /")) || bytes.Contains(head, []byte("Directory listing for /"))
}

// phpinfo recognises the page by its title; the words alone appear in
// plenty of ordinary pages.
func phpinfo(head []byte) bool {
	return bytes.Contains(head, []byte("phpinfo()</title>"))
}

// webProbes are the first things a scanner asks a website for. Every hit is
// judged by content, so a site that answers 200 to anything proves nothing.
var webProbes = func() []webProbe {
	out := []webProbe{
		{"/.git/HEAD", "git", func(head []byte) bool { return gitHead.Match(head) }},
		{"/.env", "env", func(head []byte) bool { return !looksHTML(head) && envLine.Match(head) }},
		{"/.svn/wc.db", "svn", func(head []byte) bool { return bytes.HasPrefix(head, []byte("SQLite format 3")) }},
		{"/.DS_Store", "dsstore", func(head []byte) bool { return bytes.HasPrefix(head, []byte("\x00\x00\x00\x01Bud1")) }},
		{"/.htpasswd", "htpasswd", func(head []byte) bool { return !looksHTML(head) && passwordLine.Match(head) }},
		{"/phpinfo.php", "phpinfo", phpinfo},
		{"/info.php", "phpinfo", phpinfo},
	}
	for _, name := range []string{"backup.zip", "www.zip", "wwwroot.zip", "web.zip", "site.zip", "backup.tar.gz", "www.tar.gz"} {
		out = append(out, webProbe{"/" + name, "backup", archive})
	}
	for _, name := range []string{"backup.sql", "db.sql", "dump.sql", "database.sql", "data.sql"} {
		out = append(out, webProbe{"/" + name, "backup", sqlDump})
	}
	for _, name := range []string{"", "uploads/", "upload/", "files/", "static/", "images/", "backup/", "backups/", "data/", "download/"} {
		out = append(out, webProbe{"/" + name, "listing", listing})
	}
	return out
}()

// ownProbes remembers what this check itself just asked the local web
// server, so the log reader does not report the check as a scanner.
var ownProbes struct {
	sync.Mutex
	// until says, per path, how long a request from this host for it is the
	// product's own.
	until map[string]time.Time
}

// noteOwnPath records that the product itself is about to request a path of
// a local website: the posture check, or the assistant looking around.
func noteOwnPath(urlPath string, now time.Time) {
	ownProbes.Lock()
	defer ownProbes.Unlock()
	if ownProbes.until == nil {
		ownProbes.until = map[string]time.Time{}
	}
	if len(ownProbes.until) > 4096 {
		for p, until := range ownProbes.until {
			if now.After(until) {
				delete(ownProbes.until, p)
			}
		}
	}
	ownProbes.until[urlPath] = now.Add(3 * time.Minute)
}

// noteOwnProbes records the paths a walk is about to ask for and returns the
// query string that walk puts on its root request. The root is the one path
// visitors ask for constantly, so the path alone cannot tell this check from
// a stranger hitting "/" in the same three minutes. The walk asks "/?<nonce>"
// and the log reader excuses only that URI, read from the raw request line:
// u.Path would drop the query and hand the exemption back.
func noteOwnProbes(now time.Time) string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	nonce := hex.EncodeToString(b[:])
	for _, p := range webProbes {
		if p.path == "/" {
			continue
		}
		noteOwnPath(p.path, now)
	}
	noteOwnPath("/?"+ownProbeQuery+nonce, now)
	return "?" + ownProbeQuery + nonce
}

// ownProbeQuery names the parameter the walk adds to its root request.
const ownProbeQuery = "dh_probe="

// ownProbe reports a request from this host for a path the product asked
// for within the last few minutes.
func ownProbe(urlPath string, at time.Time) bool {
	ownProbes.Lock()
	defer ownProbes.Unlock()
	until, asked := ownProbes.until[urlPath]
	return asked && at.Before(until)
}

// ownAddrs caches this machine's interface addresses for a minute. They change
// when an interface comes up (a tunnel, a bridge, DHCP), which is far slower
// than the log reader runs.
var ownAddrs struct {
	sync.Mutex
	// at is the time of the last successful enumeration. A failed one leaves
	// it alone, so the next line tries again instead of serving an empty set
	// for a whole minute — an empty set is the old bug, not a safe fallback.
	at  time.Time
	set map[netip.Addr]bool
}

// ownAddresses is every address this machine holds, so a request that left
// this host and came back to its own web server is not read as a stranger.
// Only the failures worth reporting matter here, and they are reported by
// leaving the cache empty: a caller that cannot learn this host's addresses
// falls back to excusing nothing but loopback.
func ownAddresses(now time.Time) map[netip.Addr]bool {
	ownAddrs.Lock()
	defer ownAddrs.Unlock()
	if !ownAddrs.at.IsZero() && now.Sub(ownAddrs.at) < time.Minute {
		return ownAddrs.set
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	set := make(map[netip.Addr]bool, len(addrs))
	for _, a := range addrs {
		// The addresses come as *net.IPNet, which may carry an IPv6 zone that
		// netip.ParsePrefix rejects; read the address directly instead.
		var net24 *net.IPNet
		switch v := a.(type) {
		case *net.IPNet:
			net24 = v
		case *net.IPAddr:
			net24 = &net.IPNet{IP: v.IP}
		default:
			continue
		}
		addr, ok := netip.AddrFromSlice(net24.IP)
		if !ok {
			continue
		}
		set[addr.Unmap().WithZone("")] = true
	}
	ownAddrs.at, ownAddrs.set = now, set
	return set
}

// selfRequest reports a line that can only be this machine talking to itself:
// the client address belongs to this host, and the request is one the product
// itself makes. Both parts are required. A local address alone is not enough
// (the owner may well run a crawler here), and the product's user agent is not
// consulted at all, because anyone can send that header.
func selfRequest(ip netip.Addr, uri string, at time.Time) bool {
	// The path is checked first: it is a map lookup under a mutex, while
	// asking for this host's addresses may cost a syscall, and most log lines
	// belong to no walk at all.
	if !ownProbe(uri, at) {
		return false
	}
	return selfRequestFrom(ip, ownAddresses(at), uri, at)
}

// selfRequestFrom is the address half of the same decision, against a given
// set of this host's addresses, so the rule can be tested without depending
// on the interfaces of the machine running the tests.
func selfRequestFrom(ip netip.Addr, local map[netip.Addr]bool, uri string, at time.Time) bool {
	// The user agent is deliberately not consulted. Anyone can send the
	// product's own string, and a rule that excuses a request because of it
	// would let a local process exempt itself from the detector by copying a
	// header. The address and the path are what cannot be produced from
	// elsewhere.
	if uri == "/" || uri == "" {
		// The root is what every visitor asks for, so a bare "/" is never
		// this check: the walk marks its own root request with a per-run
		// nonce, and excusing the bare path would hide real traffic for the
		// whole window. This holds whatever registered the path.
		return false
	}
	if !ip.Unmap().IsLoopback() && !local[ip.Unmap()] {
		return false
	}
	return ownProbe(uri, at)
}

var webServers = map[string]bool{"nginx": true, "apache2": true, "httpd": true, "caddy": true, "lighttpd": true, "openresty": true, "tengine": true}

type webTarget struct {
	address string
	port    uint16
	asset   string
}

func (a *Agent) webTargetsLocked() []webTarget {
	out, seen := []webTarget{}, map[uint16]bool{}
	for _, asset := range a.inventory.Assets {
		if asset.Protocol != "tcp" || asset.Port == 0 || seen[asset.Port] || len(out) >= maxWebTargets {
			continue
		}
		web := asset.ObservedType == "nginx" || asset.ObservedType == "apache" || asset.ObservedType == "nodejs" || asset.ObservedType == "python"
		for _, p := range asset.Processes {
			web = web || webServers[programName(p.Executable)]
		}
		if kind, _ := dataStoreOf(asset); !web || kind != "" {
			continue
		}
		seen[asset.Port] = true
		out = append(out, webTarget{localAddress(asset.Address), asset.Port, asset.ID})
	}
	return out
}

var hostName = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,62}\.)+[A-Za-z]{2,24}$`)

// readHostFile reads a configuration file, following the links a real system
// keeps in sites-enabled and the like.
func readHostFile(root, name string, limit int64) ([]byte, error) {
	if fs, err := os.OpenRoot(root); err == nil {
		name = resolveHost(fs, name, true)
		fs.Close()
	}
	return sensorRead(root, name, limit)
}

// readWebConfig collects the site names the web server answers to and the
// lines that switch directory listing on.
func readWebConfig(root string, facts *postureFacts) {
	complete := true
	files := []string{"/etc/nginx/nginx.conf", "/www/server/nginx/conf/nginx.conf", "/etc/httpd/conf/httpd.conf"}
	for _, pattern := range []string{"/etc/nginx/conf.d/*.conf", "/etc/nginx/sites-enabled/*", "/etc/apache2/sites-enabled/*.conf", "/etc/apache2/conf-enabled/*.conf", "/etc/httpd/conf.d/*.conf", "/www/server/panel/vhost/nginx/*.conf"} {
		files = append(files, sensorGlob(root, pattern, &complete)...)
	}
	files = append(files, "/etc/apache2/apache2.conf")
	for _, name := range files {
		b, err := readHostFile(root, name, 512<<10)
		if err != nil {
			continue
		}
		apache := strings.HasPrefix(name, "/etc/apache2/") || strings.HasPrefix(name, "/etc/httpd/")
		for n, raw := range strings.Split(string(b), "\n") {
			line := strings.TrimSpace(raw)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			fields := strings.Fields(strings.TrimSuffix(line, ";"))
			switch keyword := strings.ToLower(fields[0]); {
			case !apache && keyword == "autoindex" && len(fields) > 1 && fields[1] == "on":
				if len(facts.listings) < 6 {
					facts.listings = append(facts.listings, name+" 第 "+itoa(n+1)+" 行：autoindex on")
				}
			case apache && keyword == "options":
				for _, option := range fields[1:] {
					if (option == "Indexes" || option == "+Indexes") && len(facts.listings) < 6 {
						facts.listings = append(facts.listings, name+" 第 "+itoa(n+1)+" 行："+line)
					}
				}
			case keyword == "server_name" || keyword == "servername" || keyword == "serveralias":
				for _, host := range fields[1:] {
					if hostName.MatchString(host) && !stringIn(facts.webHosts, host) && len(facts.webHosts) < maxWebHosts {
						facts.webHosts = append(facts.webHosts, host)
					}
				}
			}
		}
	}
}

// probeWeb asks one local web server for the usual leftovers, as itself and
// under each site name it serves.
func probeWeb(ctx context.Context, t webTarget, hosts []string, query string) (found []webExposure, reached bool) {
	client := probeClient()
	base := ""
	for _, scheme := range []string{"http", "https"} {
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, scheme+"://"+net.JoinHostPort(t.address, itoa(int(t.port)))+"/", nil)
		if err != nil {
			continue
		}
		response, err := client.Do(request)
		if err != nil {
			continue
		}
		head, _ := io.ReadAll(io.LimitReader(response.Body, 2048))
		response.Body.Close()
		// A TLS port answers plain HTTP with a 400 that says so.
		if scheme == "http" && response.StatusCode == http.StatusBadRequest && bytes.Contains(head, []byte("HTTPS")) {
			continue
		}
		base = scheme + "://" + net.JoinHostPort(t.address, itoa(int(t.port)))
		break
	}
	if base == "" {
		return nil, false
	}
	seen := map[string]bool{}
	for _, host := range append([]string{""}, hosts...) {
		for _, probe := range webProbes {
			if ctx.Err() != nil {
				return found, true
			}
			path := probe.path
			if path == "/" {
				// The root is the one path a visitor asks for all day, so the
				// walk marks its own with the nonce this run registered.
				path += query
			}
			request, err := http.NewRequestWithContext(ctx, http.MethodGet, base+path, nil)
			if err != nil {
				continue
			}
			request.Header.Set("User-Agent", "Donghuang-Posture/1 (local configuration check)")
			request.Header.Set("Range", "bytes=0-4095")
			if host != "" {
				request.Host = host
			}
			response, err := client.Do(request)
			if err != nil {
				continue
			}
			head, _ := io.ReadAll(io.LimitReader(response.Body, 4096))
			response.Body.Close()
			if response.StatusCode != http.StatusOK && response.StatusCode != http.StatusPartialContent || !probe.hit(head) {
				continue
			}
			// The same file under every site name is one finding.
			if seen[probe.path] {
				continue
			}
			seen[probe.path] = true
			item := probe.path
			if host != "" {
				item = host + probe.path
			}
			found = append(found, webExposure{port: t.port, asset: t.asset, what: probe.what, item: item})
		}
	}
	return found, true
}

type exposureCopy struct {
	severity, title, explain string
	steps                    []string
}

const denyHidden = "来不及调整时，先让网站拒绝访问它。nginx：在这个站点的 server { } 里加一行 location ~ /\\.(git|svn|env|ht|DS_Store) { deny all; }，然后运行 sudo nginx -t && sudo systemctl reload nginx。Apache：在站点配置里加一行 RedirectMatch 404 /\\.(git|svn|env|DS_Store)，然后运行 sudo systemctl reload apache2。"

var webExposureCopy = map[string]exposureCopy{
	"git": {"high", "网站的 .git 目录可以被任何人下载", "网站目录里带着 Git 仓库。拿到 .git 就能还原出网站的全部源代码和修改历史，里面常常有数据库密码和接口密钥。扫描程序每天都在各个网站上找这个路径。",
		[]string{"最稳妥的做法是不把 .git 放进网站目录：发布时只复制需要的文件。", denyHidden, "仓库里出现过的密码和密钥都当作已经泄露，逐个更换。", "点「重新检查」。"}},
	"svn": {"high", "网站的 .svn 目录可以被任何人下载", "网站目录里带着 Subversion 的工作副本，从它能还原出网站的源代码，里面常常有数据库密码和接口密钥。",
		[]string{"发布时不要把 .svn 目录带进网站目录（用 svn export 代替 svn checkout）。", denyHidden, "源代码里出现过的密码和密钥都当作已经泄露，逐个更换。", "点「重新检查」。"}},
	"env": {"high", ".env 配置文件可以被任何人下载", ".env 里通常直接写着数据库密码、接口密钥和加密用的密钥。现在任何人在浏览器里输入这个地址就能看到它。",
		[]string{"把 .env 移到网站对外目录的上一级（多数框架本来就要求这样放，对外目录应当是 public 一类的子目录）。", denyHidden, "文件里的密码和密钥都当作已经泄露，逐个更换。", "点「重新检查」。"}},
	"htpasswd": {"high", ".htpasswd 密码文件可以被任何人下载", "这个文件保存着网站登录保护用的账号和密码摘要，拿到以后可以离线慢慢破解。",
		[]string{"把 .htpasswd 移出网站目录（例如 /etc/apache2/ 或 /etc/nginx/ 下），并相应修改配置里的路径。", "更换文件里所有账号的密码。", "点「重新检查」。"}},
	"backup": {"high", "网站目录里的备份文件可以被任何人下载", "备份压缩包里是整站源代码，数据库导出文件里是全部数据。它们的文件名（backup.zip、db.sql 这类）正是扫描程序挨个去试的。",
		[]string{"把下面列出的文件移出网站目录，例如移到 /var/backups/ 并只允许 root 读取。", "以后的备份直接生成在网站目录之外。", "备份里的数据库密码、用户数据都当作已经泄露来处理：更换密码，按需要通知用户。", "点「重新检查」。"}},
	"phpinfo": {"medium", "phpinfo 页面对所有人开放", "这个页面把 PHP 的完整配置、服务器上的路径和环境变量都显示出来，环境变量里有时就有密码。它是调试时留下的，线上不需要。",
		[]string{"删除下面列出的文件。", "点「重新检查」。"}},
	"dsstore": {"medium", ".DS_Store 文件可以被任何人下载", "这是 macOS 留下的文件，里面记着这个目录下所有文件的名字，等于把目录内容告诉了访问者。",
		[]string{"删除网站目录里的 .DS_Store 文件。", denyHidden, "点「重新检查」。"}},
	"listing": {"medium", "网站会把目录里的文件列表显示给访客", "访问一个没有首页的目录时，网站把里面所有文件的名字列了出来。上传的文件、临时放的备份、没打算公开的东西，访客点一下就能下载。",
		[]string{"nginx：把配置里的 autoindex on 删掉或改成 off，然后运行 sudo nginx -t && sudo systemctl reload nginx。", "Apache：运行 sudo a2dismod -f autoindex && sudo systemctl restart apache2，整个关掉目录列表。", "点「重新检查」。确实要公开文件列表的目录（例如下载站），点「这是有意的」。"}},
}

func (a *Agent) webExposureLocked() PostureCheck {
	check := PostureCheck{ID: "web_exposure", State: "unknown", Title: "网站没有把目录和备份暴露给访客", Detail: "还没有采集到监听的服务", Findings: []PostureFinding{}}
	if a.inventory.CollectedAt.IsZero() {
		return check
	}
	facts := a.posture
	targets := a.webTargetsLocked()
	type group struct {
		port  uint16
		asset string
		what  string
		items []string
	}
	groups, order := map[string]*group{}, []string{}
	for _, e := range facts.web {
		key := itoa(int(e.port)) + ":" + e.what
		g, known := groups[key]
		if !known {
			g = &group{port: e.port, asset: e.asset, what: e.what}
			groups[key] = g
			order = append(order, key)
		}
		if len(g.items) < 8 {
			g.items = append(g.items, e.item)
		}
	}
	for _, key := range order {
		g := groups[key]
		copy, port := webExposureCopy[g.what], itoa(int(g.port))
		check.Findings = append(check.Findings, PostureFinding{Key: "web_exposure:" + key, Check: check.ID, Severity: copy.severity, AssetID: g.asset, Port: g.port, Protocol: "tcp",
			Title: copy.title + "（端口 " + port + "）", Evidence: "东皇钟从本机向 " + port + " 端口的网站请求了下面的地址，网站把内容交了出来", Items: g.items, Explain: copy.explain, Steps: copy.steps})
	}
	confirmed := false
	for _, e := range facts.web {
		confirmed = confirmed || e.what == "listing"
	}
	if len(facts.listings) > 0 && !confirmed {
		copy := webExposureCopy["listing"]
		explain := "按这个设置，访问一个没有首页的目录时，网站会把里面所有文件的名字列出来。"
		if facts.probes && !facts.webAt.IsZero() {
			explain += "东皇钟试了几个常见的目录名，没有看到列表；但别的目录仍然可能被列出来。"
		}
		check.Findings = append(check.Findings, PostureFinding{Key: "web_exposure:listing_config", Check: check.ID, Severity: "low", Title: "网站配置里开着目录列表", Evidence: "网站服务器的配置文件里有打开目录列表的设置",
			Items: append([]string{}, facts.listings...), Explain: explain, Steps: copy.steps})
	}
	switch {
	case len(check.Findings) > 0:
		check.State, check.Detail = "fail", itoa(len(check.Findings))+" 处不该公开的内容"
	case len(targets) == 0:
		check.State, check.Detail = "pass", "没有发现网站服务"
	case !facts.probes:
		check.Detail = "这项检查要向本机的网站发请求，当前没有进行（配置里关闭了本机探测，或者不是在真实主机上运行）"
	case facts.webAt.IsZero():
		check.Detail = "还没有检查"
	case facts.webMissed > 0 && facts.webMissed == len(targets):
		check.Detail = "没能连上本机的网站服务，无法判断"
	default:
		check.State, check.Detail = "pass", "试了扫描程序最常找的 "+itoa(len(webProbes))+" 个地址，网站都没有交出内容"
	}
	return check
}

// ── shares and management interfaces open to anyone ─────────

func stripComment(line string) string {
	if i := strings.IndexAny(line, "#;"); i >= 0 {
		line = line[:i]
	}
	return strings.TrimSpace(line)
}

func shareKey(service, name string) string {
	return "open_share:" + service + ":" + sensorID(name)[:12]
}

func iniValue(line string) (key, value string, ok bool) {
	k, v, found := strings.Cut(line, "=")
	return strings.ToLower(strings.Join(strings.Fields(k), " ")), strings.ToLower(strings.TrimSpace(v)), found
}

func yes(value string) bool {
	return value == "yes" || value == "true" || value == "1"
}

// readShares reads the configuration of the file-sharing services that can
// be told to serve anyone.
func readShares(root string, facts *postureFacts) {
	// NFS: a path exported to "*" or to no client at all goes to everyone.
	if b, err := sensorRead(root, "/etc/exports", 256<<10); err == nil {
		for _, raw := range strings.Split(string(b), "\n") {
			line := raw
			if i := strings.Index(line, "#"); i >= 0 {
				line = line[:i]
			}
			fields := strings.Fields(line)
			if len(fields) == 0 || !strings.HasPrefix(fields[0], "/") {
				continue
			}
			world, writable := len(fields) == 1, false
			for _, client := range fields[1:] {
				host, options, _ := strings.Cut(client, "(")
				if host == "" || host == "*" || host == "0.0.0.0/0" || host == "::/0" {
					world = true
					writable = writable || strings.Contains(","+strings.TrimSuffix(options, ")")+",", ",rw,")
				}
			}
			if world && len(facts.shares) < 16 {
				facts.shares = append(facts.shares, openShare{key: shareKey("nfs", fields[0]), service: "nfs", port: 2049, writable: writable,
					title: "NFS 把目录 " + fields[0] + " 共享给了任何机器", evidence: "/etc/exports 里 " + fields[0] + " 的共享对象是所有机器"})
			}
		}
	}
	// Samba: a share that lets guests in needs no account.
	if b, err := sensorRead(root, "/etc/samba/smb.conf", 256<<10); err == nil {
		section, guest, writable := "", false, false
		flush := func() {
			if guest && section != "" && section != "global" && section != "printers" && section != "print$" && len(facts.shares) < 16 {
				facts.shares = append(facts.shares, openShare{key: shareKey("samba", section), service: "samba", port: 445, writable: writable,
					title: "文件共享「" + section + "」不用账号就能访问", evidence: "/etc/samba/smb.conf 的 [" + section + "] 一节允许访客（guest）访问"})
			}
			guest, writable = false, false
		}
		for _, raw := range strings.Split(string(b), "\n") {
			line := stripComment(raw)
			if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
				flush()
				section = strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
				continue
			}
			switch key, value, ok := iniValue(line); {
			case !ok:
			case key == "guest ok" || key == "public":
				guest = yes(value)
			case key == "read only":
				writable = value == "no" || value == "false" || value == "0"
			case key == "writable" || key == "writeable" || key == "write ok":
				writable = yes(value)
			}
		}
		flush()
	}
	// FTP: anonymous login.
	if b, err := sensorRead(root, "/etc/vsftpd.conf", 256<<10); err == nil {
		anonymous, upload := false, false
		for _, raw := range strings.Split(string(b), "\n") {
			switch key, value, ok := iniValue(stripComment(raw)); {
			case !ok:
			case key == "anonymous_enable":
				anonymous = yes(value)
			case key == "anon_upload_enable":
				upload = yes(value)
			}
		}
		if anonymous {
			facts.shares = append(facts.shares, openShare{key: shareKey("ftp", "anonymous"), service: "ftp", port: 21, writable: upload,
				title: "FTP 允许匿名登录", evidence: "/etc/vsftpd.conf 里写着 anonymous_enable=YES"})
		}
	}
	// rsync daemon: a module without "auth users" serves anyone.
	if b, err := sensorRead(root, "/etc/rsyncd.conf", 256<<10); err == nil {
		section, auth, global, writable := "", false, false, false
		flush := func() {
			if section != "" && !auth && !global && len(facts.shares) < 16 {
				facts.shares = append(facts.shares, openShare{key: shareKey("rsync", section), service: "rsync", port: 873, writable: writable,
					title: "rsync 模块「" + section + "」不用账号就能访问", evidence: "/etc/rsyncd.conf 的 [" + section + "] 一节没有设置 auth users"})
			}
			auth, writable = false, false
		}
		for _, raw := range strings.Split(string(b), "\n") {
			line := stripComment(raw)
			if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
				flush()
				section = strings.TrimSpace(line[1 : len(line)-1])
				continue
			}
			switch key, value, ok := iniValue(line); {
			case !ok:
			case key == "auth users" && section == "":
				global = value != ""
			case key == "auth users":
				auth = value != ""
			case key == "read only":
				writable = value == "no" || value == "false" || value == "0"
			}
		}
		flush()
	}
}

var shareCopy = map[string]struct {
	explain string
	steps   []string
}{
	"nfs": {"连得上这台服务器的任何机器都可以挂载这个目录，读走里面的文件。",
		[]string{"在 /etc/exports 里把这一行的 * 换成确实需要访问的那几台机器的地址（例如 192.168.1.20），不要留空。", "运行下面的命令让新的设置生效。", "点「重新检查」。"}},
	"samba": {"连得上这台服务器的任何人不用账号密码就能打开这个共享。",
		[]string{"在 /etc/samba/smb.conf 里这个共享的一节中，把 guest ok（或 public）改成 no，并用 valid users 写明允许的账号。", "运行下面的命令让新的设置生效。", "点「重新检查」。"}},
	"ftp": {"任何人不用账号密码就能登录 FTP，下载匿名目录里的文件。",
		[]string{"在 /etc/vsftpd.conf 里把 anonymous_enable 改成 NO。", "运行下面的命令让新的设置生效。", "点「重新检查」。确实要提供匿名下载的，点「这是有意的」。"}},
	"rsync": {"连得上这台服务器的任何人不用账号密码就能把这个模块里的文件同步走。",
		[]string{"在 /etc/rsyncd.conf 里这个模块的一节中加上 auth users 和 secrets file，并用 hosts allow 写明允许的机器。", "运行下面的命令让新的设置生效。", "点「重新检查」。"}},
}

var shareReload = map[string]string{"nfs": "sudo exportfs -ra", "samba": "sudo systemctl restart smbd", "ftp": "sudo systemctl restart vsftpd", "rsync": "sudo systemctl restart rsync"}

func (a *Agent) openSharesLocked() PostureCheck {
	check := PostureCheck{ID: "open_share", State: "unknown", Title: "文件共享和管理接口不对所有人开放", Detail: "还没有采集到监听的服务", Findings: []PostureFinding{}}
	if a.inventory.CollectedAt.IsZero() {
		return check
	}
	listening := map[uint16]string{}
	for _, asset := range a.inventory.Assets {
		if asset.Protocol != "tcp" || asset.Port == 0 {
			continue
		}
		if scopeWidth[asset.BindScope] >= scopeWidth[listening[asset.Port]] {
			listening[asset.Port] = asset.BindScope
		}
		// Docker's management API on TCP has no authentication of its own.
		for _, p := range asset.Processes {
			if programName(p.Executable) != "dockerd" {
				continue
			}
			port := itoa(int(asset.Port))
			f := PostureFinding{Key: "open_share:docker:" + port, Check: check.ID, Severity: "medium", AssetID: asset.ID, Port: asset.Port, Protocol: "tcp", Title: "Docker 的管理接口开在网络端口上（" + port + "）",
				Evidence: "dockerd 在 TCP " + port + " 端口监听", Explain: "这个接口没有账号密码。连得上它的人可以启动一个挂载了整个硬盘的容器，等于拿到这台服务器的 root。",
				Steps: []string{"除非确实要远程管理 Docker，否则去掉启动参数或 /etc/docker/daemon.json 里的 tcp:// 监听地址，只保留本机的 unix 套接字。", "运行下面的命令重启 Docker。", "点「重新检查」。"}, Commands: []string{"sudo systemctl restart docker"}}
			if asset.BindScope != "loopback" {
				f.Severity = "high"
				f.Restrictable = true
			}
			check.Findings = append(check.Findings, f)
			break
		}
	}
	for _, share := range a.posture.shares {
		scope, active := listening[share.port]
		if !active {
			continue
		}
		copy := shareCopy[share.service]
		f := PostureFinding{Key: share.key, Check: check.ID, Severity: "medium", Port: share.port, Protocol: "tcp", Title: share.title, Evidence: share.evidence, Explain: copy.explain, Steps: copy.steps, Commands: []string{shareReload[share.service]}}
		if share.writable {
			f.Severity = "high"
			f.Explain += "而且可以写入：对方能往里放文件，或者改掉、删掉已有的。"
		}
		if scope == "loopback" {
			f.Severity = "low"
			f.Explain += "这个服务目前只对本机开放，外面连不上。"
		}
		check.Findings = append(check.Findings, f)
	}
	if len(check.Findings) > 0 {
		check.State, check.Detail = "fail", itoa(len(check.Findings))+" 个共享或接口不用账号就能访问"
		return check
	}
	check.State, check.Detail = "pass", "没有发现不用账号就能访问的文件共享或管理接口"
	return check
}

// ── collecting ──────────────────────────────────────────────

// probePosture runs the checks that talk to local services, for the targets
// whose last answer is missing or has aged out. It holds no lock.
func probePosture(ctx context.Context, facts *postureFacts, stores []storeTarget, sites []webTarget, previous postureFacts, force bool, now time.Time) {
	facts.stores = map[string]storeAuth{}
	var wait sync.WaitGroup
	var mu sync.Mutex
	for _, t := range stores {
		key := t.kind + ":" + itoa(int(t.port))
		last, known := previous.stores[key]
		fresh := known && last.proc == t.proc && (storeRefresh[t.kind] == 0 || now.Sub(last.at) < storeRefresh[t.kind])
		if fresh && !force {
			last.scope, last.asset = t.scope, t.asset
			mu.Lock()
			facts.stores[key] = last
			mu.Unlock()
			continue
		}
		wait.Add(1)
		go func(t storeTarget) {
			defer wait.Done()
			answer := t.storeAuth
			answer.state, answer.at = probeStore(t.kind, t.address, t.port), now
			mu.Lock()
			facts.stores[key] = answer
			mu.Unlock()
		}(t)
	}
	facts.web, facts.webAt, facts.webMissed = previous.web, previous.webAt, previous.webMissed
	ports := make([]string, len(sites))
	for i, t := range sites {
		ports[i] = itoa(int(t.port))
	}
	facts.webPorts = strings.Join(ports, ",")
	if len(sites) > 0 && (force || previous.webAt.IsZero() || now.Sub(previous.webAt) >= webRefresh || previous.webPorts != facts.webPorts) {
		query := noteOwnProbes(now)
		found, missed := []webExposure{}, 0
		for _, t := range sites {
			wait.Add(1)
			go func(t webTarget) {
				defer wait.Done()
				ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
				defer cancel()
				exposures, reached := probeWeb(ctx, t, facts.webHosts, query)
				mu.Lock()
				found = append(found, exposures...)
				if !reached {
					missed++
				}
				mu.Unlock()
			}(t)
		}
		wait.Wait()
		sort.SliceStable(found, func(i, j int) bool { return found[i].port < found[j].port })
		facts.web, facts.webAt, facts.webMissed = found, now, missed
	}
	wait.Wait()
}

// webCoverageLocked reports the one thing silence cannot say: which of this
// host's websites nobody is reading logs for. A site whose server log is not
// followed produces no evidence at all, so "no alerts" there means nothing.
// The check is driven by the site map the log reader already builds, so it
// costs no extra reads.
func (a *Agent) webCoverageLocked() PostureCheck {
	check := PostureCheck{ID: "web_coverage", State: "unknown", Title: "本机的网站都在被日志监视", Detail: "还没有解析到网站配置", Findings: []PostureFinding{}}
	surfaces := []webSurface{}
	if p := a.webSurfaces.Load(); p != nil {
		surfaces = *p
	}
	webListeners := map[string]bool{}
	for _, asset := range a.inventory.Assets {
		if asset.Protocol != "tcp" || asset.Port == 0 {
			continue
		}
		if kind := logServiceType(asset); kind == "nginx" || kind == "apache" || kind == "php_fpm" || kind == "nodejs" || kind == "python" {
			webListeners[asset.ID] = true
		}
	}
	// A website can be reached through a server whose config we did not read:
	// a panel thread, a container, or an application listening on its own port.
	// Correlating the upstreams the parsed sites forward to keeps those from
	// being reported as unknown when they are in fact the backend of a site we
	// already follow.
	upstreamPorts := map[uint16]bool{}
	ownAssets := map[string]bool{}
	for _, s := range surfaces {
		ownAssets[s.AssetID] = true
		for _, back := range s.Backends {
			if p := backendPort(back); p != 0 {
				upstreamPorts[p] = true
			}
		}
	}
	for _, asset := range a.inventory.Assets {
		if asset.Protocol != "tcp" || asset.Port == 0 || ownAssets[asset.ID] || upstreamPorts[asset.Port] {
			continue
		}
		kind := logServiceType(asset)
		if kind != "nginx" && kind != "apache" && kind != "nodejs" && kind != "python" {
			continue
		}
		if asset.BindScope == "loopback" || asset.BindScope == "local_socket" {
			continue
		}
		check.Findings = append(check.Findings, PostureFinding{Key: "web_coverage:listener:" + asset.ID, Check: check.ID, Severity: "medium", AssetID: asset.ID, Port: asset.Port, Protocol: "tcp",
			Title:    "端口 " + itoa(int(asset.Port)) + " 上的网站没有被识别",
			Evidence: "这个端口由 " + kind + " 程序监听，但它既没有可读的站点配置，也不是已识别站点的上游",
			Explain:  "如果它是对外的网站或接口，它的访问日志不在我们的读取范围里：攻击者扫描它、猜它的密码、往上放文件，都不会出现在告警里。",
			Steps:    []string{"确认这个端口对外提供什么；如果是网站，找到它的访问日志位置并加入自定义日志。", "如果它只在容器里运行，容器内的日志需要在容器里另行部署主机代理。"}})
	}
	if len(surfaces) == 0 && len(check.Findings) == 0 {
		if len(webListeners) > 0 {
			check.State = "findings"
			check.Findings = append(check.Findings, PostureFinding{Key: "web_coverage:unparsed", Check: check.ID, Severity: "medium", Title: "有网站在运行，但没能读出它的站点配置",
				Evidence: "发现 " + itoa(len(webListeners)) + " 个网站类监听端口，但没有从它们的配置里解析出任何站点",
				Explain:  "网站可能在容器里、由别的程序代理，或者配置放在不常见的位置。这种情况下它的访问日志也没有被发现，针对它的扫描不会被记录。",
				Steps:    []string{"让 AI 巡检一遍，它会用监听端口、进程和配置逐项核对这台机器上到底有哪些网站。", "确认后把访问日志路径填入下面的自定义日志，或在网站配置里把日志写到 /www/wwwlogs 之类的常见位置。"}})
		}
	}
	gaps := []string{}
	if p := a.webSurfaceGaps.Load(); p != nil {
		gaps = *p
	}
	unwatched := map[string][]webSurface{}
	for _, s := range surfaces {
		if !s.Watched {
			unwatched[s.AssetID] = append(unwatched[s.AssetID], s)
		}
	}
	keys := make([]string, 0, len(unwatched))
	for key := range unwatched {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		list := unwatched[key]
		names := []string{}
		for _, s := range list {
			if len(s.Names) > 0 {
				names = append(names, strings.Join(s.Names, "、"))
			} else if s.Root != "" {
				names = append(names, s.Root)
			}
		}
		title := "有网站没有被日志监视（" + itoa(len(list)) + " 个站点）"
		if len(names) > 0 {
			title = "有网站没有被日志监视：" + clipRunes(strings.Join(names, "、"), 60)
		}
		check.Findings = append(check.Findings, PostureFinding{Key: "web_coverage:" + list[0].AssetID + ":" + list[0].Config, Check: check.ID, Severity: "medium", AssetID: list[0].AssetID,
			Title: title, Evidence: "尚未核实站点与可读访问日志的对应关系：" + list[0].Config,
			Explain: "日志可能关闭、共享或无法归属。这里无法据访问日志排除异常；主机文件审计是否覆盖需另行核对。",
			Steps:   []string{"确认该网站的访问日志在哪里：通常在网站配置的 access_log 一行。", "如果日志在常见目录之外，把路径加到自定义日志里；如果是容器里的网站，需要在容器内单独部署主机代理。"}})
	}
	for _, gap := range gaps {
		check.Findings = append(check.Findings, PostureFinding{Key: "web_coverage:gap:" + gap, Check: check.ID, Severity: "low", Title: "站点清单不完整", Evidence: gap,
			Explain: "有一部分站点配置读不到，清单可能缺站点；缺了的站点等于没有被监视。",
			Steps:   []string{"让 AI 巡检一遍，用监听和进程核对缺了哪些网站。", "核对文件权限，让主机代理能读到网站配置。"}})
	}
	if len(check.Findings) == 0 {
		if len(surfaces) == 0 {
			return check
		}
		check.State = "pass"
		check.Detail = "已解析到 " + itoa(len(surfaces)) + " 个站点，对应服务的日志都在读取"
		return check
	}
	check.State = "findings"
	check.Detail = "已解析到 " + itoa(len(surfaces)) + " 个站点，另有 " + itoa(len(check.Findings)) + " 项日志覆盖问题待核对"
	return check
}

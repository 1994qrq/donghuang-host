package hostagent

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"donghuang/internal/inventory"
)

// serve answers every connection to a loopback port with handler and counts
// the connections.
func serve(t *testing.T, handler func(net.Conn)) (uint16, *atomic.Int32) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	count := &atomic.Int32{}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			count.Add(1)
			go func() {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(3 * time.Second))
				handler(c)
			}()
		}
	}()
	return uint16(l.Addr().(*net.TCPAddr).Port), count
}

func fakeRedis(reply string) func(net.Conn) {
	return func(c net.Conn) {
		if line, _ := bufio.NewReader(c).ReadString('\n'); strings.TrimSpace(line) == "PING" {
			_, _ = c.Write([]byte(reply))
		}
	}
}

func mysqlWrite(c net.Conn, seq byte, body []byte) {
	_, _ = c.Write(append([]byte{byte(len(body)), byte(len(body) >> 8), byte(len(body) >> 16), seq}, body...))
}

func mysqlRead(c net.Conn) ([]byte, byte) {
	head := make([]byte, 4)
	if _, err := io.ReadFull(c, head); err != nil {
		return nil, 0
	}
	body := make([]byte, int(head[0])|int(head[1])<<8|int(head[2])<<16)
	_, _ = io.ReadFull(c, body)
	return body, head[3]
}

// fakeMySQL speaks enough of the protocol to accept or refuse root with an
// empty password, optionally after asking for another method.
func fakeMySQL(mode string) func(net.Conn) {
	ok := []byte{0x00, 0, 0, 2, 0, 0, 0}
	denied := append([]byte{0xff, 0x15, 0x04, '#'}, "28000Access denied for user 'root'@'localhost' (using password: NO)"...)
	return func(c net.Conn) {
		if mode == "blocked" {
			mysqlWrite(c, 0, append([]byte{0xff, 0x69, 0x04}, "Host '127.0.0.1' is not allowed to connect to this MySQL server"...))
			return
		}
		greeting := append([]byte{10}, "8.0.36\x00"...)
		greeting = append(greeting, 1, 0, 0, 0)
		greeting = append(greeting, "abcdefgh\x00"...)
		greeting = append(greeting, 0xff, 0xf7, 45, 2, 0, 0xff, 0xc1, 21)
		greeting = append(greeting, make([]byte, 10)...)
		greeting = append(greeting, "ijklmnopqrst\x00caching_sha2_password\x00"...)
		mysqlWrite(c, 0, greeting)
		login, seq := mysqlRead(c)
		if len(login) < 38 || !bytes.HasPrefix(login[32:], []byte("root\x00\x00caching_sha2_password\x00")) {
			mysqlWrite(c, seq+1, denied)
			return
		}
		switch mode {
		case "empty":
			mysqlWrite(c, seq+1, ok)
		case "switch":
			mysqlWrite(c, seq+1, append([]byte{0xfe}, "mysql_native_password\x00abcdefghijklmnopqrst\x00"...))
			if answer, next := mysqlRead(c); len(answer) == 0 {
				mysqlWrite(c, next+1, ok)
			}
		default:
			mysqlWrite(c, seq+1, denied)
		}
	}
}

func fakePostgres(code uint32) func(net.Conn) {
	return func(c net.Conn) {
		head := make([]byte, 4)
		if _, err := io.ReadFull(c, head); err != nil {
			return
		}
		startup := make([]byte, binary.BigEndian.Uint32(head)-4)
		if _, err := io.ReadFull(c, startup); err != nil || !bytes.Contains(startup, []byte("user\x00postgres\x00")) {
			return
		}
		_, _ = c.Write(binary.BigEndian.AppendUint32([]byte{'R', 0, 0, 0, 8}, code))
	}
}

func fakeMongo(open bool) func(net.Conn) {
	return func(c net.Conn) {
		head := make([]byte, 16)
		if _, err := io.ReadFull(c, head); err != nil {
			return
		}
		request := make([]byte, binary.LittleEndian.Uint32(head)-16)
		if _, err := io.ReadFull(c, request); err != nil || !bytes.Contains(request, []byte("listDatabases")) {
			return
		}
		float := func(v float64) []byte { return binary.LittleEndian.AppendUint64(nil, math.Float64bits(v)) }
		elements := bytes.Join([][]byte{bsonElement(0x04, "databases", []byte{5, 0, 0, 0, 0}), bsonElement(0x01, "ok", float(1))}, nil)
		if !open {
			message := "command listDatabases requires authentication\x00"
			elements = bytes.Join([][]byte{bsonElement(0x01, "ok", float(0)), bsonElement(0x02, "errmsg", append(binary.LittleEndian.AppendUint32(nil, uint32(len(message))), message...)), bsonElement(0x10, "code", []byte{13, 0, 0, 0})}, nil)
		}
		doc := append(binary.LittleEndian.AppendUint32(nil, uint32(len(elements)+5)), elements...)
		doc = append(doc, 0)
		reply := binary.LittleEndian.AppendUint32(nil, uint32(16+5+len(doc)))
		for _, v := range []uint32{7, 1, 2013, 0} {
			reply = binary.LittleEndian.AppendUint32(reply, v)
		}
		_, _ = c.Write(append(append(reply, 0), doc...))
	}
}

func httpPort(t *testing.T, server *httptest.Server) uint16 {
	t.Helper()
	u, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	port, _ := strconv.Atoi(u.Port())
	return uint16(port)
}

func TestDataStoresAreAskedWithoutAPassword(t *testing.T) {
	elastic := func(status int, body string) uint16 {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))
		}))
		t.Cleanup(server.Close)
		return httpPort(t, server)
	}
	silent, _ := serve(t, func(c net.Conn) { _, _ = io.Copy(io.Discard, c) })
	closed, _ := serve(t, func(net.Conn) {})
	for name, tc := range map[string]struct {
		kind    string
		handler func(net.Conn)
		port    uint16
		want    string
	}{
		"redis without a password":         {kind: "redis", handler: fakeRedis("+PONG\r\n"), want: "open"},
		"redis with requirepass":           {kind: "redis", handler: fakeRedis("-NOAUTH Authentication required.\r\n"), want: "auth"},
		"redis behind TLS":                 {kind: "redis", port: closed, want: "unknown"},
		"mysql root with no password":      {kind: "mysql", handler: fakeMySQL("empty"), want: "open"},
		"mysql root, other method":         {kind: "mysql", handler: fakeMySQL("switch"), want: "open"},
		"mysql root with a password":       {kind: "mysql", handler: fakeMySQL("password"), want: "auth"},
		"mariadb refusing this address":    {kind: "mariadb", handler: fakeMySQL("blocked"), want: "auth"},
		"mysql that says nothing":          {kind: "mysql", port: silent, want: "unknown"},
		"postgres trusting local sessions": {kind: "postgresql", handler: fakePostgres(0), want: "open"},
		"postgres asking for a password":   {kind: "postgresql", handler: fakePostgres(10), want: "auth"},
		"mongodb without authorization":    {kind: "mongodb", handler: fakeMongo(true), want: "open"},
		"mongodb with authorization":       {kind: "mongodb", handler: fakeMongo(false), want: "auth"},
		"elasticsearch without security":   {kind: "elasticsearch", port: elastic(200, `{"name":"n1","cluster_name":"shop"}`), want: "open"},
		"elasticsearch with security":      {kind: "elasticsearch", port: elastic(401, `{"error":"security_exception"}`), want: "auth"},
		"something else on that port":      {kind: "elasticsearch", port: elastic(200, `<html>hello</html>`), want: "unknown"},
	} {
		port := tc.port
		if tc.handler != nil {
			port, _ = serve(t, tc.handler)
		}
		if got := probeStore(tc.kind, "127.0.0.1", port); got != tc.want {
			t.Errorf("%s: %s", name, got)
		}
	}
}

func store(id, exe string, port uint16, scope string, start string) inventory.Asset {
	return inventory.Asset{ID: id, Protocol: "tcp", Address: "127.0.0.1", Port: port, BindScope: scope, ObservedType: "unknown", Processes: []inventory.Process{{PID: int(port), Executable: exe, StartTicks: start}}}
}

func TestStoresWithoutAPasswordAreFindingsAndAreNotAskedTooOften(t *testing.T) {
	redis, redisAsked := serve(t, fakeRedis("+PONG\r\n"))
	mysql, mysqlAsked := serve(t, fakeMySQL("empty"))
	postgres, _ := serve(t, fakePostgres(10))
	a := postureAgent(t, map[string]string{"etc/ssh/sshd_config": sshdMain, "etc/redis/redis.conf": "", "etc/init.d/redis-server": ""},
		store("redis", "/usr/bin/redis-server", redis, "loopback", "100"), store("mysql", "/usr/sbin/mysqld", mysql, "all_interfaces", "200"), store("pg", "/usr/lib/postgresql/16/bin/postgres", postgres, "loopback", "300"),
		store("cache", "/usr/bin/memcached", 11211, "loopback", "400"))
	if check := postureOf(a, "store_auth"); check.State != "unknown" || !strings.Contains(check.Detail, "当前没有进行") || redisAsked.Load() != 0 {
		t.Fatalf("a fixture's directory is not a host to connect to: %+v", check)
	}
	a.localProbes = true
	now := time.Now()
	a.collectPosture(context.Background(), now, false)
	check := postureOf(a, "store_auth")
	if check.State != "fail" || len(check.Findings) != 2 {
		t.Fatalf("%+v", check)
	}
	byKey := map[string]PostureFinding{}
	for _, f := range check.Findings {
		byKey[f.Key] = f
	}
	cache := byKey["store_auth:redis:"+itoa(int(redis))]
	if cache.Severity != "medium" || !strings.Contains(cache.Title, "Redis 不需要密码") || !strings.Contains(cache.Explain, "只对本机开放") || len(cache.Commands) != 2 || !strings.Contains(cache.Commands[0], "requirepass") {
		t.Fatalf("%+v", cache)
	}
	db := byKey["store_auth:mysql:"+itoa(int(mysql))]
	if db.Severity != "high" || !strings.Contains(db.Title, "root 账号没有密码") || !strings.Contains(db.Explain, "不只对本机开放") || db.AssetID != "mysql" {
		t.Fatalf("%+v", db)
	}
	if strings.Contains(db.Evidence, "127.0.0.1") {
		t.Fatal("evidence goes to the assistant and carries no address")
	}

	// A login attempt is not repeated every minute: MySQL is asked again only
	// when it restarts or the owner asks. Redis is asked again after a while.
	a.collectPosture(context.Background(), now.Add(time.Minute), false)
	a.collectPosture(context.Background(), now.Add(2*time.Hour), false)
	if mysqlAsked.Load() != 1 || redisAsked.Load() != 2 {
		t.Fatalf("mysql asked %d times, redis %d", mysqlAsked.Load(), redisAsked.Load())
	}
	a.mu.Lock()
	a.inventory.Assets[1].Processes[0].StartTicks = "201"
	a.mu.Unlock()
	a.collectPosture(context.Background(), now.Add(2*time.Hour+time.Minute), false)
	if mysqlAsked.Load() != 2 {
		t.Fatal("a restarted database is asked again")
	}
	a.collectPosture(context.Background(), now.Add(2*time.Hour+2*time.Minute), true)
	if mysqlAsked.Load() != 3 {
		t.Fatal("重新检查 asks everything again")
	}

	// The owner can turn the asking off.
	a.mu.Lock()
	a.config.Sensors.NoLocalProbes = true
	a.mu.Unlock()
	a.collectPosture(context.Background(), now.Add(3*time.Hour), true)
	if check = postureOf(a, "store_auth"); check.State != "unknown" || mysqlAsked.Load() != 3 {
		t.Fatalf("%+v", check)
	}
}

func TestAccountsWithoutAPassword(t *testing.T) {
	files := map[string]string{
		"etc/ssh/sshd_config": sshdMain,
		"etc/passwd":          "root:x:0:0::/root:/bin/bash\ndevuser:x:1000:1000::/home/devuser:/bin/bash\nghost:x:1001:1001::/home/ghost:/bin/sh\nsync:x:4:65534::/bin:/bin/sync\ndaemon:x:1:1::/usr/sbin:/usr/sbin/nologin\n",
		"etc/shadow":          "root:*:19000::::::\ndevuser:$y$j9T$salt$hashhashhash:19000::::::\nghost::19000::::::\nsync::19000::::::\ndaemon::19000::::::\n",
	}
	a := postureAgent(t, files)
	check := postureOf(a, "empty_password")
	if check.State != "fail" || len(check.Findings) != 1 {
		t.Fatalf("%+v", check)
	}
	f := check.Findings[0]
	if f.Severity != "medium" || f.Title != "1 个账号没有设置密码" || len(f.Items) != 1 || f.Items[0] != "ghost" || strings.Contains(f.Evidence+f.Title+f.Explain, "ghost") {
		t.Fatalf("the name is shown to the owner only: %+v", f)
	}
	b, _ := json.Marshal(check)
	if strings.Contains(string(b), "hashhashhash") || strings.Contains(string(b), "$y$") {
		t.Fatal("a password hash left the reader")
	}

	files["etc/ssh/sshd_config"] = sshdMain + "PermitEmptyPasswords yes\n"
	files["etc/shadow"] = "root::19000::::::\n"
	a = postureAgent(t, files)
	if f = postureOf(a, "empty_password").Findings[0]; f.Severity != "high" || !strings.Contains(f.Evidence, "PermitEmptyPasswords yes") || !strings.Contains(f.Steps[0], "PermitEmptyPasswords") {
		t.Fatalf("%+v", f)
	}

	files["etc/shadow"] = "root:*:19000::::::\ndevuser:!:19000::::::\n"
	if check = postureOf(postureAgent(t, files), "empty_password"); check.State != "pass" {
		t.Fatalf("%+v", check)
	}
	delete(files, "etc/shadow")
	if check = postureOf(postureAgent(t, files), "empty_password"); check.State != "unknown" {
		t.Fatalf("no shadow file read is not a pass: %+v", check)
	}
}

func TestWebServerIsAskedForWhatScannersAskFor(t *testing.T) {
	asked := &atomic.Int32{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		switch {
		case r.URL.Path == "/.git/HEAD":
			_, _ = w.Write([]byte("ref: refs/heads/main\n"))
		case r.URL.Path == "/.env":
			_, _ = w.Write([]byte("APP_ENV=production\nDB_PASSWORD=not-a-real-one\n"))
		case r.URL.Path == "/backup.zip":
			_, _ = w.Write([]byte("PK\x03\x04\x14\x00\x00\x00"))
		case r.URL.Path == "/uploads/":
			_, _ = w.Write([]byte("<html>\n<head><title>Index of /uploads/</title></head>\n<body><h1>Index of /uploads/</h1>"))
		case r.URL.Path == "/info.php":
			_, _ = w.Write([]byte("<!DOCTYPE html><html><head><style>body {background-color: #fff;}</style><title>PHP 8.3.6 - phpinfo()</title></head>"))
		case r.URL.Path == "/db.sql" && r.Host == "shop.example.com":
			_, _ = w.Write([]byte("-- MySQL dump 10.13\nCREATE TABLE users (id int);\n"))
		default:
			// A single-page application answers 200 to everything.
			_, _ = w.Write([]byte("<!doctype html><html><head><title>shop</title></head><body>APP_ENV=nope phpinfo()</body></html>"))
		}
	}))
	t.Cleanup(server.Close)
	port := httpPort(t, server)
	site := inventory.Asset{ID: "site", Protocol: "tcp", Address: "0.0.0.0", Port: port, BindScope: "all_interfaces", ObservedType: "nginx", Processes: []inventory.Process{{PID: 80, Executable: "/usr/sbin/nginx"}}}
	a := postureAgent(t, map[string]string{
		"etc/ssh/sshd_config":          sshdMain,
		"etc/nginx/nginx.conf":         "http {\n  include /etc/nginx/sites-enabled/*;\n}\n",
		"etc/nginx/sites-enabled/shop": "server {\n  listen 80;\n  server_name shop.example.com _ *.wild.example.com;\n  # autoindex on;\n  location /uploads/ {\n    autoindex on;\n  }\n}\n",
	}, site, store("redis", "/usr/bin/redis-server", 1, "loopback", "1"))
	// Before anything is asked, only what the configuration says is known.
	if check := postureOf(a, "web_exposure"); len(check.Findings) != 1 || check.Findings[0].Key != "web_exposure:listing_config" || strings.Contains(check.Findings[0].Explain, "试了") || asked.Load() != 0 {
		t.Fatalf("%+v", check)
	}
	a.localProbes = true
	now := time.Now()
	a.collectPosture(context.Background(), now, false)
	check := postureOf(a, "web_exposure")
	found := map[string]PostureFinding{}
	for _, f := range check.Findings {
		found[f.Key] = f
	}
	prefix := "web_exposure:" + itoa(int(port)) + ":"
	if check.State != "fail" || len(found) != 5 {
		t.Fatalf("%+v", check)
	}
	if f := found[prefix+"phpinfo"]; f.Severity != "medium" || len(f.Items) != 1 || f.Items[0] != "/info.php" {
		t.Fatalf("the page is told by its title, not by the word appearing in a page: %+v", f)
	}
	if f := found[prefix+"git"]; f.Severity != "high" || len(f.Items) != 1 || f.Items[0] != "/.git/HEAD" || f.AssetID != "site" {
		t.Fatalf("%+v", f)
	}
	if f := found[prefix+"env"]; f.Severity != "high" || !strings.Contains(f.Title, ".env") {
		t.Fatalf("%+v", f)
	}
	if f := found[prefix+"backup"]; len(f.Items) != 2 || f.Items[0] != "/backup.zip" || f.Items[1] != "shop.example.com/db.sql" {
		t.Fatalf("a file only one site name serves is found under that name: %+v", f)
	}
	if f := found[prefix+"listing"]; f.Severity != "medium" || f.Items[0] != "/uploads/" {
		t.Fatalf("%+v", f)
	}
	requests := asked.Load()
	if want := int32(1 + 2*len(webProbes)); requests != want {
		t.Fatalf("%d requests, want %d: once as itself and once as the one usable site name", requests, want)
	}
	// Not again for hours, unless asked.
	a.collectPosture(context.Background(), now.Add(time.Hour), false)
	if asked.Load() != requests {
		t.Fatal("asked again within the refresh period")
	}
	a.collectPosture(context.Background(), now.Add(7*time.Hour), false)
	if asked.Load() != 2*requests {
		t.Fatal("not asked again after the refresh period")
	}

	// The log reader sees these requests come from this host and does not
	// call the check a scanner; the same request from elsewhere still is one.
	stamp := time.Now().Format("02/Jan/2006:15:04:05 -0700")
	line := func(source, path string) []byte {
		return []byte(fmt.Sprintf(`%s - - [%s] "GET %s HTTP/1.1" 200 21 "-" "Donghuang-Posture/1"`, source, stamp, path))
	}
	noteOwnProbes(time.Now())
	if ev, ok := parseWebLine(line("127.0.0.1", "/.git/HEAD"), "auto", time.Now()); !ok || ev.Pattern != "" || ev.Kind != "web_access" || ev.Category != "self_check" {
		t.Fatalf("%+v", ev)
	}
	if ev, _ := parseWebLine(line("203.0.113.139", "/.git/HEAD"), "auto", time.Now()); ev.Pattern != "sensitive_probe_path" {
		t.Fatalf("%+v", ev)
	}
	if ev, _ := parseWebLine(line("127.0.0.1", "/.git/config"), "auto", time.Now()); ev.Pattern != "sensitive_probe_path" {
		t.Fatalf("a path the check does not ask for: %+v", ev)
	}
	if ev, _ := parseWebLine(line("127.0.0.1", "/.git/HEAD"), "auto", time.Now().Add(10*time.Minute)); ev.Pattern != "sensitive_probe_path" {
		t.Fatalf("long after the check: %+v", ev)
	}
}

// The walk of a process that was stopped right after it is read by the next one.
func TestAWalkBeforeARestartIsStillOurs(t *testing.T) {
	forget := func() {
		ownProbes.Lock()
		ownProbes.until = nil
		ownProbes.Unlock()
	}
	forget()
	t.Cleanup(forget)
	a := postureAgent(t, nil)
	line := []byte(fmt.Sprintf(`127.0.0.1 - - [%s] "GET /.git/HEAD HTTP/1.1" 404 21 "-" "-"`, time.Now().Add(-2*time.Second).Format("02/Jan/2006:15:04:05 -0700")))
	stopped, stop := context.WithCancel(context.Background())
	stop()
	for _, probes := range []bool{false, true} {
		a.localProbes = probes
		a.MonitorWebLogs(stopped, t.TempDir())
		if ev, _ := parseWebLine(line, "auto", time.Now()); (ev.Category == "self_check") != probes {
			t.Fatalf("probes %v: %+v", probes, ev)
		}
	}
}

func TestDirectoryListingInTheConfigurationAlone(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) }))
	t.Cleanup(server.Close)
	site := inventory.Asset{ID: "site", Protocol: "tcp", Address: "127.0.0.1", Port: httpPort(t, server), BindScope: "all_interfaces", ObservedType: "apache", Processes: []inventory.Process{{PID: 80, Executable: "/usr/sbin/apache2"}}}
	a := postureAgent(t, map[string]string{
		"etc/ssh/sshd_config":      sshdMain,
		"etc/apache2/apache2.conf": "<Directory /var/www/>\n\tOptions Indexes FollowSymLinks\n\tAllowOverride None\n</Directory>\n<Directory /srv/>\n\tOptions -Indexes\n</Directory>\n",
	}, site)
	a.localProbes = true
	a.collectPosture(context.Background(), time.Now(), true)
	check := postureOf(a, "web_exposure")
	if check.State != "fail" || len(check.Findings) != 1 || check.Findings[0].Key != "web_exposure:listing_config" || check.Findings[0].Severity != "low" || len(check.Findings[0].Items) != 1 || !strings.Contains(check.Findings[0].Items[0], "apache2.conf 第 2 行") {
		t.Fatalf("%+v", check)
	}

	// Nothing wrong and nothing configured: a pass that says what was tried.
	b := postureAgent(t, map[string]string{"etc/ssh/sshd_config": sshdMain}, site)
	b.localProbes = true
	b.collectPosture(context.Background(), time.Now(), true)
	if check = postureOf(b, "web_exposure"); check.State != "pass" || !strings.Contains(check.Detail, itoa(len(webProbes))+" 个地址") {
		t.Fatalf("%+v", check)
	}
	// A web server that cannot be reached is not a pass.
	server.Close()
	b.collectPosture(context.Background(), time.Now(), true)
	if check = postureOf(b, "web_exposure"); check.State != "unknown" || !strings.Contains(check.Detail, "没能连上") {
		t.Fatalf("%+v", check)
	}
}

func TestSharesOpenToAnyone(t *testing.T) {
	files := map[string]string{
		"etc/ssh/sshd_config": sshdMain,
		"etc/exports":         "# shares\n/srv/public *(rw,sync,no_root_squash)\n/srv/team 192.168.1.0/24(rw) 10.0.0.9(ro)\n/srv/readonly 192.168.1.0/24(rw) *(ro)\n/srv/bare\n",
		"etc/samba/smb.conf":  "[global]\n  map to guest = bad user\n[printers]\n  guest ok = yes\n[drop]\n  path = /srv/drop\n  guest ok = yes\n  read only = no\n[staff]\n  path = /srv/staff\n  valid users = @staff\n; [old]\n;  guest ok = yes\n",
		"etc/vsftpd.conf":     "listen=YES\n#anonymous_enable=NO\nanonymous_enable=YES\nlocal_enable=YES\n",
		"etc/rsyncd.conf":     "uid = nobody\n[mirror]\n  path = /srv/mirror\n  read only = yes\n[private]\n  path = /srv/private\n  auth users = backup\n  secrets file = /etc/rsyncd.secrets\n",
	}
	kernel := func(port uint16, scope string) inventory.Asset {
		return inventory.Asset{ID: "p" + itoa(int(port)), Protocol: "tcp", Port: port, BindScope: scope, ObservedType: "unknown", Processes: []inventory.Process{}}
	}
	a := postureAgent(t, files, kernel(2049, "all_interfaces"), kernel(445, "all_interfaces"), kernel(21, "all_interfaces"), kernel(873, "loopback"),
		listener("docker", "/usr/bin/dockerd", 2375, "all_interfaces"))
	check := postureOf(a, "open_share")
	titles := map[string]string{}
	for _, f := range check.Findings {
		titles[f.Title] = f.Severity
	}
	want := map[string]string{
		"NFS 把目录 /srv/public 共享给了任何机器":   "high",
		"NFS 把目录 /srv/readonly 共享给了任何机器": "medium",
		"NFS 把目录 /srv/bare 共享给了任何机器":     "medium",
		"文件共享「drop」不用账号就能访问":             "high",
		"FTP 允许匿名登录":                     "medium",
		"rsync 模块「mirror」不用账号就能访问":       "low",
		"Docker 的管理接口开在网络端口上（2375）":      "high",
	}
	if check.State != "fail" || len(titles) != len(want) {
		t.Fatalf("%+v", titles)
	}
	for title, severity := range want {
		if titles[title] != severity {
			t.Errorf("%s: %q", title, titles[title])
		}
	}
	for _, f := range check.Findings {
		if len(f.Key) > 96 || len(f.Steps) == 0 {
			t.Errorf("%+v", f)
		}
	}
	// A configuration nobody is serving is not a finding.
	if check = postureOf(postureAgent(t, files), "open_share"); check.State != "pass" {
		t.Fatalf("%+v", check)
	}
}

func TestTheChecksOwnRequestsAreNeitherProbesNorAnErrorBurst(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("production log cursor uses Linux inode identity; covered by native VM test")
	}
	root := t.TempDir()
	name := filepath.Join(root, "var/log/site.log")
	_ = os.MkdirAll(filepath.Dir(name), 0700)
	_ = os.WriteFile(name, []byte("previous content\n"), 0600)
	c := DefaultConfig()
	c.Sensors.LearningSeconds = 0
	c.Sensors.ManualLogs = []LogSource{{Path: "/var/log/site.log", AssetID: "web", Format: "auto"}}
	a, err := New(c, t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	if err = a.InitSensors(root); err != nil {
		t.Fatal(err)
	}
	a.inventory = inventory.Snapshot{CollectedAt: time.Now(), Assets: []inventory.Asset{{ID: "web", Namespace: "host", Protocol: "tcp", Port: 8080, ObservedType: "unknown", BindScope: "all_interfaces"}}}
	a.readWebLogs(context.Background(), root)
	write := func(source string) {
		f, e := os.OpenFile(name, os.O_APPEND|os.O_WRONLY, 0600)
		if e != nil {
			t.Fatal(e)
		}
		defer f.Close()
		for _, probe := range webProbes {
			fmt.Fprintf(f, "%s - - [%s] \"GET %s HTTP/1.1\" 404 0 \"-\" \"Donghuang-Posture/1\"\n", source, time.Now().Format("02/Jan/2006:15:04:05 -0700"), probe.path)
		}
	}
	noteOwnProbes(time.Now())
	write("127.0.0.1")
	a.readWebLogs(context.Background(), root)
	if len(a.state.Alerts) != 0 || len(a.state.Sensors.Clients) != 0 {
		t.Fatalf("the check reported itself: %+v", a.state.Alerts)
	}
	write("203.0.113.139")
	a.readWebLogs(context.Background(), root)
	kinds := map[string]bool{}
	for _, alert := range a.state.Alerts {
		kinds[alert.Kind] = alert.Source == "203.0.113.139"
	}
	if !kinds["web_probe"] || !kinds["web_error_burst"] {
		t.Fatalf("the same requests from elsewhere are a scan: %+v", a.state.Alerts)
	}
}

// The check does not always reach the site through 127.0.0.1. Where a site
// listens on a real interface the kernel sends it out of that interface, and
// the log shows this machine's own address — which once every twenty minutes
// read exactly like a LAN scanner walking the same list of paths.
func TestTheChecksOwnRequestsArriveFromThisMachinesOwnAddress(t *testing.T) {
	local := map[netip.Addr]bool{netip.MustParseAddr("172.19.13.131"): true}
	now := time.Now()
	query := noteOwnProbes(now)

	if !selfRequestFrom(netip.MustParseAddr("172.19.13.131"), local, "/.git/HEAD", now) {
		t.Fatal("the walk over this host's own address is still read as a stranger")
	}
	if !selfRequestFrom(netip.MustParseAddr("172.19.13.131"), local, "/"+query, now) {
		t.Fatal("the walk's own root request is not recognised")
	}
	// The bare root is what every visitor asks for. Excusing it would hide a
	// real visitor's traffic from this host for the whole window.
	noteOwnPath("/", now)
	if selfRequestFrom(netip.MustParseAddr("172.19.13.131"), local, "/", now) {
		t.Fatal("a bare / from this host was excused")
	}
	// A request from elsewhere with the product's user agent copied into it is
	// still a stranger: the address is what cannot be faked from outside.
	if selfRequestFrom(netip.MustParseAddr("203.0.113.139"), local, "/.git/HEAD", now) {
		t.Fatal("a remote source was excused by its user agent")
	}
	// The local address alone does not excuse a path the product never asks
	// for: the owner may run a crawler here.
	if selfRequestFrom(netip.MustParseAddr("172.19.13.131"), local, "/.git/config", now) {
		t.Fatal("a local client was excused for a path the check does not ask for")
	}
	// A 172./10. address that is not this machine is the LAN, not this host.
	if selfRequestFrom(netip.MustParseAddr("172.19.13.200"), local, "/.git/HEAD", now) {
		t.Fatal("another machine on the LAN was excused as this host")
	}

	// End to end through the log reader: the same 404s the walk produces.
	if runtime.GOOS != "linux" {
		t.Skip("production log cursor uses Linux inode identity; covered by native VM test")
	}
	root := t.TempDir()
	name := filepath.Join(root, "var/log/site.log")
	_ = os.MkdirAll(filepath.Dir(name), 0700)
	_ = os.WriteFile(name, []byte("previous content\n"), 0600)
	c := DefaultConfig()
	c.Sensors.LearningSeconds = 0
	c.Sensors.ManualLogs = []LogSource{{Path: "/var/log/site.log", AssetID: "web", Format: "auto"}}
	a, err := New(c, t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	if err = a.InitSensors(root); err != nil {
		t.Fatal(err)
	}
	a.inventory = inventory.Snapshot{CollectedAt: now, Assets: []inventory.Asset{{ID: "web", Namespace: "host", Protocol: "tcp", Port: 8080, ObservedType: "unknown", BindScope: "all_interfaces"}}}
	a.readWebLogs(context.Background(), root)
	write := func(source, query string) {
		f, e := os.OpenFile(name, os.O_APPEND|os.O_WRONLY, 0600)
		if e != nil {
			t.Fatal(e)
		}
		defer f.Close()
		for _, probe := range webProbes {
			path := probe.path
			if path == "/" {
				path += query
			}
			fmt.Fprintf(f, "%s - - [%s] \"GET %s HTTP/1.1\" 404 0 \"-\" \"Donghuang-Posture/1\"\n", source, time.Now().Format("02/Jan/2006:15:04:05 -0700"), path)
		}
	}
	ifaces, err := net.InterfaceAddrs()
	if err != nil {
		t.Skip("cannot enumerate this machine's addresses")
	}
	own := ""
	for _, a := range ifaces {
		// Any non-loopback IPv4 will do; which range it sits in changes
		// nothing about the rule, and filtering by range only made the test
		// skip itself silently on most machines.
		prefix, e := netip.ParsePrefix(a.String())
		if e == nil && prefix.Addr().Is4() && !prefix.Addr().IsLoopback() {
			own = prefix.Addr().String()
			break
		}
	}
	if own == "" {
		t.Skip("no non-loopback IPv4 on this machine to stand in for the host's own address")
	}
	{
		query := noteOwnProbes(time.Now())
		if query == "" {
			t.Fatal("the walk must mark its root request with a per-run nonce")
		}
		write(own, query)
		a.readWebLogs(context.Background(), root)
		for _, alert := range a.state.Alerts {
			if alert.Source == own {
				t.Fatalf("the check reported itself from %s: %+v", own, alert)
			}
		}
	}
}

// A login being guessed is its own event, not lumped in with page probing.
func TestRepeatedFailedLoginsAreTheirOwnEvent(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("production log cursor uses Linux inode identity; covered by native VM test")
	}
	root := t.TempDir()
	name := filepath.Join(root, "var/log/site.log")
	_ = os.MkdirAll(filepath.Dir(name), 0700)
	_ = os.WriteFile(name, []byte("previous content\n"), 0600)
	c := DefaultConfig()
	c.Sensors.LearningSeconds = 0
	c.Sensors.ManualLogs = []LogSource{{Path: "/var/log/site.log", AssetID: "web", Format: "auto"}}
	a, err := New(c, t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	if err = a.InitSensors(root); err != nil {
		t.Fatal(err)
	}
	a.inventory = inventory.Snapshot{CollectedAt: time.Now(), Assets: []inventory.Asset{{ID: "web", Namespace: "host", Protocol: "tcp", Port: 8080, ObservedType: "unknown", BindScope: "all_interfaces"}}}
	a.readWebLogs(context.Background(), root)
	write := func(source, path string, status int) {
		f, e := os.OpenFile(name, os.O_APPEND|os.O_WRONLY, 0600)
		if e != nil {
			t.Fatal(e)
		}
		defer f.Close()
		fmt.Fprintf(f, "%s - - [%s] \"POST %s HTTP/1.1\" %d 0 \"-\" \"Mozilla/5.0\"\n", source, time.Now().Format("02/Jan/2006:15:04:05 -0700"), path, status)
	}
	// Ordinary wrong passwords from a person: a few, not a program.
	for i := 0; i < 4; i++ {
		write("203.0.113.7", "/login", 401)
	}
	a.readWebLogs(context.Background(), root)
	for _, alert := range a.state.Alerts {
		if alert.Kind == "web_login_failure" {
			t.Fatalf("four refusals are a person, not a program: %+v", alert)
		}
	}
	// A program trying passwords: many in a row.
	for i := 0; i < 30; i++ {
		write("198.51.100.9", "/api/login", 401)
	}
	a.readWebLogs(context.Background(), root)
	seen := map[string]string{}
	for _, alert := range a.state.Alerts {
		if alert.Kind == "web_login_failure" {
			seen[alert.Source] = alert.Severity
		}
	}
	if severity := seen["198.51.100.9"]; severity == "" {
		t.Fatalf("thirty refusals in a minute are a password being guessed: %+v", a.state.Alerts)
	}
	if _, wrong := seen["203.0.113.7"]; wrong {
		t.Fatal("the person who mistyped was flagged too")
	}
}

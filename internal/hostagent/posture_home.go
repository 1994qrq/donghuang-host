package hostagent

import (
	"os"
	"path"
	"regexp"
	"strings"

	"donghuang/internal/inventory"
)

// Where this host keeps a service. The same database is configured in one
// file on Debian, in another on Red Hat's descendants and in a third when a
// panel such as 宝塔 built it, and it is restarted under different names.
// Advice that names a file the owner does not have is worse than none: they
// create it, nothing changes, and the port stays open. So a path is only named
// when it was seen on this host, and a restart command only when the unit or
// the start script behind the running program is known.

// panelRoot is where 宝塔 (and its international edition) installs services.
const panelRoot = "/www/server/"

// storeProgram identifies the running program behind a data store.
type storeProgram struct{ kind, exe, unit string }

// storeHome is what was found for one program. Empty means not found, and the
// advice then speaks about the file by its usual name.
type storeHome struct {
	config  string
	restart string
	panel   bool
}

var (
	storeConfigs = map[string][]string{
		"redis":      {"/etc/redis/redis.conf", "/etc/redis.conf"},
		"mysql":      {"/etc/mysql/mysql.conf.d/mysqld.cnf", "/etc/my.cnf.d/mysql-server.cnf", "/etc/my.cnf"},
		"mariadb":    {"/etc/mysql/mariadb.conf.d/50-server.cnf", "/etc/my.cnf.d/mariadb-server.cnf", "/etc/my.cnf.d/server.cnf", "/etc/my.cnf"},
		"postgresql": {"/var/lib/pgsql/data/postgresql.conf"},
		"mongodb":    {"/etc/mongod.conf"},
		"memcached":  {"/etc/memcached.conf", "/etc/sysconfig/memcached"},
	}
	panelConfigs = map[string][]string{
		"redis":      {panelRoot + "redis/redis.conf"},
		"mysql":      {"/etc/my.cnf"},
		"mariadb":    {"/etc/my.cnf"},
		"postgresql": {panelRoot + "pgsql/data/postgresql.conf"},
		"mongodb":    {panelRoot + "mongodb/config.conf"},
	}
	// storeUnits are the name stems a store's own unit starts with. Any other
	// unit (a panel, a user session, a container engine) merely contains it,
	// and restarting that would take down more than the store.
	storeUnits = map[string][]string{
		"redis": {"redis", "valkey"}, "mysql": {"mysql"}, "mariadb": {"mariadb", "mysql"}, "postgresql": {"postgresql"},
		"mongodb": {"mongod"}, "memcached": {"memcached"}, "etcd": {"etcd"}, "elasticsearch": {"elasticsearch"},
	}
	storeScripts = map[string][]string{
		"redis": {"redis", "redis-server"}, "mysql": {"mysqld", "mysql"}, "mariadb": {"mysqld", "mysql", "mariadb"},
		"postgresql": {"pgsql", "postgresql"}, "mongodb": {"mongodb", "mongod"}, "memcached": {"memcached"},
	}
	plainUnit      = regexp.MustCompile(`^[A-Za-z0-9@_.-]{1,80}\.service$`)
	debianPostgres = regexp.MustCompile(`^/usr/lib/postgresql/([0-9.]{1,6})/bin/`)
	redhatPostgres = regexp.MustCompile(`^/usr/pgsql-([0-9.]{1,6})/bin/`)
)

func storeProgramOf(kind string, asset inventory.Asset) storeProgram {
	for _, p := range asset.Processes {
		exe := strings.TrimSuffix(p.Executable, " (deleted)")
		if dataStoreBinaries[path.Base(exe)] == kind {
			return storeProgram{kind, exe, p.Unit}
		}
	}
	if len(asset.Processes) > 0 {
		return storeProgram{kind, strings.TrimSuffix(asset.Processes[0].Executable, " (deleted)"), asset.Processes[0].Unit}
	}
	return storeProgram{kind: kind}
}

// storeProgramsLocked lists the data stores whose files are worth looking for.
func (a *Agent) storeProgramsLocked() []storeProgram {
	out := []storeProgram{}
	for _, asset := range a.inventory.Assets {
		kind, published := dataStoreOf(asset)
		if kind == "" || published {
			continue
		}
		p, known := storeProgramOf(kind, asset), false
		for _, seen := range out {
			known = known || seen == p
		}
		if !known && len(out) < 16 {
			out = append(out, p)
		}
	}
	return out
}

// hostFileExists reports a regular file below the sensor root, following the
// absolute links real systems are full of.
func hostFileExists(root, name string) bool {
	fs, err := os.OpenRoot(root)
	if err != nil {
		return false
	}
	defer fs.Close()
	info, err := fs.Stat(hostRel(resolveHost(fs, name, true)))
	return err == nil && info.Mode().IsRegular()
}

func readStoreHomes(root string, programs []storeProgram) map[storeProgram]storeHome {
	out := make(map[storeProgram]storeHome, len(programs))
	for _, p := range programs {
		home := storeHome{panel: strings.HasPrefix(p.exe, panelRoot)}
		configs := storeConfigs[p.kind]
		if home.panel {
			configs = panelConfigs[p.kind]
		} else if m := debianPostgres.FindStringSubmatch(p.exe); m != nil {
			configs = []string{"/etc/postgresql/" + m[1] + "/main/postgresql.conf"}
		} else if m := redhatPostgres.FindStringSubmatch(p.exe); m != nil {
			configs = []string{"/var/lib/pgsql/" + m[1] + "/data/postgresql.conf"}
		}
		for _, name := range configs {
			if hostFileExists(root, name) {
				home.config = name
				break
			}
		}
		if plainUnit.MatchString(p.unit) && !home.panel {
			for _, stem := range storeUnits[p.kind] {
				if strings.HasPrefix(p.unit, stem) {
					home.restart = "sudo systemctl restart " + strings.TrimSuffix(p.unit, ".service")
				}
			}
		}
		// A service started by its script is unknown to systemd, which would
		// start a second one next to it.
		if home.restart == "" {
			for _, name := range storeScripts[p.kind] {
				if hostFileExists(root, "/etc/init.d/"+name) {
					home.restart = "sudo /etc/init.d/" + name + " restart"
					break
				}
			}
		}
		out[p] = home
	}
	return out
}

// restartText is the end of a sentence that began with an edit.
func (h storeHome) restartText(name string) string {
	switch {
	case h.restart == "":
		return "保存后重启 " + name
	case h.panel:
		return "保存后运行 " + h.restart + "（或者在宝塔面板的软件商店里重启它）"
	}
	return "保存后运行 " + h.restart
}

// localOnlyText says how to make a store listen on this machine alone.
func localOnlyText(kind string, h storeHome) string {
	file := h.config
	if file == "" {
		file = dataStores[kind].file
	}
	set := dataStores[kind].set
	if h.config == "/etc/sysconfig/memcached" {
		set = "把 OPTIONS 一行改成 OPTIONS=\"-l 127.0.0.1\""
	}
	return "在 " + file + " 里" + set + "，" + h.restartText(dataStores[kind].name)
}

const checkAgain = "点「重新检查」。"

// storeAuthAdvice says how to make a store ask for a password, with commands only
// where the files they touch were seen.
func storeAuthAdvice(kind string, h storeHome) (steps, commands []string) {
	switch kind {
	case "redis":
		first := "先想好：设了密码以后，用 Redis 的程序（通常是网站）也要填上同一个密码，否则它会连不上。"
		if h.config == "" || h.restart == "" {
			return []string{first, "在 Redis 的配置文件（通常叫 redis.conf）最后加一行 requirepass，空一格写上一个又长又乱的密码，然后重启 Redis。", "把这个密码填进网站配置里 Redis 密码那一项。", checkAgain}, nil
		}
		return []string{first,
				"运行第一条命令：生成一个又长又乱的密码，写在 " + h.config + " 的最后一行。第二条命令重启 Redis 让它生效。",
				"查看刚才生成的密码：sudo tail -n 1 " + h.config + "，把它填进网站配置里 Redis 密码那一项。", checkAgain},
			[]string{`echo "requirepass $(openssl rand -hex 24)" | sudo tee -a ` + h.config + ` > /dev/null`, h.restart}
	case "mysql", "mariadb":
		if h.panel {
			return []string{"在宝塔面板的「数据库」页面点「root密码」，换成一个又长又乱的密码。在面板里改，面板自己才能继续管理数据库。", "网站如果是用 root 连数据库的，把新密码填进网站的配置。", checkAgain}, nil
		}
		return []string{"运行第一条命令给 root 设密码，把「换成你的新密码」换成一个又长又乱的密码。", "第二条命令会列出其他没有密码的数据库账号，逐个照第一条的写法设上密码，或者删掉不用的。", "网站如果是用 root 连数据库的，把新密码填进网站的配置。", checkAgain},
			[]string{`sudo mysql -e "ALTER USER 'root'@'localhost' IDENTIFIED BY '换成你的新密码'; FLUSH PRIVILEGES;"`, `sudo mysql -e "SELECT user, host FROM mysql.user WHERE authentication_string = '' AND plugin NOT IN ('auth_socket', 'unix_socket');"`}
	case "postgresql":
		// md5 asks for a password on every version, and uses SCRAM by itself when
		// the stored one is SCRAM. Naming scram-sha-256 here locks everybody out
		// where new passwords are still stored as md5, the default before 14.
		return []string{"运行第一条命令给 postgres 设一个密码。", "第二条命令把 pg_hba.conf 里网络连接的 trust 改成 md5（要求密码，新版本会自动用更强的 SCRAM），第三条让它生效。", "用到数据库的程序如果没有填密码，现在要填上。", checkAgain},
			[]string{`sudo -u postgres psql -c "ALTER USER postgres PASSWORD '换成你的新密码';"`, `sudo sed -i -E 's/^(host[[:space:]].*[[:space:]])trust[[:space:]]*$/\1md5/' "$(sudo -u postgres psql -tAc 'SHOW hba_file')"`, `sudo -u postgres psql -c "SELECT pg_reload_conf()"`}
	case "mongodb":
		file, restart := h.config, h.restart
		if file == "" {
			file = "MongoDB 的配置文件（通常叫 mongod.conf）"
		}
		steps = []string{"运行第一条命令创建一个管理员账号，按提示输入密码。", "在 " + file + " 里加上两行：第一行 security:，第二行前面空两格写 authorization: enabled。", "重启 MongoDB，然后把账号密码填进用到它的程序。", checkAgain}
		commands = []string{`mongosh admin --eval 'db.createUser({user: "admin", pwd: passwordPrompt(), roles: ["root"]})'`}
		if restart != "" {
			steps[2] = "运行第二条命令重启 MongoDB，然后把账号密码填进用到它的程序。"
			commands = append(commands, restart)
		}
		return steps, commands
	case "elasticsearch":
		return []string{"在 elasticsearch.yml 里把 xpack.security.enabled 设为 true，重启 Elasticsearch。", "运行 elasticsearch-reset-password -u elastic 得到管理员密码，填进用到它的程序。", checkAgain}, nil
	}
	return []string{checkAgain}, nil
}

// webHome is the web server behind a port: which one it is, and whether a
// panel keeps its site files.
type webHome struct {
	kind   string // "nginx", "apache" or "" for anything else
	panel  bool
	debian bool
}

func (a *Agent) webHomeLocked(assetID string) webHome {
	home := webHome{debian: a.debianLocked()}
	for _, asset := range a.inventory.Assets {
		if asset.ID != assetID {
			continue
		}
		for _, p := range asset.Processes {
			home.panel = home.panel || strings.HasPrefix(p.Executable, panelRoot)
			switch programName(p.Executable) {
			case "nginx", "openresty", "tengine":
				home.kind = "nginx"
			case "apache2", "httpd":
				home.kind = "apache"
			}
		}
	}
	return home
}

func (h webHome) apacheReload() string {
	switch {
	case h.panel:
		return "sudo /etc/init.d/httpd reload"
	case h.debian:
		return "sudo systemctl reload apache2"
	}
	return "sudo systemctl reload httpd"
}

// denyHiddenText blocks hidden files in the server that hands them out.
func (h webHome) denyHiddenText() string {
	const wait = "来不及调整时，先让网站拒绝访问它。"
	switch {
	case h.kind == "nginx" && h.panel:
		return wait + `在宝塔面板里打开这个网站的「设置 → 配置文件」，在 server { } 里加一行 location ~ /\.(git|svn|env|ht|DS_Store) { deny all; }，然后保存。`
	case h.kind == "nginx":
		return wait + `在这个站点的 server { } 里加一行 location ~ /\.(git|svn|env|ht|DS_Store) { deny all; }，然后运行 sudo nginx -t && sudo nginx -s reload。`
	case h.kind == "apache":
		return wait + `在站点配置里加一行 RedirectMatch 404 /\.(git|svn|env|DS_Store)，然后运行 ` + h.apacheReload() + `。`
	}
	return wait + "在网站程序或它前面的反向代理里，对以点开头的路径（例如 /.git、/.env）一律返回 404。"
}

func (h webHome) listingText() string {
	switch {
	case h.kind == "apache" && h.debian && !h.panel:
		return "运行 sudo a2dismod -f autoindex && sudo systemctl restart apache2，整个关掉目录列表。"
	case h.kind == "apache":
		return "把配置里 Options 一行的 Indexes 去掉，然后运行 " + h.apacheReload() + "。"
	case h.kind == "nginx":
		return "把配置里的 autoindex on 删掉或改成 off，然后运行 sudo nginx -t && sudo nginx -s reload。"
	}
	return "在网站程序的设置里关掉目录列表（nginx 是 autoindex，Apache 是 Options 里的 Indexes），然后重启它。"
}

// webExposureSteps are the steps for one kind of leftover.
func webExposureSteps(what string, h webHome) []string {
	const leaked = "都当作已经泄露，逐个更换。"
	switch what {
	case "git":
		return []string{"最稳妥的做法是不把 .git 放进网站目录：发布时只复制需要的文件。", h.denyHiddenText(), "仓库里出现过的密码和密钥" + leaked, checkAgain}
	case "svn":
		return []string{"发布时不要把 .svn 目录带进网站目录（用 svn export 代替 svn checkout）。", h.denyHiddenText(), "源代码里出现过的密码和密钥" + leaked, checkAgain}
	case "env":
		return []string{"把 .env 移到网站对外目录的上一级（多数框架本来就要求这样放，对外目录应当是 public 一类的子目录）。", h.denyHiddenText(), "文件里的密码和密钥" + leaked, checkAgain}
	case "htpasswd":
		return []string{"把 .htpasswd 移出网站目录，放到访客访问不到的地方，并相应修改配置里的路径。", "更换文件里所有账号的密码。", checkAgain}
	case "backup":
		return []string{"把下面列出的文件移出网站目录，放到只允许 root 读取的目录里。", "以后的备份直接生成在网站目录之外。", "备份里的数据库密码、用户数据都当作已经泄露来处理：更换密码，按需要通知用户。", checkAgain}
	case "phpinfo":
		return []string{"删除下面列出的文件。", checkAgain}
	case "dsstore":
		return []string{"删除网站目录里的 .DS_Store 文件。", h.denyHiddenText(), checkAgain}
	case "listing":
		return []string{h.listingText(), "点「重新检查」。确实要公开文件列表的目录（例如下载站），点「这是有意的」。"}
	}
	return []string{checkAgain}
}

// shareReloadCommand is what makes a file-sharing service read its settings
// again; Debian and Red Hat name the same services differently.
func shareReloadCommand(service string, debian bool) string {
	switch {
	case service == "nfs":
		return "sudo exportfs -ra"
	case service == "samba" && debian:
		return "sudo systemctl restart smbd"
	case service == "samba":
		return "sudo systemctl restart smb"
	case service == "rsync" && debian:
		return "sudo systemctl restart rsync"
	case service == "rsync":
		return "sudo systemctl restart rsyncd"
	}
	return "sudo systemctl restart vsftpd"
}

func (a *Agent) storeHomeLocked(t storeTarget) storeHome {
	for _, asset := range a.inventory.Assets {
		if asset.ID == t.asset {
			return a.posture.homes[storeProgramOf(t.kind, asset)]
		}
	}
	return storeHome{}
}

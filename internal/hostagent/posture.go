package hostagent

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path"
	"sort"
	"strings"
	"time"

	"donghuang/internal/inventory"
)

// 安全体检. A known vulnerability is one way in; a risky setting is the other,
// and on small servers the more common one: a database listening to the whole
// internet, SSH that accepts passwords, security updates nobody installs.
// These checks read what is already collected (listeners, installed packages)
// plus a few configuration files, and never change anything. Each finding
// says what was seen, why it matters and how to fix it, in words a newcomer
// can follow.
//
// A check that cannot see its evidence reports "unknown", never "pass".

type PostureFinding struct {
	Key      string   `json:"key"`
	Check    string   `json:"check"`
	Severity string   `json:"severity"`
	Title    string   `json:"title"`
	Explain  string   `json:"explain"`
	Steps    []string `json:"steps"`
	Commands []string `json:"commands,omitempty"`
	Evidence string   `json:"evidence"`
	// Items are the particular accounts, files or lines the evidence is
	// about. They are shown to the owner and never sent to a model.
	Items    []string `json:"items,omitempty"`
	AssetID  string   `json:"asset_id,omitempty"`
	Port     uint16   `json:"port,omitempty"`
	Protocol string   `json:"protocol,omitempty"`
	// Restrictable says a port restriction of this product can stand in until
	// the setting is fixed; Covered is true while one does. The setting is
	// still there, the exposure is not.
	Restrictable   bool       `json:"restrictable,omitempty"`
	Covered        bool       `json:"covered,omitempty"`
	First          time.Time  `json:"first_seen"`
	Accepted       *time.Time `json:"accepted,omitempty"`
	Reason         string     `json:"accept_reason,omitempty"`
	EvidenceLevel  string     `json:"evidence_level,omitempty"`
	Lifecycle      string     `json:"lifecycle,omitempty"`
	ReviewDigest   string     `json:"review_digest,omitempty"`
	ReviewDecision string     `json:"review_decision,omitempty"`
}

type PostureCheck struct {
	ID string `json:"id"`
	// State is pass, fail, covered, accepted or unknown.
	State    string           `json:"state"`
	Title    string           `json:"title"`
	Detail   string           `json:"detail"`
	Findings []PostureFinding `json:"findings"`
}

// PostureRecord is what must outlive a scan: when a finding first appeared
// and whether the owner said it is intended.
type PostureRecord struct {
	First          time.Time `json:"first"`
	Last           time.Time `json:"last"`
	Accepted       time.Time `json:"accepted,omitempty"`
	Reason         string    `json:"reason,omitempty"`
	Decision       string    `json:"decision,omitempty"`
	EvidenceDigest string    `json:"evidence_digest,omitempty"`
}

const (
	maxPostureRecords = 128
	postureRetention  = 30 * 24 * time.Hour
)

func clonePosture(in map[string]PostureRecord) map[string]PostureRecord {
	out := make(map[string]PostureRecord, len(in))
	for key, record := range in {
		out[key] = record
	}
	return out
}

// postureFacts is what the checks need from disk. It is read without the
// agent lock and judged under it, together with the live inventory.
type postureFacts struct {
	at time.Time
	// sshd is "absent", "unreadable" or "read"; sshdComplete is false when a
	// file that could decide a value was not readable; sshdDropIn says the main
	// file includes /etc/ssh/sshd_config.d before setting anything itself.
	sshd         string
	sshdComplete bool
	sshdDropIn   bool
	sshdValue    map[string]string
	sshdSource   map[string]string
	updates      string // "on", "off" or "" when undecided
	// updateTool is what installs updates by itself on an RPM system.
	updateTool        string
	updateToolMissing bool
	reboot            string // "yes", "no" or "" when undecided
	rebootPackage     []string

	// The basics of posture_basics.go. shadow is "read", "unreadable" or
	// "absent"; stores and web hold what local services answered, with the
	// time and the set of sites the web answers are for.
	shadow         string
	emptyPasswords []string
	shares         []openShare
	listings       []string
	webHosts       []string
	stores         map[string]storeAuth
	homes          map[storeProgram]storeHome
	probes         bool
	web            []webExposure
	webAt          time.Time
	webPorts       string
	webMissed      int
}

type dataStore struct {
	name string
	risk string
	// file is what the settings file is usually called, for a host where it was
	// not found; set is the change that keeps the store to this machine.
	file string
	set  string
}

// Data stores are meant for the application next to them, not for the network.
var dataStores = map[string]dataStore{
	"redis":         {"Redis", "Redis 没有设置密码时，连上来的人可以直接读写全部数据，还能借它在服务器上写文件、拿到控制权。", "redis.conf", "把 bind 一行改成 bind 127.0.0.1"},
	"mysql":         {"MySQL", "连上来的人可以不停地试数据库账号的密码，试中了就能读走或删掉全部数据。", "MySQL 的配置文件（通常叫 my.cnf）", "找到 [mysqld] 一节，写上 bind-address = 127.0.0.1（已经有这一行就改它）"},
	"mariadb":       {"MariaDB", "连上来的人可以不停地试数据库账号的密码，试中了就能读走或删掉全部数据。", "MariaDB 的配置文件（通常叫 my.cnf）", "找到 [mysqld] 一节，写上 bind-address = 127.0.0.1（已经有这一行就改它）"},
	"postgresql":    {"PostgreSQL", "连上来的人可以不停地试数据库账号的密码，试中了就能读走或删掉全部数据。", "postgresql.conf", "把 listen_addresses 改成 'localhost'"},
	"mongodb":       {"MongoDB", "MongoDB 没有开启认证时，连上来的人可以直接读走或删掉全部数据。", "mongod.conf", "把 net 一节的 bindIp 改成 127.0.0.1"},
	"memcached":     {"Memcached", "Memcached 没有认证，连上来的人可以读走缓存里的数据，还能利用它向别人发起流量攻击。", "Memcached 的启动设置", "把 -l 后面的监听地址改成 127.0.0.1"},
	"etcd":          {"etcd", "etcd 里通常放着集群的配置和密钥，连上来的人可能直接读走。", "etcd 的启动设置", "把 listen-client-urls 改成只包含 127.0.0.1 的地址"},
	"elasticsearch": {"Elasticsearch", "Elasticsearch 没有开启认证时，连上来的人可以直接读走或删掉全部索引。", "elasticsearch.yml", "把 network.host 改成 127.0.0.1"},
}

var dataStoreBinaries = map[string]string{"redis-server": "redis", "redis-check-rdb": "redis", "redis-sentinel": "redis", "valkey-server": "redis", "mysqld": "mysql", "mariadbd": "mariadb", "postgres": "postgresql", "postmaster": "postgresql", "mongod": "mongodb", "memcached": "memcached", "etcd": "etcd"}

// A port published by Docker is held open by docker-proxy, and the program
// behind it is inside the container. There the default port is the only hint.
var dataStorePorts = map[uint16]string{6379: "redis", 3306: "mysql", 5432: "postgresql", 27017: "mongodb", 11211: "memcached", 2379: "etcd", 9200: "elasticsearch"}

// dataStoreOf names the data store behind a listener from the program that
// holds it open. published is true when only a container's published port
// number points at it.
func dataStoreOf(asset inventory.Asset) (kind string, published bool) {
	if _, ok := dataStores[asset.ObservedType]; ok {
		return asset.ObservedType, false
	}
	for _, p := range asset.Processes {
		base := path.Base(strings.TrimSuffix(p.Executable, " (deleted)"))
		if kind, ok := dataStoreBinaries[base]; ok {
			return kind, false
		}
		if base == "docker-proxy" {
			return dataStorePorts[asset.Port], true
		}
	}
	return "", false
}

func (a *Agent) exposedStoresLocked(now time.Time) PostureCheck {
	check := PostureCheck{ID: "exposed_store", State: "unknown", Title: "数据库和缓存只对本机开放", Detail: "还没有采集到监听的服务", Findings: []PostureFinding{}}
	if a.inventory.CollectedAt.IsZero() {
		return check
	}
	restricted := map[string]bool{}
	for _, p := range a.activePortRestrictionsLocked(now) {
		if p.Mode != portModeRate {
			restricted[p.Protocol+"/"+itoa(int(p.Port))] = true
		}
	}
	stores, seen := 0, map[string]bool{}
	for _, asset := range a.inventory.Assets {
		kind, published := dataStoreOf(asset)
		if kind == "" || asset.Protocol != "tcp" || asset.Port == 0 {
			continue
		}
		stores++
		port := itoa(int(asset.Port))
		scope := "tcp/" + port
		if asset.BindScope != "all_interfaces" || seen[scope] {
			continue
		}
		seen[scope] = true
		store := dataStores[kind]
		f := PostureFinding{Key: "exposed_store:" + scope, Check: check.ID, Severity: "high", AssetID: asset.ID, Port: asset.Port, Protocol: "tcp",
			Commands: []string{"ss -ltnp 'sport = :" + port + "'"}}
		if published {
			f.Title = "容器的 " + port + " 端口对所有网络开放（看起来是 " + store.name + "）"
			f.Evidence = "Docker 把容器端口发布在 0.0.0.0 或 [::] 的 TCP " + port + "；" + port + " 是 " + store.name + " 的默认端口，容器里实际运行的程序没有核对"
			f.Explain = "这个端口是 Docker 对外发布的，按端口号看是 " + store.name + "。Docker 发布的端口会绕过 ufw 这类主机防火墙：即使 ufw 显示已拒绝，外面仍然连得上。" + store.risk
			f.Steps = []string{
				"确认是不是真的有别的机器需要连它。网站和它在同一台服务器上时不需要。",
				"不需要：把启动容器时的 -p " + port + ":" + port + " 改成 -p 127.0.0.1:" + port + ":" + port + "（docker-compose.yml 的 ports 里同样加上 127.0.0.1:），然后重建容器。",
				"需要：在云防火墙或安全组里只放行那几台机器的地址，不要对 0.0.0.0/0 开放这个端口。",
				"改完点「重新检查」。如果这个端口其实不是 " + store.name + "，点「这是有意的」并写明用途。",
			}
		} else {
			f.Restrictable, f.Covered = true, restricted[scope]
			f.Title = store.name + " 对所有网络开放（端口 " + port + "）"
			f.Evidence = store.name + " 在 0.0.0.0 或 [::] 的 TCP " + port + " 端口监听"
			f.Explain = store.name + " 一般只需要这台服务器上的程序访问。现在它在所有网卡上等连接：只要云防火墙或安全组没有拦住，互联网上任何人都能连上来。" + store.risk
			f.Steps = []string{
				"确认是不是真的有别的机器需要连这个 " + store.name + "。大多数网站和它在同一台服务器上，不需要。",
				"不需要：" + localOnlyText(kind, a.posture.homes[storeProgramOf(kind, asset)]) + "。",
				"需要：在云防火墙或安全组里只放行那几台机器的地址，不要对 0.0.0.0/0 开放这个端口。",
				"改完点「重新检查」。来不及改时，可以先用「临时只允许指定地址」挡一阵，最长一小时。",
			}
		}
		check.Findings = append(check.Findings, f)
	}
	switch {
	case len(check.Findings) > 0:
		check.State, check.Detail = "fail", itoa(len(check.Findings))+" 个数据库或缓存对所有网络开放"
	case stores > 0:
		check.State, check.Detail = "pass", "发现 "+itoa(stores)+" 个数据库或缓存，都只对本机开放"
	default:
		check.State, check.Detail = "pass", "没有发现对外监听的数据库或缓存"
	}
	return check
}

// sensorGlob expands one wildcard in the last path element below the sensor
// root, sorted the way sshd and apt read a directory. ok turns false when the
// directory could not be listed.
func sensorGlob(root, pattern string, ok *bool) []string {
	return sensorGlobLimited(root, pattern, 512, ok)
}

func sensorGlobLimited(root, pattern string, limit int, ok *bool) []string {
	dir, name := path.Split(pattern)
	if strings.ContainsAny(dir, "*?[") {
		*ok = false
		return nil
	}
	if !strings.ContainsAny(name, "*?[") {
		return []string{pattern}
	}
	fs, err := os.OpenRoot(root)
	if err != nil {
		*ok = false
		return nil
	}
	defer fs.Close()
	folder, err := fs.Open(strings.Trim(path.Clean(dir), "/"))
	if err != nil {
		if !os.IsNotExist(err) {
			*ok = false
		}
		return nil
	}
	defer folder.Close()
	entries, err := folder.ReadDir(limit + 1)
	if len(entries) > limit {
		*ok = false
		entries = entries[:limit]
	}
	if err != nil && len(entries) == 0 {
		if err != io.EOF {
			*ok = false
		}
		return nil
	}
	out := []string{}
	for _, entry := range entries {
		if matched, _ := path.Match(name, entry.Name()); matched && !entry.IsDir() {
			out = append(out, path.Join(dir, entry.Name()))
		}
	}
	sort.Strings(out)
	return out
}

// readSSHD reads the first global value of each keyword, which is the one
// sshd uses, following Include the way sshd does.
func readSSHD(root string, facts *postureFacts) {
	facts.sshdValue, facts.sshdSource, facts.sshdComplete = map[string]string{}, map[string]string{}, true
	if _, err := sensorRead(root, "/etc/ssh/sshd_config", 256<<10); err != nil {
		facts.sshd = "unreadable"
		if os.IsNotExist(err) {
			facts.sshd = "absent"
		}
		return
	}
	facts.sshd = "read"
	var read func(name string, depth int)
	read = func(name string, depth int) {
		b, err := sensorRead(root, name, 256<<10)
		if err != nil {
			// A missing optional file decides nothing; an unreadable one might.
			if !os.IsNotExist(err) {
				facts.sshdComplete = false
			}
			return
		}
		global := true
		for _, raw := range strings.Split(string(b), "\n") {
			line := strings.TrimSpace(raw)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			fields := strings.Fields(strings.Replace(line, "=", " ", 1))
			if len(fields) < 2 || len(fields[1]) > 256 {
				continue
			}
			keyword := strings.ToLower(fields[0])
			switch {
			case keyword == "match":
				// A conditional block applies to some logins only and lasts to
				// the end of its file.
				global = false
			case !global:
			case keyword == "include":
				if depth >= 2 {
					facts.sshdComplete = false
					continue
				}
				for _, pattern := range fields[1:] {
					pattern = strings.Trim(pattern, `"`)
					if !strings.HasPrefix(pattern, "/") {
						pattern = "/etc/ssh/" + pattern
					}
					if depth == 0 && len(facts.sshdValue) == 0 && path.Dir(pattern) == "/etc/ssh/sshd_config.d" {
						facts.sshdDropIn = true
					}
					for _, included := range sensorGlob(root, pattern, &facts.sshdComplete) {
						read(included, depth+1)
					}
				}
			default:
				if _, set := facts.sshdValue[keyword]; !set {
					facts.sshdValue[keyword], facts.sshdSource[keyword] = strings.ToLower(strings.Trim(fields[1], `"`)), name
				}
			}
		}
	}
	read("/etc/ssh/sshd_config", 0)
}

// readPostureFacts collects what the checks need from the host's files.
func readPostureFacts(root string, now time.Time) postureFacts {
	facts := postureFacts{at: now.UTC()}
	if root == "" {
		return facts
	}
	readSSHD(root, &facts)

	// apt reads its directory in order and a later file overrides an earlier one.
	complete := true
	periodic := map[string]string{}
	for _, name := range sensorGlob(root, "/etc/apt/apt.conf.d/*", &complete) {
		b, err := sensorRead(root, name, 256<<10)
		if err != nil {
			complete = false
			continue
		}
		for _, raw := range strings.Split(string(b), "\n") {
			line := strings.TrimSpace(raw)
			for _, key := range []string{"APT::Periodic::Unattended-Upgrade", "APT::Periodic::Update-Package-Lists"} {
				if strings.HasPrefix(line, key) {
					periodic[key] = strings.Trim(strings.TrimSpace(strings.TrimPrefix(line, key)), `";`)
				}
			}
		}
	}
	on := func(key string) bool { return periodic[key] != "" && periodic[key] != "0" }
	switch {
	case on("APT::Periodic::Unattended-Upgrade") && on("APT::Periodic::Update-Package-Lists"):
		facts.updates = "on"
	case complete:
		facts.updates = "off"
	}

	readRPMUpdates(root, &facts)

	// /var/run is a link to /run; the marker is written by the package tools.
	if _, err := sensorRead(root, "/run/reboot-required", 4096); err == nil {
		facts.reboot = "yes"
		if b, err := sensorRead(root, "/run/reboot-required.pkgs", 16<<10); err == nil {
			for _, name := range strings.Fields(string(b)) {
				if len(facts.rebootPackage) < 6 && !stringIn(facts.rebootPackage, name) {
					facts.rebootPackage = append(facts.rebootPackage, name)
				}
			}
		}
	} else if os.IsNotExist(err) {
		facts.reboot = "no"
	}
	readEmptyPasswords(root, &facts)
	readWebConfig(root, &facts)
	readShares(root, &facts)
	return facts
}

func (a *Agent) sshPasswordLocked() PostureCheck {
	check := PostureCheck{ID: "ssh_password", State: "unknown", Title: "SSH 不接受密码登录", Detail: "还没有读到 SSH 的配置", Findings: []PostureFinding{}}
	facts := a.posture
	switch facts.sshd {
	case "absent":
		check.State, check.Detail = "pass", "这台服务器没有安装 SSH 服务"
		return check
	case "read":
	default:
		if facts.sshd == "unreadable" {
			check.Detail = "读不到 SSH 的配置文件，无法判断"
		}
		return check
	}
	password, set := facts.sshdValue["passwordauthentication"]
	if !set && !facts.sshdComplete {
		// The deciding line may sit in the file that could not be read.
		check.Detail = "SSH 的部分配置文件读不到，无法确定是否允许密码登录"
		return check
	}
	if password == "no" {
		check.State, check.Detail = "pass", "只能用密钥登录，密码猜不进来"
		return check
	}
	guessing := 0
	for _, alert := range a.state.Alerts {
		if alert.Kind == "ssh_bruteforce" {
			guessing += max(1, alert.Count)
		}
	}
	byKey, byPassword := false, false
	for _, record := range a.state.Sensors.Logins {
		byKey = byKey || record.Method == "publickey"
		byPassword = byPassword || record.Method == "password"
	}
	service := "sshd"
	if a.debianLocked() {
		service = "ssh"
	}
	apply := "sudo sshd -t && sudo systemctl reload " + service
	// The first value sshd reads wins, so the new line has to come before
	// whatever sets the current one.
	write := func(line, file string) string {
		if facts.sshdDropIn {
			return "echo '" + line + "' | sudo tee /etc/ssh/sshd_config.d/" + file
		}
		return "sudo sed -i '1i " + line + "' /etc/ssh/sshd_config"
	}
	where := "配置里没有写 PasswordAuthentication，按默认值允许"
	if set {
		where = facts.sshdSource["passwordauthentication"] + " 里写着 PasswordAuthentication " + password
	}
	f := PostureFinding{Key: "ssh_password", Check: check.ID, Severity: "medium", Title: "SSH 允许用密码登录", Evidence: where,
		Explain:  "密码能被一个一个试出来，密钥试不出来。公网上一直有程序在自动猜 SSH 密码，密码不够长、不够乱时迟早被猜中。",
		Commands: []string{write("PasswordAuthentication no", "00-donghuang-password.conf"), apply},
	}
	if guessing > 0 {
		f.Severity = "high"
		f.Explain += "这台服务器保留的记录里，已经有 " + itoa(guessing) + " 次猜密码的告警。"
	}
	first := "先确认你能用密钥登录：在自己电脑上另开一个窗口，用密钥连上服务器。连不上就先不要往下做，否则会把自己关在外面。"
	switch {
	case byKey && !byPassword:
		first = "记录里你最近都是用密钥登录的，可以放心关掉密码登录。保险起见，先另开一个窗口用密钥连上服务器，留着别关。"
	case byPassword:
		first = "记录里最近有人用密码登录过。先给每个要登录的人配好密钥：在自己电脑上运行 ssh-keygen，再用 ssh-copy-id 把公钥放到服务器上，确认用密钥能登录。"
	}
	f.Steps = []string{first, "在服务器上运行下面两条命令：第一条关闭密码登录，第二条检查配置没写错并让它生效。", "保持原来的窗口不关，再开一个新窗口确认还能登录，然后点「重新检查」。如果仍然显示允许，按「依据」里写的文件去改那一行。"}
	check.Findings = append(check.Findings, f)
	if facts.sshdValue["permitrootlogin"] == "yes" {
		check.Findings = append(check.Findings, PostureFinding{Key: "ssh_root_password", Check: check.ID, Severity: "high", Title: "root 可以直接用密码登录",
			Evidence: facts.sshdSource["permitrootlogin"] + " 里写着 PermitRootLogin yes",
			Explain:  "root 是权限最高的账号，账号名人人都知道，攻击者只需要猜对密码这一样东西。猜中就是整台服务器。",
			Steps:    []string{"先确认你有另一个能用 sudo 的账号，或者 root 能用密钥登录。", "运行下面两条命令：root 仍然可以用密钥登录，只是不能再用密码。", "另开一个窗口确认还能登录，然后点「重新检查」。"},
			Commands: []string{write("PermitRootLogin prohibit-password", "00-donghuang-root.conf"), apply},
		})
	}
	check.State, check.Detail = "fail", "可以用密码登录"
	return check
}

const (
	updatesExplain = "系统软件的漏洞修复是随安全更新发下来的。不自动安装，就要靠你记得定期登录服务器手动升级；忘了，已经有补丁的漏洞就一直留着。"
	rebootExplain  = "有些更新（多数是内核）装上以后，正在运行的还是旧版本，要重启一次才换成新的。重启前，这些更新修掉的漏洞实际上还在。"
)

var rebootSteps = []string{"挑一个访问少的时间。重启会让网站和服务中断一两分钟。", "运行下面的命令重启。东皇钟会随系统自动启动。", "重启后回到这里点「重新检查」。"}

func (a *Agent) debianLocked() bool {
	id := a.inventory.OS["ID"]
	return id == "ubuntu" || id == "debian"
}

func (a *Agent) autoUpdatesLocked() PostureCheck {
	check := PostureCheck{ID: "auto_updates", State: "unknown", Title: "安全更新自动安装", Detail: "没有找到这个系统的更新工具，无法判断", Findings: []PostureFinding{}}
	if !a.debianLocked() {
		if a.posture.updateTool != "" {
			return a.rpmUpdatesLocked(check)
		}
		return check
	}
	installed := len(a.inventory.Packages) == 0
	for _, p := range a.inventory.Packages {
		installed = installed || p.Name == "unattended-upgrades"
	}
	evidence := ""
	switch {
	case !installed:
		evidence = "没有安装 unattended-upgrades"
	case a.posture.updates == "on":
		check.State, check.Detail = "pass", "系统会自己安装安全更新"
		return check
	case a.posture.updates == "off":
		evidence = "/etc/apt/apt.conf.d/ 里没有开启 APT::Periodic::Unattended-Upgrade"
	default:
		check.Detail = "apt 的配置读不到，无法判断"
		return check
	}
	f := PostureFinding{Key: "auto_updates", Check: check.ID, Severity: "medium", Title: "安全更新没有自动安装", Evidence: evidence,
		Explain:  updatesExplain,
		Steps:    []string{"运行下面两条命令，装上并打开自动安全更新。弹出的对话框里选「是」。", "它只装安全更新，不会升级大版本。个别更新（例如内核）装完要重启才生效，体检会另外提醒。", "点「重新检查」。"},
		Commands: []string{"sudo apt-get update && sudo apt-get install -y unattended-upgrades", "sudo dpkg-reconfigure -plow unattended-upgrades"},
	}
	check.Findings = append(check.Findings, f)
	check.State, check.Detail = "fail", "要靠手动升级才能修复系统软件的漏洞"
	return check
}

func (a *Agent) rebootLocked() PostureCheck {
	check := PostureCheck{ID: "reboot_required", State: "unknown", Title: "装好的更新已经生效", Detail: "没有找到这个系统的更新工具，无法判断", Findings: []PostureFinding{}}
	if !a.debianLocked() {
		if a.posture.updateTool != "" {
			return a.rpmRebootLocked(check)
		}
		return check
	}
	switch a.posture.reboot {
	case "no":
		check.State, check.Detail = "pass", "没有等待重启才能生效的更新"
		return check
	case "yes":
	default:
		check.Detail = "读不到系统的重启标记，无法判断"
		return check
	}
	evidence := "系统留下了 /run/reboot-required 标记"
	if len(a.posture.rebootPackage) > 0 {
		evidence += "，涉及 " + strings.Join(a.posture.rebootPackage, "、")
	}
	check.Findings = append(check.Findings, PostureFinding{Key: "reboot_required", Check: check.ID, Severity: "medium", Title: "有更新要重启服务器才生效", Evidence: evidence,
		Explain:  rebootExplain,
		Steps:    rebootSteps,
		Commands: []string{"sudo reboot"},
	})
	check.State, check.Detail = "fail", "更新已安装，但还在运行旧版本"
	return check
}

// postureLocked runs every check and joins the findings with what is on
// record about them. It reads no files and writes nothing.
func (a *Agent) postureLocked(now time.Time) []PostureCheck {
	checks := []PostureCheck{a.aiAssessmentLocked(), a.exposedStoresLocked(now), a.storeAuthLocked(), a.sshPasswordLocked(), a.emptyPasswordLocked(), a.webExposureLocked(), a.openSharesLocked(), a.webCoverageLocked(), a.autoUpdatesLocked(), a.rebootLocked()}
	for i := range checks {
		open, covered := 0, 0
		for j := range checks[i].Findings {
			f := &checks[i].Findings[j]
			record := a.state.Sensors.Posture[f.Key]
			f.First = record.First
			if f.First.IsZero() {
				f.First = now.UTC()
			}
			switch {
			case !record.Accepted.IsZero() && (record.EvidenceDigest == "" && f.Check != "ai_assessment" || record.EvidenceDigest != "" && record.EvidenceDigest == f.ReviewDigest):
				at := record.Accepted
				f.Accepted, f.Reason = &at, record.Reason
				f.ReviewDecision = record.Decision
				if record.Decision == "resolved" {
					f.Lifecycle = "resolved"
				} else if record.Decision == "false_positive" {
					f.Lifecycle = "false_positive"
				}
			case f.Covered:
				covered++
			default:
				if !record.Accepted.IsZero() && record.EvidenceDigest != "" {
					f.Items = append(f.Items, "当前证据与管理员确认时不同，已恢复提醒")
				}
				open++
			}
		}
		switch {
		case len(checks[i].Findings) == 0 || open > 0:
		case covered > 0:
			checks[i].State, checks[i].Detail = "covered", "监听设置尚未改变，目前由端口来源策略限制访问；有效期与解除入口见处置中心"
		default:
			checks[i].State, checks[i].Detail = "accepted", "你已确认这是有意的设置"
			if checks[i].ID == "ai_assessment" {
				checks[i].Detail = "这些线索已由管理员审核；历史证据保留，不代表系统独立验证通过"
			}
		}
	}
	return checks
}

// openPostureLocked lists the findings that still need the owner, the most
// serious first.
func (a *Agent) openPostureLocked(now time.Time) []PostureFinding {
	return openPostureFindings(a.postureLocked(now))
}

func openPostureFindings(checks []PostureCheck) []PostureFinding {
	out := []PostureFinding{}
	for _, check := range checks {
		for _, f := range check.Findings {
			if f.Accepted == nil && !f.Covered {
				out = append(out, f)
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return alertSeverity(out[i].Severity) > alertSeverity(out[j].Severity) })
	return out
}

func (a *Agent) postureSummaryLocked(now time.Time) map[string]any {
	checks := a.postureLocked(now)
	passed, unknown := 0, 0
	for _, check := range checks {
		switch check.State {
		case "pass":
			passed++
		case "unknown":
			unknown++
		}
	}
	open := openPostureFindings(checks)
	top := []map[string]string{}
	high := 0
	for _, f := range open {
		if f.Severity == "high" {
			high++
		}
		if len(top) < 3 {
			title := f.Title
			if f.EvidenceLevel == "inferred" {
				title = "AI 待验证：" + title
			}
			top = append(top, map[string]string{"key": f.Key, "title": title, "severity": f.Severity, "evidence_level": f.EvidenceLevel})
		}
	}
	return map[string]any{"open": len(open), "high": high, "checks": len(checks), "passed": passed, "unknown": unknown, "top": top, "checked_at": a.posture.at}
}

// CollectPosture reads the configuration files again and records first
// sightings. A finding gone for a month is forgotten, so a service that
// restarts in between does not lose the owner's decision.
func (a *Agent) CollectPosture(now time.Time) {
	a.collectPosture(context.Background(), now, false)
}

// collectPosture reads the files and, on a live host, asks the local data
// stores and web servers whose last answer has aged out; force asks them all.
func (a *Agent) collectPosture(ctx context.Context, now time.Time, force bool) {
	a.postureMu.Lock()
	defer a.postureMu.Unlock()
	a.mu.Lock()
	root, previous := a.sensorRoot, a.posture
	stores, sites, programs := a.storeTargetsLocked(), a.webTargetsLocked(), a.storeProgramsLocked()
	probes := a.localProbes && !a.config.Sensors.NoLocalProbes && !a.status.Replay
	a.mu.Unlock()
	facts := readPostureFacts(root, now)
	if root != "" {
		facts.homes = readStoreHomes(root, programs)
	}
	if facts.probes = probes; probes {
		probePosture(ctx, &facts, stores, sites, previous, force, now)
	}
	a.processMu.Lock()
	defer a.processMu.Unlock()
	a.mu.Lock()
	a.posture = facts
	a.touchReadModelLocked()
	if a.status.Replay || !a.status.StorageOK {
		a.mu.Unlock()
		return
	}
	present := map[string]bool{}
	for _, check := range a.postureLocked(now) {
		for _, f := range check.Findings {
			present[f.Key] = true
		}
	}
	state := a.stateCopyLocked(a.effectiveCursorLocked())
	a.mu.Unlock()
	if state.Sensors.Posture == nil {
		state.Sensors.Posture = map[string]PostureRecord{}
	}
	changed := false
	for key := range present {
		record, known := state.Sensors.Posture[key]
		if !known {
			if len(state.Sensors.Posture) >= maxPostureRecords {
				continue
			}
			record.First = now.UTC()
		}
		// Last seen only has to be fresh enough for retention.
		if known && now.Sub(record.Last) < time.Hour {
			continue
		}
		record.Last = now.UTC()
		state.Sensors.Posture[key] = record
		changed = true
	}
	for key, record := range state.Sensors.Posture {
		if !present[key] && now.Sub(record.Last) > postureRetention {
			delete(state.Sensors.Posture, key)
			changed = true
		}
	}
	if changed {
		_ = a.commitEvidenceFor(savePostureRefresh, state, now)
	}
}

// AcceptPosture records that a finding is intended, or withdraws that.
func (a *Agent) AcceptPosture(key, reason string, accept bool, expected uint64) error {
	return a.reviewPosture(key, reason, accept, expected, "intentional", "")
}

func (a *Agent) reviewPosture(key, reason string, accept bool, expected uint64, decision, digest string) error {
	reason = strings.TrimSpace(reason)
	if key == "" || len(key) > 96 || len(reason) > 300 {
		return errors.New("体检项标识或说明无效")
	}
	if decision == "" {
		decision = "intentional"
	}
	if decision != "intentional" && decision != "resolved" && decision != "false_positive" {
		return errors.New("审核决定无效")
	}
	if accept && decision != "intentional" && len([]rune(reason)) < 10 {
		return errors.New("请至少用10个字说明人工核验方法和实际结果")
	}
	a.processMu.Lock()
	defer a.processMu.Unlock()
	a.mu.Lock()
	if err := a.beginTriageLocked(expected); err != nil {
		a.mu.Unlock()
		return err
	}
	now := time.Now().UTC()
	title := ""
	var selected PostureFinding
	for _, check := range a.postureLocked(now) {
		for _, f := range check.Findings {
			if f.Key == key {
				title = f.Title
				selected = f
			}
		}
	}
	if title == "" {
		a.mu.Unlock()
		return errors.New("这个体检项已经不存在，请刷新后再试")
	}
	if accept && (decision != "intentional" || selected.Check == "ai_assessment") && (selected.Check != "ai_assessment" || digest == "" || digest != selected.ReviewDigest) {
		a.mu.Unlock()
		return errors.New("只允许审核当前AI线索；证据已变化或确认依据缺失，请刷新后重新核对")
	}
	if accept && digest != "" && digest != selected.ReviewDigest {
		a.mu.Unlock()
		return ErrHostConfigConflict
	}
	state := a.stateCopyLocked(a.effectiveCursorLocked())
	a.revision++
	a.touchReadModelLocked()
	a.mu.Unlock()
	if state.Sensors.Posture == nil {
		state.Sensors.Posture = map[string]PostureRecord{}
	}
	record := state.Sensors.Posture[key]
	if record.First.IsZero() {
		record.First = now
	}
	record.Last = now
	kind, detail := "posture_accept", "已记为有意的设置："+title+"。检查照常进行，随时可以撤回"
	if accept {
		if reason == "" {
			reason = "管理员确认这是有意的设置"
		}
		record.Accepted, record.Reason = now, reason
		record.Decision, record.EvidenceDigest = decision, digest
		if decision == "resolved" {
			kind, detail = "posture_resolve", "管理员人工核验已修复："+title+"；不是系统独立验证"
		}
		if decision == "false_positive" {
			kind, detail = "posture_false_positive", "管理员确认误报："+title+"；原始线索和依据保留"
		}
	} else {
		kind, detail = "posture_reopen", "已撤回「有意的设置」："+title
		if record.Decision == "resolved" || record.Decision == "false_positive" {
			detail = "已撤回人工核验结论，恢复提醒：" + title
		}
		record.Accepted, record.Reason = time.Time{}, ""
		record.Decision, record.EvidenceDigest = "", ""
	}
	state.Sensors.Posture[key] = record
	id, err := randomID()
	if err != nil {
		return err
	}
	state.Actions = append(state.Actions, ActionReceipt{ID: id, Kind: kind, Reason: reason, Status: "applied", Detail: detail, Time: now, Origin: "manual"})
	if len(state.Actions) > 500 {
		state.Actions = state.Actions[len(state.Actions)-500:]
	}
	return a.commitEvidenceFor(savePostureRefresh, state, now)
}

func (a *Agent) servePosture(w http.ResponseWriter, r *http.Request, route string) bool {
	switch {
	case route == "posture" && r.Method == http.MethodGet:
		projection, generation, err := a.capturePlainReadProjection(r.Context())
		if err != nil {
			apiError(w, err)
			return true
		}
		checks := projection.postureLocked(projection.readNow())
		writeAPI(w, map[string]any{"checks": checks, "revision": projection.revision, "services_at": projection.inventory.CollectedAt, "checked_at": projection.posture.at, "captured_at": projection.readNow(), "generation": generation})
	case route == "posture/check" && r.Method == http.MethodPost:
		// The owner just changed something and wants the answer now, not at the
		// next scheduled look.
		ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
		defer cancel()
		a.mu.Lock()
		root, replay := a.sensorRoot, a.status.Replay
		a.mu.Unlock()
		if replay || root == "" {
			apiError(w, errors.New("这个环境读不到服务器的配置文件，不能重新检查"))
			return true
		}
		_, err := a.collectInventory(ctx, root)
		a.collectPosture(ctx, time.Now(), true)
		writeAPI(w, map[string]any{"checked": true, "services_refreshed": err == nil})
	case route == "posture/accept" && (r.Method == http.MethodPost || r.Method == http.MethodDelete):
		var body struct {
			Key            string `json:"key"`
			Reason         string `json:"reason"`
			Decision       string `json:"decision"`
			EvidenceDigest string `json:"evidence_digest"`
		}
		if err := decodeBody(w, r, &body); err != nil {
			apiError(w, err)
			return true
		}
		if err := a.reviewPosture(body.Key, body.Reason, r.Method == http.MethodPost, ifMatch(r), body.Decision, body.EvidenceDigest); err != nil {
			apiError(w, err)
			return true
		}
		writeAPI(w, map[string]any{"accepted": r.Method == http.MethodPost})
	default:
		return false
	}
	return true
}

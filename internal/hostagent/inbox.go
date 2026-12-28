package hostagent

import (
	"context"
	"net/netip"
	"os"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// The inbox turns open alerts into a short list of plain-language matters a
// non-specialist can settle. It never hides anything: every open alert lands
// in exactly one group, and closing a group still goes through the audited
// bulk review with its If-Match revision.

type InboxItem struct {
	AlertID string    `json:"alert_id"`
	Time    time.Time `json:"time"`
	Text    string    `json:"text"`
	Count   int       `json:"count"`
}

type InboxGroup struct {
	ID      string `json:"id"`
	Kind    string `json:"kind"`
	Risk    string `json:"risk"`
	Title   string `json:"title"`
	Explain string `json:"explain"`
	Advice  string `json:"advice"`
	Actor   string `json:"actor,omitempty"`
	Source  string `json:"source,omitempty"`
	Unit    string `json:"unit,omitempty"`
	Block   bool   `json:"block,omitempty"`
	// Sources is how many addresses a folded matter covers; Dropped is what the
	// kernel discarded from them while blocked; Enable offers turning automatic
	// blocking on from this matter.
	Sources  int         `json:"sources,omitempty"`
	Dropped  uint64      `json:"dropped,omitempty"`
	Enable   bool        `json:"enable,omitempty"`
	Lead     string      `json:"lead"`
	Severity string      `json:"severity"`
	Count    int         `json:"count"`
	First    time.Time   `json:"first"`
	Last     time.Time   `json:"last"`
	AlertIDs []string    `json:"alert_ids"`
	Items    []InboxItem `json:"items"`
	// Chat is the conversation this matter already has with the assistant.
	Chat *InboxChat `json:"chat,omitempty"`
}

// InboxChat is what the inbox shows of a matter's conversation: where it is
// and what the assistant last said.
type InboxChat struct {
	ID      string    `json:"id"`
	Title   string    `json:"title"`
	Answer  string    `json:"answer"`
	Updated time.Time `json:"updated"`
	Pending bool      `json:"pending"`
}

const (
	riskDanger    = "danger"
	riskAttention = "attention"
	riskRoutine   = "routine"
	riskStale     = "stale"
)

// staleAfter is how long an alert must be quiet, with its evidence already
// trimmed, before the inbox offers it as an archive-only matter.
const staleAfter = 72 * time.Hour

const maxInboxItems = 6

// A public server is probed by strangers all day. Up to this many probing
// addresses are shown one by one; beyond it they are one matter, so the inbox
// does not grow with the internet's background noise.
const inboxSourceFold = 3

// Ranges reserved for documentation and benchmarking never route on the
// internet, so traffic from them is a test harness or a lab, not an attacker.
var testNetworks = []netip.Prefix{
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("2001:db8::/32"),
}

func testSource(source string) bool {
	ip, err := netip.ParseAddr(source)
	if err != nil {
		return false
	}
	for _, p := range testNetworks {
		if p.Contains(ip.Unmap()) {
			return true
		}
	}
	return false
}

func sshdProcess(exe string) bool {
	switch strings.TrimSuffix(exe, " (deleted)") {
	case "/usr/sbin/sshd", "/usr/lib/openssh/sshd-session", "/usr/sbin/sshd-session":
		return true
	}
	return false
}

// sessionActor finds the account of the SSH login a process chain descends
// from. The chain is leaf first and kernel reported, so a web service or a
// cron job cannot present an sshd ancestor.
func sessionActor(chain []ProcessEvidence) (uid string, sudo bool, ok bool) {
	for i := 1; i < len(chain); i++ {
		if !sshdProcess(chain[i].Executable) || sshdProcess(chain[i-1].Executable) {
			continue
		}
		for _, p := range chain[:i] {
			sudo = sudo || strings.TrimSuffix(p.Executable, " (deleted)") == "/usr/bin/sudo"
		}
		return chain[i-1].UID, sudo, chain[i-1].UID != ""
	}
	return "", false, false
}

var goBuildPattern = regexp.MustCompile(`^/tmp/go-build[0-9]+/b[0-9]+/(exe/)?[A-Za-z0-9_.-]+( \(deleted\))?$`)

const goBuildPrefix = "/tmp/go-build"

func goBuildOutput(exe string) bool {
	return strings.HasPrefix(exe, goBuildPrefix) && goBuildPattern.MatchString(exe)
}

func goBuildDir(exe string) string {
	if !goBuildOutput(exe) {
		return ""
	}
	return strings.Join(strings.SplitN(exe, "/", 4)[:3], "/")
}

// trustedToolchain accepts only a root-owned Go toolchain binary, so a
// dropped file named "go" in a writable directory proves nothing.
func trustedToolchain(root, exe string) bool {
	exe = strings.TrimSuffix(exe, " (deleted)")
	matched, _ := path.Match("/usr/lib/go-*/bin/go", exe)
	if exe != "/usr/local/go/bin/go" && exe != "/usr/bin/go" && !matched {
		return false
	}
	fs, err := os.OpenRoot(root)
	if err != nil {
		return false
	}
	defer fs.Close()
	info, err := fs.Stat(strings.TrimPrefix(exe, "/"))
	return err == nil && info.Mode().IsRegular() && sensorRootOwned(info)
}

// buildOperation recognises a test or program the Go toolchain just compiled
// for someone logged in over SSH, the most common source of temp-directory
// execution on a development host.
func buildOperation(root string, chain []ProcessEvidence) string {
	if len(chain) < 2 || !goBuildOutput(chain[0].Executable) || !trustedToolchain(root, chain[1].Executable) {
		return ""
	}
	if _, _, ok := sessionActor(chain); !ok {
		return ""
	}
	return "build_toolchain"
}

func (a *Agent) accountNamesLocked() map[string]string {
	return accountNamesAt(a.sensorRoot)
}

func accountNamesAt(root string) map[string]string {
	names := map[string]string{"0": "root"}
	if root == "" {
		return names
	}
	b, err := sensorRead(root, "/etc/passwd", 1<<20)
	if err != nil {
		return names
	}
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Split(line, ":")
		if len(f) >= 3 && f[0] != "" && f[2] != "" {
			names[f[2]] = f[0]
		}
	}
	return names
}

var dangerKinds = map[string]bool{"web_shell": true, "web_script_write": true, "ssh_success_after_failures": true, "temporary_script": true, "web_egress": true, "suspicious_process": true, "ssh_success_after_spray": true, webLoginAfterGuesses: true, "lateral_scan": true}

type inboxCopy struct{ title, explain, advice string }

var dangerCopy = map[string]inboxCopy{
	"web_shell": {"网站程序启动了命令行", "网站服务本不该去启动 shell。这通常意味着有人利用网站漏洞在服务器上执行命令，也可能是网站本身的正常功能（例如调用脚本）。",
		"点「查看并处置」，看当时有谁在访问网站。网站本来就会调用命令（例如生成缩略图、验证登录），可以归档；不认识的地址可以直接封禁，然后更新网站程序。"},
	"web_script_write": {"网站目录里出现了新的脚本文件", "网站目录中的脚本被新增或修改。攻击者常用这种方式放置后门，网站发布更新也会产生同样的变化。",
		"如果最近没有发布网站，请查看详情核对文件，确认不是你上传的就删除它并修改网站后台密码。"},
	"ssh_success_after_failures": {"多次密码错误后有人登录成功", "同一来源先连续输错密码，随后登录成功，这是密码被猜中的典型迹象。",
		"如果不是你本人登录，请立即修改该账号密码，并封禁这个来源地址。"},
	webLoginAfterGuesses: {"连续猜网站密码之后，被放行了一次", "同一来源先对网站的登录地址连续试密码，每次都得到同样的拒绝；随后有一次得到了不同的回应。多数网站只在登录成功时才这样回应，但也可能是网站的防爆破功能把它转到了别的页面。",
		"到网站后台看这个时间有没有登录记录。不是你们的人，就立即修改这个账号的密码、退出它的所有登录，并封禁这个来源地址。"},
	"temporary_script": {"临时目录里的脚本被运行", "临时目录任何人都能写入，攻击者常把脚本放在这里运行。",
		"如果不是你自己运行的脚本，请查看详情找出是哪个程序启动的。"},
	"web_egress": {"网站程序主动连接了外部地址", "连接外部的是网站启动的另一个程序，或者连接的不是网页、邮件这类常用端口。可能是正常调用第三方接口，也可能是被控制后向外回传数据。",
		"确认这是网站正常依赖的地址后，可以在设置里登记为预期依赖，之后不再提醒；不认识的地址，点「AI 解析」查清是谁在连接。"},
	"suspicious_process": {"有个正在运行的程序需要核对来源", "被标记的原因有两种，互相没关系：程序放在临时目录里运行（那里任何用户都能写，攻击者常把程序放在那），或者程序的文件已被删除、进程还在跑（升级系统或软件包替换文件后就会这样，旧进程要到重启才换掉）。",
		"先看详情里的路径和「变更记录」：那段时间刚升级过系统，多半是升级留下的旧进程，重启对应的服务或机器即可；不认识的程序，点「AI 解析」查它的来历。"},
	"ssh_success_after_spray": {"很多地址轮流猜密码之后，有人登录成功", "多个地址在轮流猜同一个账号的密码，随后一个从没在这里登录过的地址用密码登录成功。这是密码被猜中的迹象。",
		"如果是你本人换了网络登录，点「是我们做的」。否则请立即修改这个账号的密码、封禁这个地址，并点「AI 解析」查清登录之后发生了什么。"},
	"web_login_failure": {"有人在一分钟内连续猜登录密码", "同一个来源在一分钟里多次登录失败。人输错密码不会有这个频率，这是程序在试口令。如果它碰巧试对了，后果和 SSH 密码被猜到一样。",
		"建议给这个登录入口加限速（「三十六计」里的「以逸待劳」可以按来源限制连接速率），或封禁这个来源；同时确认账号密码足够长、不重复使用。"},
	"web_recon": {"网站路径访问异常，需要核对", "同一来源在较长窗口内访问了多个路径。普通错误响应可能来自失效链接、业务调用或路径探测；仅凭数量不能确认攻击。敏感文件或攻击专用路径的命中应结合具体请求单独判断。",
		"查看请求路径、目标站点和关联处置回执；不要因单条记录仍写观察就重复封禁，也不要把来源封禁当作漏洞已修复。"},
	"web_honeypot": {"有请求碰到了只为攻击者准备的路径", "这些路径（例如某些框架的调试接口、备份文件、常见的后门文件名）正常访客、搜索引擎都不会访问，只有拿着攻击工具在按清单找入口的请求才会碰到。服务器返回的是它本来就会返回的 404，没有提供任何内容。",
		"这一条几乎不可能是误报，但它证明的是「有人在打」，不是「已经打进来了」。建议直接封禁这个来源，并查看同一时间它还对哪些路径发过请求。"},
	"service_connect": {"同一来源反复发起 TCP 连接", "内核在较短时间内多次记录了入站新连接流量。客户端重连、重传和探测都可能产生这种记录。",
		"在详情中核对监听进程和协议依据，再对照服务认证日志，确认是否真的有失败登录。"},
	"web_blind_probe":      {"响应长度反复变化（历史模式记录）", "同一来源访问同一路径，状态码相同而响应长度反复变化。旧版曾将此过度定性为盲注；这类记录不能单独证明攻击。", "先核对业务调用和服务错误；没有独立攻击证据时，不据此自动封禁或修改代码。"},
	"web_response_pattern": {"响应长度反复变化", "访问日志出现同一来源、同一路径、相同状态码下的响应长度变化；正常业务也可能如此，尚无独立攻击证据。", "可与业务和认证日志交叉核对；此记录本身不授权自动封禁或代码修复。"},
	"lateral_scan": {"这台服务器在连接内网里的多台机器", "它在短时间内向内网多台机器的 SSH、远程桌面或数据库端口发起了连接。正常的服务器只和固定的几台机器往来；一台一台地试，是入侵者拿下一台机器后寻找下一台的做法（横向移动）。",
		"如果这台服务器本来就负责管理其他机器（跳板机、监控、批量运维），点「是我们做的」。否则请把它当作已经被入侵来处理：点「AI 解析」查清是哪个程序在连，并检查同一时间的其他提醒。"},
}

// What an attack driven by a program looks like from one host. None of these
// proves an intrusion, and each has an everyday explanation the owner can
// confirm in one click.
var speedCopy = map[string]inboxCopy{
	"machine_speed": {"有程序在用登录账号操作这台服务器", "这个账号执行命令的速度不是人手敲得出来的，说明有程序在用它操作服务器。可能是你自己的自动化工具（部署脚本、Ansible、AI 编程助手），也可能是拿到了账号密码的攻击程序：现在的攻击工具由 AI 驱动，一小时能执行上千条命令。",
		"这段时间你正在用工具操作这台服务器，就点「是我们做的」。不是的话：立即修改这个账号的密码、检查它的 SSH 登录密钥，并点「AI 解析」查清它做了什么。"},
	"ssh_spray": {"很多地址在同时猜 SSH 密码", "多个地址在一起猜密码，每个地址只试几次，躲在自动封禁的次数之下。这是程序在协同攻击，靠封地址挡不完。",
		"最有效的办法是关闭 SSH 密码登录、只用密钥，「资产漏洞 → 体检」里有分步做法。在那之前，确认每个能登录的账号都用了又长又乱的密码。"},
	"tunnel": {"服务器上有隧道或端口转发在运行", "隧道程序和 SSH 端口转发能把只在内部开放的服务送到外面，或者让外面的人绕过防火墙进来。运维和内网穿透会用到它们，入侵者也用它们给自己留一条通道。",
		"是你自己装的或开的（例如 frp 内网穿透、调试用的 SSH 转发），点「是我们做的」。不认识的话，点「AI 解析」查清它是谁启动的。"},
}

func (a *Agent) inboxLocked(now time.Time) []InboxGroup {
	groups, _ := a.inboxContextLocked(context.Background(), now, nil)
	return groups
}

func (a *Agent) inboxContextLocked(ctx context.Context, now time.Time, names map[string]string) ([]InboxGroup, error) {
	return a.inboxProjectionContext(ctx, now, names, true)
}

func (a *Agent) inboxCountsContext(ctx context.Context, now time.Time, names map[string]string) (map[string]int, error) {
	groups, err := a.inboxProjectionContext(ctx, now, names, false)
	if err != nil {
		return nil, err
	}
	return inboxCounts(groups), nil
}

// Both projections use this one classifier and the same evidence/folding order.
// Counts omit presentation work, not evidence or a classification condition.
func (a *Agent) inboxProjectionContext(ctx context.Context, now time.Time, names map[string]string, details bool) ([]InboxGroup, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// Most retained events are bulk telemetry, while the inbox needs only the
	// evidence of open matters. Do not copy ten thousand large Event values while
	// holding the state lock. Pointers are consumed here, never returned.
	evidence := map[string]*Event{}
	eligible := make([]*Alert, 0, len(a.state.Alerts))
	all, refs := false, 0
	for i := range a.state.Alerts {
		alert := &a.state.Alerts[i]
		if i%64 == 0 && ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if alert.Kind == "maintenance_change" || !openReview(&a.state, alert.ID) {
			continue
		}
		eligible = append(eligible, alert)
		if all {
			continue
		}
		for _, id := range alert.Evidence {
			if _, exists := evidence[id]; exists {
				continue
			}
			refs++
			if refs > len(a.state.Events) {
				all = true
				evidence = make(map[string]*Event, len(a.state.Events))
				break
			}
			evidence[id] = nil
		}
	}
	if len(eligible) > 0 {
		for i := range a.state.Events {
			if i%256 == 0 && ctx.Err() != nil {
				return nil, ctx.Err()
			}
			id := a.state.Events[i].ID
			if _, needed := evidence[id]; all || needed {
				evidence[id] = &a.state.Events[i]
			}
		}
	}
	account := func(uid string) string {
		if names == nil {
			names = a.accountNamesLocked()
		}
		if n := names[uid]; n != "" {
			return n
		}
		return "UID " + uid
	}
	groups := map[string]*InboxGroup{}
	places := map[string][]AlertPlace{}
	leads := map[string]time.Time{} // when the lead of a matter happened
	order := []string{}
	add := func(key string, g InboxGroup, alert *Alert, text string) {
		cur, ok := groups[key]
		if !ok {
			if !details {
				g = InboxGroup{Risk: g.Risk}
			}
			g.ID = key
			if details {
				g.First = alert.Time
				if !alert.FirstSeen.IsZero() {
					g.First = alert.FirstSeen
				}
			}
			cur = &g
			groups[key] = cur
			order = append(order, key)
		}
		// Preserve first-insertion risk even when later members differ.
		if !details {
			return
		}
		count := max(1, alert.Count)
		cur.Count += count
		cur.AlertIDs = append(cur.AlertIDs, alert.ID)
		first := alert.Time
		if !alert.FirstSeen.IsZero() {
			first = alert.FirstSeen
		}
		if first.Before(cur.First) {
			cur.First = first
		}
		if alert.Time.After(cur.Last) {
			cur.Last = alert.Time
		}
		// The matter opens on its latest alert of the highest severity: the row
		// says when it last happened, and that is what the owner came to see.
		rank, held := alertSeverity(alert.Severity), alertSeverity(cur.Severity)
		if cur.Lead == "" || rank > held || rank == held && alert.Time.After(leads[key]) {
			cur.Severity = alert.Severity
			cur.Lead, leads[key] = alert.ID, alert.Time
		}
		if len(alert.Places) == 0 {
			cur.Items = append(cur.Items, InboxItem{AlertID: alert.ID, Time: alert.Time, Text: text, Count: count})
			return
		}
		places[key] = addPlaces(places[key], alert.ownPlaces(), maxAlertPlaces)
	}
	type pending struct {
		// Borrowed only while the caller holds the live state lock (or uses its
		// immutable detached view). Never returned or passed to another goroutine.
		alert                            *Alert
		text, unit, uid                  string
		hasEvidence, sshKeys, self, sudo bool
		egress                           egressView
	}
	open := make([]pending, 0, len(eligible))
	external := []pending{}
	buildActors := map[string]string{}
	// Multiple alerts can refer to the same event. Only candidate paths need
	// an entry; cache the pure parse, never the owner or the classification.
	buildDirs := map[string]string{}
	buildDir := func(exe string) string {
		if !strings.HasPrefix(exe, goBuildPrefix) {
			return ""
		}
		if dir, ok := buildDirs[exe]; ok {
			return dir
		}
		dir := goBuildDir(exe)
		buildDirs[exe] = dir
		return dir
	}
	exposed := map[string]bool{}
	management := map[string]bool{}
	managementSource := func(source string) bool {
		if match, ok := management[source]; ok {
			return match
		}
		ip, _ := netip.ParseAddr(source)
		match := a.config.managementSource(ip)
		management[source] = match
		return match
	}
	for i, alert := range eligible {
		if i%64 == 0 && ctx.Err() != nil {
			return nil, ctx.Err()
		}
		p := pending{alert: alert}
		subject := ""
		for j, id := range alert.Evidence {
			if j%256 == 0 && ctx.Err() != nil {
				return nil, ctx.Err()
			}
			e := evidence[id]
			if e == nil {
				continue
			}
			p.hasEvidence = true
			if details && subject == "" {
				subject = e.Path
			}
			switch alert.Kind {
			case "service_stopped":
				p.unit = e.Path
			case "persistence_new", "persistence_changed", "persistence_removed":
				p.sshKeys = p.sshKeys || strings.HasSuffix(e.Path, "/authorized_keys")
			}
			p.egress.addLocked(a, alert, e)
			if uid, sudo, ok := sessionActor(e.ProcessChain); ok {
				p.uid, p.sudo, p.self = uid, p.sudo || sudo, true
				if dir := buildDir(e.Path); dir != "" {
					buildActors[dir] = uid
				}
			}
		}
		if details {
			p.text = kindLabel(alert.Kind)
			if len(p.egress.targets) > 0 {
				p.text += "：" + p.egress.text()
			} else if subject != "" {
				p.text += "：" + strings.TrimSuffix(subject, " (deleted)")
			} else if alert.Source != "" && alert.Source != "local" {
				p.text += "：" + alert.Source
			}
			if (alert.Kind == "web_probe" || alert.Kind == "web_error_burst" || alert.Kind == "web_login_failure") && len(alert.AssetIDs) == 0 && len(alert.AssetContext) == 0 {
				p.text += " · 未定位目标服务，请核对设置中的日志映射"
			}
		}
		open = append(open, p)
	}
	for i, p := range open {
		if i%64 == 0 && ctx.Err() != nil {
			return nil, ctx.Err()
		}
		alert := p.alert
		uid, sudo, self := p.uid, p.sudo, p.self
		if !self && alert.Kind == "suspicious_process" {
			// Build ownership can come from a later alert; its global map is now complete.
			for j, id := range alert.Evidence {
				if j%256 == 0 && ctx.Err() != nil {
					return nil, ctx.Err()
				}
				e := evidence[id]
				if e == nil {
					continue
				}
				if u, ok := buildActors[buildDir(e.Path)]; ok && u != "" {
					uid, self = u, true
				}
			}
		}
		compromised := alert.Compromise == "confirmed"
		if len(alert.RiskEvidence) > 0 && validIP(alert.Source) {
			exposed[alert.Source] = true
		}
		switch {
		case alert.Kind == "service_stopped":
			unit := p.unit
			g := InboxGroup{Kind: "service_stopped", Risk: riskDanger, Unit: unit}
			if details {
				g.Title = "AI 紧急停止了服务 " + unit
				g.Explain = "这个服务出现了被攻破的迹象，并且处于严重风险中，AI 为了阻止损失扩大把它停掉了。它现在对所有人都不可用。AI 的判断：" + alert.ActionDetail
				g.Advice = "先看同一时间的其他待处理事项，确认是不是真的被入侵。处理完（或确认是误判）后点「恢复服务」；恢复后 24 小时内 AI 不会再自动停止它。"
			}
			add("stopped:"+unit, g, alert, p.text)
		case !compromised && alert.Kind == "assistant_check":
			// Written by versions before v0.2.5, which took the same moment for
			// the cause. Nothing creates these any more.
			add("assistant_check", InboxGroup{Kind: "assistant_check", Risk: riskAttention, Title: "AI 巡检期间，网站程序启动过命令行",
				Explain: "这是旧版本留下的记录。旧版本看到两件事发生在同一时刻，就算成是 AI 巡检引起的。时间相同证明不了这一点，也可能是别人触发的。",
				Advice:  "看一下网站在那个时间的访问记录。有不认识的地址就封禁它；没有问题就点「知道了」归档。"}, alert, alert.Summary)
		case !compromised && testSource(alert.Source) && alert.Action != "protected" && !managementSource(alert.Source):
			add("test", InboxGroup{Kind: "test_traffic", Risk: riskRoutine, Title: "来自测试地址的模拟攻击",
				Explain: "这些请求来自专门留给测试和文档使用的保留地址，真实的互联网上不存在这些地址，通常是验收脚本或攻防演练产生的。",
				Advice:  "确认最近在做测试，就点「是我们做的」归档。"}, alert, p.text)
		case alert.Kind == "machine_speed":
			// A login drives these commands by definition, which is no comfort:
			// the question is who holds the login.
			c := speedCopy[alert.Kind]
			risk := riskAttention
			if alert.Severity == "high" || compromised {
				risk = riskDanger
			}
			add("speed:"+alert.Kind, InboxGroup{Kind: alert.Kind, Risk: risk, Title: c.title, Explain: c.explain, Advice: c.advice}, alert, alert.Summary)
		case !compromised && self && alert.Kind != "web_shell":
			actor := account(uid)
			g := InboxGroup{Kind: "self", Risk: riskRoutine, Actor: actor}
			if details {
				via := "通过 SSH 登录后"
				if sudo {
					via = "通过 SSH 登录并使用 sudo 后"
				}
				g.Title = "账号 " + actor + " 登录服务器后做的操作"
				g.Explain = "这些变化都能追溯到账号 " + actor + " " + via + "运行的程序，例如编译测试、安装或修改服务。"
				g.Advice = "是你或同事做的，点「是我们做的」即可。如果这些时间没人登录过服务器，说明密码或密钥可能已泄露，请立即修改 " + actor + " 的密码并检查 SSH 登录密钥。"
			}
			add("self:"+actor, g, alert, p.text)
		case !compromised && now.Sub(alert.Time) > staleAfter && !p.hasEvidence:
			add("stale", InboxGroup{Kind: "stale", Risk: riskStale, Title: "较早的旧提醒",
				Explain: "这些提醒发生在 3 天以前，之后没有再出现，相关证据也已按存储容量自动清理，已经无法核对细节。",
				Advice:  "建议直接归档。如果同样的情况再次发生，会生成新的提醒并保留完整证据。"}, alert, p.text)
		case alert.Kind == "persistence_new" || alert.Kind == "persistence_changed" || alert.Kind == "persistence_removed":
			if p.sshKeys {
				add("ssh_keys", InboxGroup{Kind: "ssh_keys", Risk: riskDanger, Title: "SSH 登录密钥被修改",
					Explain: "有人修改了允许免密码登录服务器的密钥清单。攻击者入侵后常在这里加入自己的密钥，以便长期进出。",
					Advice:  "如果是你自己添加或修改的密钥，点「是我们做的」。否则请立即检查这个文件，删除不认识的密钥并修改账号密码。"}, alert, p.text)
				continue
			}
			add("persistence", InboxGroup{Kind: "persistence", Risk: riskAttention, Title: "系统服务或计划任务发生变化",
				Explain: "开机自动运行的服务或计划任务被新增、修改或删除。安装软件和部署程序会这样做，攻击者为了长期驻留也会这样做。",
				Advice:  "看一眼下面的文件名，是你安装或部署的程序就点「是我们做的」；有不认识的，请点开查看详情。"}, alert, p.text)
		case alert.Kind == "tunnel_tool" || alert.Kind == "ssh_forward":
			c := speedCopy["tunnel"]
			add("speed:tunnel", InboxGroup{Kind: "tunnel", Risk: riskAttention, Title: c.title, Explain: c.explain, Advice: c.advice}, alert, alert.Summary)
		case alert.Kind == "ssh_spray":
			c := speedCopy[alert.Kind]
			g := InboxGroup{Kind: alert.Kind, Risk: riskAttention, Title: c.title, Explain: c.explain, Advice: c.advice}
			if a.posture.sshd == "read" && a.posture.sshdValue["passwordauthentication"] == "no" {
				g.Risk = riskRoutine
				g.Explain = "多个地址在一起猜密码。这台服务器已经关闭了 SSH 密码登录，它们猜不进来。"
				g.Advice = "不需要你做什么，点「知道了」归档即可。"
			}
			add("speed:"+alert.Kind, g, alert, alert.Summary)
		case !compromised && alert.Kind == siteRewriteKind:
			add("kind:"+alert.Kind, InboxGroup{Kind: alert.Kind, Risk: riskRoutine, Title: "网站程序在反复改写同一类脚本",
				Explain: "同一个程序在不停地重写同一批脚本，或者成批生成名字相似的脚本。很多网站的页面缓存就是这样工作的。最初几次已经按「新的脚本文件」逐条提醒过，之后只计数并定期留样。东皇钟没有检查这些文件的内容。",
				Advice:  "看一下文件所在目录：是网站自己的缓存目录，就点「是我们做的」。认不出这个目录，点「AI 解析」查清是哪个程序在写。"}, alert, p.text)
		case dangerKinds[alert.Kind] || compromised:
			if key, g, ok := p.egress.group(alert); ok && !compromised {
				add(key, g, alert, p.text)
				continue
			}
			c, ok := dangerCopy[alert.Kind]
			if !ok {
				c = inboxCopy{kindLabel(alert.Kind), "系统发现了可能已被入侵的迹象。", "请查看详情逐条核对。"}
			}
			add("danger:"+alert.Kind, InboxGroup{Kind: alert.Kind, Risk: riskDanger, Title: c.title, Explain: c.explain, Advice: c.advice}, alert, p.text)
		case alert.Source != "" && alert.Source != "local" && validIP(alert.Source):
			if alert.Action == "protected" || managementSource(alert.Source) {
				// Historical decisions have their own groups: today's exemption
				// neither rewrites a receipt nor makes a protected probe a block.
				g := InboxGroup{Kind: "source", Risk: riskAttention, Source: alert.Source}
				if details {
					g.Title = "受保护来源的告警：" + alert.Source
					g.Explain = "该来源当前在管理 IP 白名单中。以前是否封禁，请以各条告警当时的处置记录为准。"
					if alert.Action == "protected" {
						g.Explain = "处理告警时该来源受保护，因此未封禁。请在告警详情查看当时的依据。"
					}
					g.Advice = "核对这是否为授权活动；若关联了服务漏洞，请到「漏洞与修复」核对版本、修复并复扫。"
				}
				add("protection:"+alert.Action+":"+alert.Source, g, alert, p.text)
				continue
			}
			external = append(external, p)
		default:
			add("kind:"+alert.Kind, InboxGroup{Kind: alert.Kind, Risk: riskAttention, Title: kindLabel(alert.Kind),
				Explain: alert.Summary, Advice: "请查看详情核对，确认无害后点「是我们做的」。"}, alert, p.text)
		}
	}
	// Probing addresses: one that touched a vulnerable service always gets its
	// own matter; ones already blocked automatically need no decision; the
	// rest are listed singly while they are few and folded once they are many.
	handled, loose := map[string]bool{}, map[string]bool{}
	blockedAt, failedAt := map[string]time.Time{}, map[string]time.Time{}
	for _, p := range external {
		if p.alert.Action == "blocked" && !exposed[p.alert.Source] {
			handled[p.alert.Source] = true
			if !p.alert.ActionReused && p.alert.Time.After(blockedAt[p.alert.Source]) {
				blockedAt[p.alert.Source] = p.alert.Time
			}
		}
		if p.alert.Action == "failed" && p.alert.Time.After(failedAt[p.alert.Source]) {
			failedAt[p.alert.Source] = p.alert.Time
		}
	}
	for _, p := range external {
		// An earlier successful block cannot stand in for the result of a newer
		// response. In particular, an active restriction does not erase a later
		// failed attempt or establish that it covered the new evidence.
		if p.alert.Action != "blocked" && !p.alert.Time.Before(blockedAt[p.alert.Source]) {
			delete(handled, p.alert.Source)
		}
	}
	for _, p := range external {
		if source := p.alert.Source; !exposed[source] && !handled[source] {
			loose[source] = true
		}
	}
	enforcing := a.config.Mode == "enforce"
	for _, p := range external {
		source := p.alert.Source
		switch {
		case exposed[source] || !failedAt[source].IsZero() && !failedAt[source].Before(blockedAt[source]) || !handled[source] && len(loose) <= inboxSourceFold:
			blocked := a.state.Blocks[source].After(now) || manualBlocked(a.state.ManualBlocks, source, now)
			g := InboxGroup{Kind: "source", Risk: riskAttention, Source: source, Block: !blocked}
			if details {
				g.Title = "来自 " + source + " 的探测和攻击尝试"
				g.Explain = "这个地址对服务器做了扫描、猜密码或探测网站漏洞等动作。系统已经记录，目前没有发现成功入侵的迹象。"
				g.Advice = "公网上的扫描很常见，不必紧张。认识这个地址（例如自己的电脑）就点「是我们做的」；不认识且反复出现，可以直接封禁它。"
				if blocked {
					g.Explain += "它现在处于封禁中。"
					g.Advice = "该来源已有生效封禁，无需再次封禁。可在 AI 对话中查看回执并关联处理已覆盖的旧探测记录；也可以确认后归档。"
				}
				if !failedAt[source].IsZero() && !failedAt[source].Before(blockedAt[source]) {
					g.Explain = "该来源有自动封禁失败记录，较早的成功封禁不能证明这次处置已成功。"
					g.Advice = "查看失败回执并检查网络执行器；当前已有来源限制时也需核对其是否覆盖这次尝试。"
				}
			}
			add("source:"+source, g, p.alert, p.text)
		case handled[source]:
			add("handled", InboxGroup{Kind: "handled", Risk: riskRoutine,
				Advice: "不需要你做什么，点「知道了」归档即可。如果其中有你自己的地址，到「防护」里解除封禁，并把它加进不封禁名单。"}, p.alert, p.text)
		default:
			g := InboxGroup{Kind: "background", Risk: riskRoutine,
				Explain: "公网上的服务器每天都会被自动化工具扫描、猜密码，这很常见。这些地址只是在试探，目前没有发现成功入侵的迹象。",
				Advice:  "自动拦截已经开启，达到次数的地址会被临时封禁。这些还没到次数，点「知道了」归档即可。"}
			if !enforcing {
				g.Risk, g.Enable = riskAttention, true
				g.Advice = "建议开启自动拦截：之后这类地址会被自动临时封禁，不用再一个个处理。开启前这些记录可以直接归档。"
			}
			add("background", g, p.alert, p.text)
		}
	}
	if !details {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		out := make([]InboxGroup, 0, len(order))
		for _, key := range order {
			out = append(out, *groups[key])
		}
		return out, nil
	}
	for key, members := range map[string]map[string]bool{"handled": handled, "background": loose} {
		g, ok := groups[key]
		if !ok {
			continue
		}
		g.Sources = len(members)
		if key == "background" {
			g.Title = itoa(g.Sources) + " 个地址在试探你的服务器"
			continue
		}
		g.Title = "已自动拦截 " + itoa(g.Sources) + " 个攻击来源"
		g.Explain = "这些地址在猜 SSH 密码或反复试探网站，东皇钟已经把它们临时封禁。封禁到期自动解除，再犯会再次封禁，时间加倍。"
		for source := range members {
			g.Dropped += a.currentBlockEffectsLocked()[source].Packets
		}
		if g.Dropped > 0 {
			g.Explain += "封禁期间一共拦下它们 " + strconv.FormatUint(g.Dropped, 10) + " 个数据包。"
		}
	}
	for source := range exposed {
		if g, ok := groups["source:"+source]; ok {
			g.Explain = "这个地址探测了服务器上一个存在已知漏洞的服务。目前只看到探测，没有看到漏洞被成功利用的证据，但这个服务确实有被攻破的风险。"
			g.Advice = "认识这个地址（例如自己的电脑）就点「是我们做的」。不认识就先封禁它，并尽快到「漏洞与修复」里升级那个服务。"
			if a.state.Blocks[source].After(now) || manualBlocked(a.state.ManualBlocks, source, now) {
				g.Explain += "来源已封禁，但关联漏洞仍未修复。"
				g.Advice = "无需重复封禁。请到「漏洞与修复」处理服务本身并复扫；封禁不能代替漏洞修复，因此此风险仍保留待核验。"
			}
		}
	}
	rank := map[string]int{riskDanger: 0, riskAttention: 1, riskRoutine: 2, riskStale: 3}
	out := make([]InboxGroup, 0, len(order))
	for _, key := range order {
		g := *groups[key]
		sort.Slice(g.Items, func(i, j int) bool { return g.Items[i].Time.After(g.Items[j].Time) })
		// Where files were changed comes first, single files before directories
		// full of them, so that none of them loses its line.
		prefix := ""
		if repeatKind(g.Kind) != "web_script_write" {
			prefix = kindLabel("web_script_write") + "："
		}
		g.Items = append(placeItems(places[key], prefix), g.Items...)
		if len(g.Items) > maxInboxItems {
			g.Items = g.Items[:maxInboxItems]
		}
		out = append(out, g)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if rank[out[i].Risk] != rank[out[j].Risk] {
			return rank[out[i].Risk] < rank[out[j].Risk]
		}
		return out[i].Last.After(out[j].Last)
	})
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return out, nil
}

func validIP(s string) bool {
	_, err := netip.ParseAddr(s)
	return err == nil
}

func inboxCounts(groups []InboxGroup) map[string]int {
	out := map[string]int{"groups": len(groups), "needs_you": 0, "danger": 0}
	for _, g := range groups {
		if g.Risk == riskDanger || g.Risk == riskAttention {
			out["needs_you"]++
		}
		if g.Risk == riskDanger {
			out["danger"]++
		}
	}
	return out
}

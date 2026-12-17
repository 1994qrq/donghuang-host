package hostagent

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// The per-source rules of Detector look at one address at a time. Two things
// a coordinated or automated attack does are invisible that way: many
// addresses guessing passwords together, each staying under the count that
// gets one address noticed, and this host itself going from machine to
// machine on the internal network once someone is inside it.

const (
	// A spray is this many failures from at least this many addresses within
	// the detection window, none of which reached the per-source threshold.
	sprayFailures = 20
	spraySources  = 5
	sprayRepeat   = time.Hour

	// A lateral sweep is first connections to the management or database ports
	// of this many internal machines within the span.
	lateralHosts  = 8
	lateralSpan   = 10 * time.Minute
	lateralRepeat = 10 * time.Minute
)

type loginFailure struct {
	at       time.Time
	source   string
	user, id string
}

type outboundConn struct {
	at      time.Time
	dst     string
	port    uint16
	id, uid string
}

// watchedPorts are the ports the kernel reports first outbound connections
// to (firewall.go): remote administration and data stores, the doors an
// intruder tries on the machines next to this one.
var watchedPorts = map[uint16]string{22: "SSH", 23: "Telnet", 135: "Windows RPC", 139: "文件共享", 445: "文件共享", 1433: "SQL Server", 1521: "Oracle", 2375: "Docker", 2379: "etcd", 3306: "MySQL", 3389: "远程桌面", 5432: "PostgreSQL", 5900: "VNC", 5985: "WinRM", 6379: "Redis", 9200: "Elasticsearch", 11211: "Memcached", 27017: "MongoDB"}

func watchedPortList() string {
	ports := make([]int, 0, len(watchedPorts))
	for port := range watchedPorts {
		ports = append(ports, int(port))
	}
	sort.Ints(ports)
	out := make([]string, len(ports))
	for i, port := range ports {
		out[i] = itoa(port)
	}
	return strings.Join(out, ", ")
}

// Spray looks at SSH logins across all sources. established says the source
// of a successful login has logged in here before or is a management source.
func (d *Detector) Spray(ev Event, now time.Time, established bool) *Alert {
	window := time.Duration(d.config.WindowSeconds) * time.Second
	if ev.Source == "" || ev.Time.After(now.Add(time.Minute)) || ev.Time.Before(now.Add(-window)) {
		return nil
	}
	kept := d.failures[:0]
	for _, f := range d.failures {
		if f.at.After(now.Add(-window)) {
			kept = append(kept, f)
		}
	}
	d.failures = kept
	switch ev.Kind {
	case "ssh_failure":
		d.failures = append(d.failures, loginFailure{ev.Time, ev.Source, ev.User, ev.ID})
		if len(d.failures) > 1024 {
			d.failures = append([]loginFailure{}, d.failures[len(d.failures)-1024:]...)
		}
		each := map[string]int{}
		for _, f := range d.failures {
			each[f.source]++
		}
		sources, evidence := 0, []string{}
		for _, n := range each {
			if n < d.config.FailureThreshold {
				sources++
			}
		}
		for _, f := range d.failures {
			if each[f.source] < d.config.FailureThreshold {
				evidence = append(evidence, f.id)
			}
		}
		if sources < spraySources || len(evidence) < sprayFailures || now.Sub(d.lastSpray) < sprayRepeat {
			return nil
		}
		d.lastSpray = now
		summary := fmt.Sprintf("%d 个地址在 %d 秒内一共猜了 %d 次 SSH 密码，每个地址都没到单独告警的次数", sources, d.config.WindowSeconds, len(evidence))
		if len(evidence) > 32 {
			evidence = evidence[len(evidence)-32:]
		}
		return &Alert{ID: ev.ID + "-ssh_spray", Time: now.UTC(), Kind: "ssh_spray", Source: "multiple", Severity: "medium", Summary: summary, Evidence: evidence, Action: "observe",
			ActionDetail: "来源分散，每个地址都没到自动封禁的次数；关闭 SSH 密码登录可以让这类尝试全部失效"}
	case "ssh_success":
		if ev.Auth != "password" || established {
			return nil
		}
		others, evidence := map[string]bool{}, []string{}
		for _, f := range d.failures {
			if f.user == ev.User && f.source != ev.Source && !f.at.After(ev.Time) {
				others[f.source] = true
				evidence = append(evidence, f.id)
			}
		}
		if len(evidence) < d.config.FailureThreshold || len(others) < 3 {
			return nil
		}
		summary := fmt.Sprintf("%d 个地址轮流猜了账号 %s 的密码 %d 次，随后一个没有在这里登录过的地址用密码登录成功；需要核对是不是本人", len(others), ev.User, len(evidence))
		if len(evidence) > 31 {
			evidence = evidence[len(evidence)-31:]
		}
		return &Alert{ID: ev.ID + "-ssh_success_after_spray", Time: now.UTC(), Kind: "ssh_success_after_spray", Source: ev.Source, Severity: "high", Summary: summary, Evidence: append(evidence, ev.ID), Action: "observe", ActionDetail: "观察模式，仅告警"}
	}
	return nil
}

// Outbound looks at this host's first connections to internal machines.
// account names the user a kernel UID belongs to.
func (d *Detector) Outbound(ev Event, now time.Time, account func(uid string) string) *Alert {
	if ev.Destination == "" || ev.Time.After(now.Add(time.Minute)) || ev.Time.Before(now.Add(-lateralSpan)) {
		return nil
	}
	kept := d.outbound[:0]
	for _, c := range d.outbound {
		if c.at.After(now.Add(-lateralSpan)) && c.id != ev.ID {
			kept = append(kept, c)
		}
	}
	d.outbound = append(kept, outboundConn{ev.Time, ev.Destination, ev.Port, ev.ID, ev.UID})
	if len(d.outbound) > 2048 {
		d.outbound = append([]outboundConn{}, d.outbound[len(d.outbound)-2048:]...)
	}
	hosts, ports, users, evidence := map[string]bool{}, map[uint16]int{}, map[string]bool{}, []string{}
	for _, c := range d.outbound {
		hosts[c.dst] = true
		ports[c.port]++
		if c.uid != "" {
			users[account(c.uid)] = true
		}
		evidence = append(evidence, c.id)
	}
	if len(hosts) < lateralHosts || now.Sub(d.lastLateral) < lateralRepeat {
		return nil
	}
	d.lastLateral = now
	// The ports tried most often come first.
	tried := make([]uint16, 0, len(ports))
	for port := range ports {
		tried = append(tried, port)
	}
	sort.Slice(tried, func(i, j int) bool {
		if ports[tried[i]] != ports[tried[j]] {
			return ports[tried[i]] > ports[tried[j]]
		}
		return tried[i] < tried[j]
	})
	if len(tried) > 5 {
		tried = tried[:5]
	}
	names := make([]string, len(tried))
	for i, port := range tried {
		names[i] = strings.TrimSpace(watchedPorts[port] + " " + itoa(int(port)))
	}
	summary := fmt.Sprintf("这台服务器在 10 分钟内连接了内网 %d 台机器的管理或数据库端口（%s）", len(hosts), strings.Join(names, "、"))
	if len(users) > 0 {
		who := make([]string, 0, len(users))
		for user := range users {
			who = append(who, user)
		}
		sort.Strings(who)
		if len(who) > 3 {
			who = who[:3]
		}
		summary += "，由账号 " + strings.Join(who, "、") + " 的程序发起"
	}
	if len(evidence) > 32 {
		evidence = evidence[len(evidence)-32:]
	}
	return &Alert{ID: ev.ID + "-lateral_scan", Time: now.UTC(), Kind: "lateral_scan", Source: "local", Severity: "high", Summary: summary, Evidence: evidence, Action: "observe",
		ActionDetail: "只记录和提醒，没有拦截这些连接"}
}

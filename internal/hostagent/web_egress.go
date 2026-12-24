package hostagent

import (
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// Nearly every site looks up names, asks for updates, sends mail and talks to a
// database elsewhere. Calling each of those a danger leaves one on the list for
// good, and the day it matters nobody looks. What tells a visitor's command
// apart is who connects and where to: a program the site started instead of the
// site itself, a port no ordinary service uses, or the address that hands out
// the cloud account's credentials.

const egressSeverity = "medium"

// webPorts are the ones a site's own program is expected to call on the internet.
var webPorts = map[uint16]bool{25: true, 53: true, 80: true, 443: true, 465: true, 587: true}

// The metadata services of the cloud platforms. All but Alibaba Cloud's and the
// IPv6 one of AWS are link-local, and nothing else an application needs is.
var cloudMetadata = []netip.Addr{netip.MustParseAddr("100.100.100.200"), netip.MustParseAddr("fd00:ec2::254")}

func metadataService(ip netip.Addr, port uint16) bool {
	ip = ip.Unmap()
	return port != 53 && (ip.Is4() && ip.IsLinkLocalUnicast() || slices.Contains(cloudMetadata, ip))
}

// egressSeverityLocked rates one connection of a web service. The ordinary ones
// stay on record and on the list, as something to glance at.
func (a *Agent) egressSeverityLocked(chain []ProcessEvidence, assets []string, ip netip.Addr, port uint16) string {
	if metadataService(ip, port) || !privateSource(ip) && !webPorts[port] || !a.ownProgramLocked(chain, assets) && !deliversMail(chain, port) {
		return egressSeverity
	}
	return "low"
}

// deliversMail is for a site that leaves its letters to msmtp or a like program,
// which then does the talking to the mail server.
func deliversMail(chain []ProcessEvidence, port uint16) bool {
	switch port {
	case 25, 53, 465, 587:
		return len(chain) > 0 && mailProgram.MatchString(chain[0].Executable)
	}
	return false
}

// ownProgramLocked tells whether the service itself did it, not something it
// started. A Python or Node site that starts its own interpreter once more looks
// the same here, as does any code that runs inside the service.
func (a *Agent) ownProgramLocked(chain []ProcessEvidence, assets []string) bool {
	if len(chain) == 0 {
		return false
	}
	program := strings.TrimSuffix(chain[0].Executable, " (deleted)")
	for _, asset := range a.inventory.Assets {
		if !stringIn(assets, asset.ID) {
			continue
		}
		for _, p := range asset.Processes {
			if program != "" && program == strings.TrimSuffix(p.Executable, " (deleted)") {
				return true
			}
		}
	}
	return false
}

// egressView is what the list says about the connections of one alert.
type egressView struct {
	targets  []string
	metadata bool
	ordinary int
}

func (v *egressView) addLocked(a *Agent, alert *Alert, ev *Event) {
	ip, err := netip.ParseAddr(ev.Destination)
	if ev.Kind != "web_egress" || err != nil {
		return
	}
	v.targets = appendString(v.targets, net.JoinHostPort(ev.Destination, strconv.Itoa(int(ev.Port))))
	v.metadata = v.metadata || metadataService(ip, ev.Port)
	if a.egressSeverityLocked(ev.ProcessChain, alert.AssetIDs, ip, ev.Port) == "low" {
		v.ordinary++
	}
}

const shownTargets = 3

func (v *egressView) text() string {
	text := strings.Join(v.targets[:min(len(v.targets), shownTargets)], ", ")
	if len(v.targets) > shownTargets {
		text += " 等 " + itoa(len(v.targets)) + " 个地址"
	}
	return text
}

// group is the matter these connections belong to; unusual ones are a danger like
// any other and have their copy there. Earlier versions rated all of them alike,
// so one of theirs is looked at again while each of its connections is on record.
func (v *egressView) group(alert *Alert) (string, InboxGroup, bool) {
	switch {
	case alert.Kind != "web_egress":
	case v.metadata:
		return "danger:web_egress:metadata", InboxGroup{Kind: alert.Kind, Risk: riskDanger, Title: "网站程序访问了云服务器的元数据地址",
			Explain: "这个地址只有云服务器自己能访问，里面有这台服务器的身份信息；服务器绑定了实例角色的话，还能取到操作云账号的临时凭据。攻击者常利用网站漏洞，让网站替他去取。用了云厂商 SDK 的网站也会正常访问它。",
			Advice:  "网站没有用云厂商的 SDK，就点「AI 解析」查清是什么请求引起的，并到云控制台把这台服务器的元数据访问改成必须带令牌的加固模式。确认是网站自己的功能，点「知道了」。"}, true
	case alert.Severity == "low" || v.ordinary > 0 && v.ordinary == max(1, alert.Count):
		return "kind:web_egress", InboxGroup{Kind: alert.Kind, Risk: riskRoutine, Title: "网站程序访问了外部地址",
			Explain: "网站自己的程序查询了域名，或者连接了网页、邮件这类常用端口，或者连接了内网里的机器。检查更新、发邮件、调用支付或短信接口、使用另一台机器上的数据库都会这样。被入侵的网站也可能这样往外传数据，不过那时通常还会有「新的脚本文件」或「启动了命令行」的提醒。",
			Advice:  "看一眼下面的地址，没有可疑的就点「知道了」归档。"}, true
	}
	return "", InboxGroup{}, false
}

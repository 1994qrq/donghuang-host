package hostagent

import (
	"strings"
	"time"
)

// 隧道. A tunnel carries traffic past the firewall: it can publish a service
// that only listens inside, or give someone outside a way back in that no
// login record shows. Operators use them, and so does whoever wants to stay.
// Two kinds can be seen without reading command lines: a known tunnel program
// running, and a port held open by an SSH session rather than by a service.

// tunnelTools maps a program's name, up to its first separator, to what it is.
var tunnelTools = map[string]string{
	"frpc": "frp", "frps": "frp", "ngrok": "ngrok", "chisel": "chisel", "cloudflared": "Cloudflare Tunnel", "gost": "gost", "npc": "nps", "nps": "nps",
	"rathole": "rathole", "iox": "iox", "ew": "EarthWorm", "lcx": "lcx", "htran": "HTran", "stowaway": "Stowaway", "venom": "Venom", "ligolo": "Ligolo",
	"pingtunnel": "pingtunnel", "ptunnel": "ptunnel", "iodine": "iodine", "iodined": "iodine", "dnscat": "dnscat", "dns2tcpc": "dns2tcp", "dns2tcpd": "dns2tcp",
	"revsocks": "revsocks", "wstunnel": "wstunnel", "bore": "bore", "microsocks": "microsocks", "3proxy": "3proxy",
}

// tunnelTool names the tunnel program an executable is, or "".
func tunnelTool(exe string) string {
	name := strings.ToLower(programName(exe))
	if i := strings.IndexAny(name, "-_."); i > 0 {
		name = name[:i]
	}
	return tunnelTools[name]
}

// tunnelEventsLocked reports tunnel programs and SSH port forwards that were
// not there at the previous scan. seen carries the ones present now.
func (a *Agent) tunnelEventsLocked(processes []processObservation, seen map[string]time.Time, now time.Time) []Event {
	out := []Event{}
	byPID := map[int]processObservation{}
	for _, p := range processes {
		byPID[p.PID] = p
		tool := tunnelTool(p.Exe)
		if tool == "" {
			continue
		}
		mark := "tunnel|" + p.Fingerprint
		if a.seenProcesses[mark].IsZero() {
			out = append(out, Event{ID: behaviorEventID("tunnel_tool", p.Exe, p.Fingerprint, now), Time: now.UTC(), Kind: "tunnel_tool", Path: p.Exe, PID: p.PID, PPID: p.PPID, UID: p.UID,
				Summary: "隧道或内网穿透程序在运行：" + tool, Detail: "按程序文件名识别，改过名字的隧道程序认不出来；仅保存进程身份与执行路径，不采集命令行参数"})
		}
		seen[mark] = now
	}
	for _, asset := range a.inventory.Assets {
		if asset.Protocol != "tcp" || asset.Port == 0 {
			continue
		}
		for _, holder := range asset.Processes {
			p, running := byPID[holder.PID]
			if !running || p.Exe != holder.Executable {
				continue
			}
			where := asset.Address + ":" + itoa(int(asset.Port))
			summary := ""
			switch {
			case sshdProcess(p.Exe) && sshdProcess(byPID[p.PPID].Exe):
				// The daemon that accepts logins is a child of init; a port held
				// by one of its session processes was asked for by whoever logged in.
				if asset.BindScope == "loopback" && asset.Port >= 6010 && asset.Port < 6100 {
					continue // X11 forwarding
				}
				summary = "一个 SSH 登录会话在 " + where + " 上开了转发端口"
			case programName(p.Exe) == "ssh":
				summary = "本机的 ssh 客户端在 " + where + " 上开了转发端口"
			default:
				continue
			}
			mark := "forward|" + p.Fingerprint + "|" + where
			if a.seenProcesses[mark].IsZero() {
				out = append(out, Event{ID: behaviorEventID("ssh_forward", where, p.Fingerprint, now), Time: now.UTC(), Kind: "ssh_forward", Path: p.Exe, PID: p.PID, PPID: p.PPID, UID: p.UID, Port: asset.Port, Protocol: "TCP",
					Summary: summary, Detail: "连到这个端口的流量会经由那条 SSH 连接送到另一端，不经过防火墙的端口规则。监听范围：" + bindScopeLabel(asset.BindScope)})
			}
			seen[mark] = now
		}
	}
	return out
}

func bindScopeLabel(scope string) string {
	switch scope {
	case "loopback":
		return "仅本机"
	case "all_interfaces":
		return "所有网卡"
	}
	return "指定地址"
}

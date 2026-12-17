package hostagent

import (
	"sort"
	"strconv"
	"strings"
)

// identityMetricsLocked reports coverage, not accuracy. One service may own
// multiple network listeners and Unix sockets. No new evidence is exported.
func (a *Agent) identityMetricsLocked() map[string]any {
	type group struct{ network, unknown, inferred bool }
	groups := map[string]*group{}
	network, unix, unknownNet, inferredNet, unowned := 0, 0, 0, 0, 0
	for _, asset := range a.inventory.Assets {
		net := asset.Protocol == "tcp" || asset.Protocol == "udp"
		if net {
			network++
		} else {
			unix++
		}
		unknown := asset.ObservedType == "unknown"
		inferred := unknown && asset.Profile.Status == "ready" && asset.Profile.Inference != nil
		if net && unknown {
			unknownNet++
		}
		if net && inferred {
			inferredNet++
		}
		keys := []string{}
		for _, p := range asset.Processes {
			if p.PID == 1 && len(asset.Processes) > 1 {
				continue
			}
			key := p.Unit + "|" + p.Executable
			if p.Unit == "" {
				key = strconv.Itoa(p.PID) + "|" + p.StartTicks + "|" + p.Executable
			}
			if !stringIn(keys, key) {
				keys = append(keys, key)
			}
		}
		if len(keys) == 0 {
			unowned++
			continue
		}
		sort.Strings(keys)
		key := strings.Join(keys, "\x00")
		g := groups[key]
		if g == nil {
			g = &group{}
			groups[key] = g
		}
		g.network = g.network || net
		g.unknown = g.unknown || unknown
		g.inferred = g.inferred || inferred
	}
	unknownGroups, inferredGroups, networkGroups := 0, 0, 0
	for _, g := range groups {
		if g.network {
			networkGroups++
		}
		if g.unknown {
			unknownGroups++
		}
		if g.inferred {
			inferredGroups++
		}
	}
	return map[string]any{"network_listeners": network, "local_sockets": unix, "service_groups": len(groups), "network_service_groups": networkGroups, "unknown_network_listeners": unknownNet, "inferred_network_listeners": inferredNet, "unknown_service_groups": unknownGroups, "inferred_service_groups": inferredGroups, "unowned_assets": unowned, "accuracy": nil, "basis": "按已采集 systemd 单元与可执行文件归组；无单元时按进程启动身份归组。覆盖数量不是准确率，未人工核验的不计正确识别。"}
}

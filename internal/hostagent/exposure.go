package hostagent

import (
	"context"
	"sort"
	"strings"
	"time"

	"donghuang/internal/inventory"
)

// What can be known about a service without knowing its protocol?
//
// Not whether a login succeeded — that lives in the payload. But a listening
// socket has properties that are true of every program, including one written
// last week by the owner's own team: what address it is bound to, and which
// process holds it. A cache that was unreachable from the internet yesterday
// and is reachable today is a fact about the host, not an opinion about the
// software, and no table of product names is needed to see it.
//
// This is the layer that does not depend on any service cooperating: not on its
// log format, not on it having a log at all, not on knowing what it is.
//
// The comparison is against the last inventory snapshot, which is on disk and
// survives a restart. A restart does not silently adopt today's exposure as
// normal: the baseline it compares against was written before the restart.

type listenerView struct {
	Port      uint16
	Protocol  string
	Address   string
	BindScope string
	Program   string
	AssetID   string
}

type exposureState struct {
	views      map[string]listenerView
	baselineAt time.Time
}

// exposureFinding is one change worth telling somebody about, with how loudly.
type exposureFinding struct {
	Event    Event
	Severity string
}

func listenerKey(v listenerView) string {
	return v.Protocol + "/" + itoa(int(v.Port))
}

// listenerViews reduces a snapshot to the listeners this layer compares. A
// socket in another namespace, or one whose process could not be read, is kept
// and labelled as unknown rather than dropped: "we could not see it" is not
// the same as "it is not there".
func listenerViews(s inventory.Snapshot) map[string]listenerView {
	out := make(map[string]listenerView, len(s.Assets))
	for _, asset := range s.Assets {
		if asset.Port == 0 || asset.Protocol != "tcp" {
			continue
		}
		program := ""
		for _, pr := range asset.Processes {
			if base := programName(pr.Executable); base != "" {
				program = base
				break
			}
		}
		view := listenerView{
			Port: asset.Port, Protocol: asset.Protocol, Address: asset.Address,
			BindScope: asset.BindScope, Program: program, AssetID: asset.ID,
		}
		out[listenerKey(view)] = view
	}
	return out
}

// reachableFromOff reports a bind that something outside this host can reach.
// An unknown scope is treated as reachable: claiming a listener is safe when we
// could not read its binding is the mistake this layer exists to avoid.
func reachableFromOff(scope string) bool {
	switch scope {
	case "loopback", "local_socket":
		return false
	}
	return true
}

// exposureEvents compares two listener sets. It is pure so the rules can be
// tested without a host, and it says nothing about what any program does.
func exposureEvents(before, after map[string]listenerView, at time.Time) []exposureFinding {
	out := []exposureFinding{}
	keys := make([]string, 0, len(after))
	for key := range after {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		now := after[key]
		old, existed := before[key]
		label := now.Program
		if label == "" {
			label = "进程身份未取得的服务"
		}
		if !existed {
			if !reachableFromOff(now.BindScope) {
				continue
			}
			// A new public listener may be an ordinary install. It is reported
			// because nobody has looked at it yet, not because it is wrong.
			out = append(out, exposureFinding{Severity: "medium", Event: Event{
				Time: at, Kind: "exposure_new", Sensor: "inventory", Protocol: now.Protocol,
				Port: now.Port, Source: "local", AssetIDs: nonEmpty(now.AssetID),
				Summary: label + " 新出现对外监听：" + now.Address + ":" + itoa(int(now.Port)),
				Detail:  "上一次资产快照里没有这个监听，现在可以从本机之外访问。它可能是刚安装的服务，也可能是某处的配置被改宽了；这个判断不需要知道它是什么软件。",
			}})
			continue
		}
		if old.BindScope != now.BindScope {
			widened := reachableFromOff(now.BindScope)
			if widened {
				out = append(out, exposureFinding{Severity: "high", Event: Event{
					Time: at, Kind: "exposure_widened", Sensor: "inventory", Protocol: now.Protocol,
					Port: now.Port, Source: "local", AssetIDs: nonEmpty(now.AssetID),
					Summary: label + " 的监听范围从「" + bindScopeLabel(old.BindScope) + "」变成了「" + bindScopeLabel(now.BindScope) + "」",
					Detail: "同一个程序，绑定地址变了：" + old.Address + " → " + now.Address + "。这不需要服务自己汇报任何东西，也不需要知道它是什么协议；如果它本来就没有认证，这一步就是它暴露到公网的那一刻。",
				}})
			} else {
				out = append(out, exposureFinding{Event: Event{
					Time: at, Kind: "exposure_narrowed", Sensor: "inventory", Protocol: now.Protocol,
					Port: now.Port, Source: "local", AssetIDs: nonEmpty(now.AssetID),
					Summary: label + " 的监听范围收窄为「" + bindScopeLabel(now.BindScope) + "」",
					Detail:  "绑定地址从 " + old.Address + " 改为 " + now.Address + "；只在证据里记录，不告警。",
				}})
			}
		}
		if old.Program != now.Program {
			out = append(out, exposureFinding{Severity: "medium", Event: Event{
				Time: at, Kind: "exposure_program_changed", Sensor: "inventory", Protocol: now.Protocol,
				Port: now.Port, Source: "local", AssetIDs: nonEmpty(now.AssetID),
				Summary: "同一个端口换了程序在监听：" + orUnknown(old.Program) + " → " + orUnknown(now.Program),
				Detail:  "端口号相同，持有它的进程变了。这可能是正常替换，也可能是别的程序占了这个端口。",
			}})
		}
	}
	return out
}

func orUnknown(v string) string {
	if v == "" {
		return "身份未取得"
	}
	return v
}

func nonEmpty(v string) []string {
	if v == "" {
		return nil
	}
	return []string{v}
}

// CheckExposure compares the listeners just collected with the previous set.
// Findings go through the same durable path as every other observation.
func (a *Agent) CheckExposure(ctx context.Context, snapshot inventory.Snapshot) {
	now := listenerViews(snapshot)
	a.mu.Lock()
	previous := a.exposure
	if previous == nil {
		// No baseline yet: adopt this set. There is nothing to compare against,
		// and inventing a comparison against an empty host would report every
		// listener as new.
		a.exposure = &exposureState{views: now, baselineAt: snapshot.CollectedAt}
		a.mu.Unlock()
		return
	}
	a.mu.Unlock()
	findings := exposureEvents(previous.views, now, snapshot.CollectedAt)
	a.mu.Lock()
	a.exposure = &exposureState{views: now, baselineAt: previous.baselineAt}
	a.mu.Unlock()
	for _, finding := range findings {
		if err := a.RecordHostObservation(ctx, finding.Event, finding.Severity); err != nil {
			return
		}
	}
}

// exposureStatusLocked is what the console shows: how many listeners are
// exposed, and when the comparison started. A baseline that is young is
// reported as young — "no change since baseline" is not "nothing is exposed".
func (a *Agent) exposureStatusLocked() map[string]any {
	if a.exposure == nil {
		return map[string]any{"state": "pending", "detail": "尚未取得资产快照，监听变化对比未开始"}
	}
	exposed := []map[string]any{}
	for _, view := range a.exposure.views {
		if !reachableFromOff(view.BindScope) {
			continue
		}
		exposed = append(exposed, map[string]any{
			"port": view.Port, "address": view.Address, "protocol": view.Protocol,
			"program": view.Program, "bind_scope": view.BindScope, "asset_id": view.AssetID,
		})
	}
	sort.Slice(exposed, func(i, j int) bool {
		return exposed[i]["port"].(uint16) < exposed[j]["port"].(uint16)
	})
	return map[string]any{
		"state": "active", "listeners": len(a.exposure.views), "exposed": len(exposed),
		"baseline_at": a.exposure.baselineAt, "public": exposed,
		"detail": strings.Join([]string{
			"对比的是上一份资产快照，重启不会把它重置成当前状态",
		}, "；"),
	}
}

package hostagent

import (
	"context"
	"net"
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
	// LastProgram is the last program read on this port, for a read that could
	// not tell. Not knowing who holds a port is not proof that it changed hands.
	LastProgram string
	executable  string
}

func (v listenerView) known() string {
	if v.Program != "" {
		return v.Program
	}
	return v.LastProgram
}

// A service that restarts while the inventory runs is missing from one snapshot
// and back in the next. The port is remembered so that its return is compared
// with what it was instead of being reported as new. After a while only the same
// program is taken for the same service: a port that was given up is as good a
// place as any for somebody else.
const (
	closedListenerMemory = 24 * time.Hour
	closedListenerPause  = time.Hour
)

type closedListener struct {
	view listenerView
	at   time.Time
}

func (c closedListener) recalled(now listenerView, open bool, at time.Time) bool {
	gone := at.Sub(c.at)
	return gone < closedListenerPause || gone < closedListenerMemory && (!open || now.executable != "" && now.executable == c.view.executable)
}

type exposureState struct {
	views      map[string]listenerView
	closed     map[string]closedListener
	unreported map[string]*listenerView // what a change was compared with when it could not be written; nil: the port was not open
	baselineAt time.Time
}

// before is everything a new listener set is compared with.
func (e *exposureState) before(now map[string]listenerView, at time.Time) map[string]listenerView {
	out := make(map[string]listenerView, len(e.views)+len(e.closed))
	for key, gone := range e.closed {
		if view, open := now[key]; gone.recalled(view, open, at) {
			out[key] = gone.view
		}
	}
	for key, view := range e.views {
		out[key] = view
	}
	for key, view := range e.unreported {
		if delete(out, key); view != nil {
			out[key] = *view
		}
	}
	return out
}

// next adopts a listener set, keeping what closed and what could not be read.
func (e *exposureState) next(before, now map[string]listenerView, at time.Time) *exposureState {
	out := &exposureState{views: make(map[string]listenerView, len(now)), closed: map[string]closedListener{}, baselineAt: e.baselineAt}
	for key, view := range now {
		view.LastProgram = ""
		if view.Program == "" {
			view.LastProgram = before[key].known()
		}
		out.views[key] = view
	}
	for key, view := range before {
		if _, open := now[key]; open {
			continue
		}
		gone, was := e.closed[key]
		if _, open := e.views[key]; open || !was {
			gone = closedListener{view, at}
		}
		out.closed[key] = gone
	}
	return out
}

// exposureFinding is one change worth telling somebody about, with how loudly.
type exposureFinding struct {
	Key      string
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
		program, executable := "", ""
		for _, pr := range asset.Processes {
			if base := programName(pr.Executable); base != "" {
				program, executable = base, strings.TrimSuffix(pr.Executable, " (deleted)")
				break
			}
		}
		view := listenerView{
			Port: asset.Port, Protocol: asset.Protocol, Address: asset.Address,
			BindScope: asset.BindScope, Program: program, AssetID: asset.ID, executable: executable,
		}
		// One port can be bound more than once. What counts is the widest bind.
		key := listenerKey(view)
		if have, bound := out[key]; bound && bindWidth(have.BindScope) > bindWidth(view.BindScope) {
			continue
		}
		out[key] = view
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

// bindWidth orders binds by how much can reach them. One that was not read
// counts as the widest, for the same reason as above.
func bindWidth(scope string) int {
	if width, known := scopeWidth[scope]; known {
		return width
	}
	return scopeWidth["all_interfaces"]
}

// exposureEvents compares two listener sets. It is pure so the rules can be
// tested without a host, and it says nothing about what any program does.
func exposureEvents(before, after map[string]listenerView, at time.Time) []exposureFinding {
	out := []exposureFinding{}
	add := func(key, severity string, ev Event) {
		// Evidence is deduplicated by id, so each change needs its own. Without
		// one, every change after the first was taken for a repeat and dropped.
		ev.ID = sensorID("exposure", ev.Kind, key, at.UTC().Format(time.RFC3339Nano))
		out = append(out, exposureFinding{key, ev, severity})
	}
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
			add(key, unlessOwn(now, "medium"), Event{
				Time: at, Kind: "exposure_new", Sensor: "inventory", Protocol: now.Protocol,
				Port: now.Port, Source: "local", AssetIDs: nonEmpty(now.AssetID),
				Summary: label + " 新出现对外监听：" + net.JoinHostPort(now.Address, itoa(int(now.Port))),
				Detail:  "上一次资产快照里没有这个监听，现在可以从本机之外访问。它可能是刚安装的服务，也可能是某处的配置被改宽了；这个判断不需要知道它是什么软件。",
			})
			continue
		}
		if from, to := bindWidth(old.BindScope), bindWidth(now.BindScope); from != to {
			if to > from {
				add(key, unlessOwn(now, "high"), Event{
					Time: at, Kind: "exposure_widened", Sensor: "inventory", Protocol: now.Protocol,
					Port: now.Port, Source: "local", AssetIDs: nonEmpty(now.AssetID),
					Summary: label + " 的监听范围从「" + bindScopeLabel(old.BindScope) + "」变成了「" + bindScopeLabel(now.BindScope) + "」",
					Detail:  "同一个程序，绑定地址变了：" + old.Address + " → " + now.Address + "。这不需要服务自己汇报任何东西，也不需要知道它是什么协议；如果它本来就没有认证，这一步就是它暴露到公网的那一刻。",
				})
			} else {
				add(key, "", Event{
					Time: at, Kind: "exposure_narrowed", Sensor: "inventory", Protocol: now.Protocol,
					Port: now.Port, Source: "local", AssetIDs: nonEmpty(now.AssetID),
					Summary: label + " 的监听范围收窄为「" + bindScopeLabel(now.BindScope) + "」",
					Detail:  "绑定地址从 " + old.Address + " 改为 " + now.Address + "；只在证据里记录，不告警。",
				})
			}
		}
		was := old.known()
		switch {
		case now.Program == "" || now.Program == was:
		case was == "":
			add(key, "", Event{
				Time: at, Kind: "exposure_identified", Sensor: "inventory", Protocol: now.Protocol,
				Port: now.Port, Source: "local", AssetIDs: nonEmpty(now.AssetID),
				Summary: "端口 " + itoa(int(now.Port)) + " 的监听程序已确认：" + now.Program,
				Detail:  "上一次采集没有取得这个端口的进程身份，这一次取得了；只在证据里记录，不告警。",
			})
		default:
			add(key, "medium", Event{
				Time: at, Kind: "exposure_program_changed", Sensor: "inventory", Protocol: now.Protocol,
				Port: now.Port, Source: "local", AssetIDs: nonEmpty(now.AssetID),
				Summary: "同一个端口换了程序在监听：" + was + " → " + now.Program,
				Detail:  "端口号相同，持有它的进程变了。这可能是正常替换，也可能是别的程序占了这个端口。",
			})
		}
	}
	return out
}

// unlessOwn keeps the record but not the alert when the port is this product's
// own console: only root can open it to other machines, and just did.
func unlessOwn(v listenerView, severity string) string {
	if v.executable == "/usr/local/bin/donghuang-host" {
		return ""
	}
	return severity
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
	before := previous.before(now, snapshot.CollectedAt)
	findings := exposureEvents(before, now, snapshot.CollectedAt)
	next := previous.next(before, now, snapshot.CollectedAt)
	for i, finding := range findings {
		if err := a.RecordHostObservation(ctx, finding.Event, finding.Severity); err != nil {
			// Not on disk, so not reported. The next inventory compares these
			// ports with the same state again and finds the change once more.
			next.unreported = map[string]*listenerView{}
			for _, lost := range findings[i:] {
				next.unreported[lost.Key] = nil
				if old, existed := before[lost.Key]; existed {
					next.unreported[lost.Key] = &old
				}
			}
			break
		}
	}
	a.mu.Lock()
	a.exposure = next
	a.mu.Unlock()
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

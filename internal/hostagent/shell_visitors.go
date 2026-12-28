package hostagent

import (
	"net/netip"
	"slices"
	"time"
)

// AlertVisitor is an address a site logged around the moment a web service
// started a shell. Being there at that moment is not proof: a site also starts
// shells for its own jobs. The console lists the address for the owner to judge
// and to block; nothing is blocked because of this list alone.
type AlertVisitor struct {
	Source   string    `json:"source"`
	Time     time.Time `json:"time"`
	Method   string    `json:"method,omitempty"`
	Path     string    `json:"path,omitempty"`
	Site     string    `json:"site,omitempty"`
	Status   int       `json:"status,omitempty"`
	Requests int       `json:"requests"`
}

// AlertVisitors is absent until the logs of that moment have been read.
type AlertVisitors struct {
	Nearest []AlertVisitor `json:"nearest,omitempty"`
	// Sources counts every address seen, also those not listed.
	Sources int `json:"sources"`
	// Partial says the logs held more requests than could be kept.
	Partial bool `json:"partial,omitempty"`
}

const (
	maxAlertVisitors = 5
	maxSiteVisits    = 2048
	maxShellMoments  = 16
	siteVisitMemory  = 2 * time.Minute
	// A request is logged when it ends, with a resolution of one second, so
	// the one that started a shell usually carries the same second or a later
	// one. A shell that keeps its request open is not logged at all.
	visitBefore = time.Second
	visitAfter  = 10 * time.Second
	// shellSettle leaves the log reader one more pass after the window ends.
	shellSettle = visitAfter + 6*time.Second
	shellExpire = 5 * time.Minute
)

// shellMoment is a shell whose visitors have not been looked up yet.
type shellMoment struct {
	event string
	at    time.Time
}

// siteVisits is what the log reader remembers of the last two minutes. Only the
// reader touches it, one pass at a time.
type siteVisits struct {
	rows []AlertVisitor
	// lost is the time of the newest request that had to be dropped.
	lost time.Time
}

func (v siteVisits) with(events []Event, now time.Time) siteVisits {
	rows := slices.DeleteFunc(slices.Clone(v.rows), func(r AlertVisitor) bool { return now.Sub(r.Time) > siteVisitMemory })
	for _, e := range events {
		if e.Sensor != "web_log" || e.Source == "" || e.Method == "" || now.Sub(e.Time) > siteVisitMemory || e.Time.After(now.Add(time.Minute)) {
			continue
		}
		row := AlertVisitor{Source: e.Source, Time: e.Time, Method: e.Method, Path: e.Path, Site: e.VHost, Status: e.HTTPStatus, Requests: 1}
		if row.Site == "" && e.Request != nil {
			row.Site = e.Request.Site
		}
		rows = append(rows, row)
	}
	slices.SortStableFunc(rows, func(a, b AlertVisitor) int { return a.Time.Compare(b.Time) })
	out := siteVisits{rows: rows, lost: v.lost}
	if over := len(rows) - maxSiteVisits; over > 0 {
		out.lost = rows[over-1].Time
		out.rows = slices.Clone(rows[over:])
	}
	return out
}

func (v siteVisits) around(at time.Time) AlertVisitors {
	from, to := at.Add(-visitBefore).Truncate(time.Second), at.Add(visitAfter)
	distance := func(r AlertVisitor) time.Duration {
		return r.Time.Sub(at.Truncate(time.Second)).Abs()
	}
	nearest := map[string]AlertVisitor{}
	for _, r := range v.rows {
		if r.Time.Before(from) || r.Time.After(to) {
			continue
		}
		best, seen := nearest[r.Source]
		count := best.Requests + 1
		if !seen || distance(r) < distance(best) {
			best = r
		}
		best.Requests = count
		nearest[r.Source] = best
	}
	out := AlertVisitors{Sources: len(nearest), Partial: !v.lost.IsZero() && !v.lost.Before(from)}
	for _, r := range nearest {
		out.Nearest = append(out.Nearest, r)
	}
	slices.SortFunc(out.Nearest, func(a, b AlertVisitor) int {
		if d := distance(a) - distance(b); d != 0 {
			return int(d / time.Millisecond)
		}
		if a.Source < b.Source {
			return -1
		}
		return 1
	})
	out.Nearest = out.Nearest[:min(len(out.Nearest), maxAlertVisitors)]
	return out
}

// noteShellLocked asks the log reader for the visitors of a shell that raised an
// alert. A shell that was only counted has no alert to attach them to.
func (a *Agent) noteShellLocked(state *State, ev Event) {
	if ev.Kind != "web_shell" || a.status.Replay || !a.config.Sensors.WebLogs || len(a.shellMoments) >= maxShellMoments || alertCiting(state, ev.ID) < 0 {
		return
	}
	a.shellMoments = append(a.shellMoments, shellMoment{event: ev.ID, at: ev.Time})
}

func alertCiting(state *State, event string) int {
	for i := len(state.Alerts) - 1; i >= 0; i-- {
		if stringIn(state.Alerts[i].Evidence, event) {
			return i
		}
	}
	return -1
}

// dueShells returns the shells whose window the logs have passed. While a log
// is still behind, its visitors of that moment may not have been read.
func (a *Agent) dueShells(batches []webLogBatch, now time.Time) []shellMoment {
	readable, wait := false, shellSettle
	for _, b := range batches {
		if b.source.Service != "" || !b.readable {
			continue
		}
		readable = true
		if b.status.State == "backlog" {
			wait = siteVisitMemory - visitBefore - 5*time.Second
		}
	}
	if !readable {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	due := []shellMoment{}
	for _, m := range a.shellMoments {
		if now.Sub(m.at) >= wait {
			due = append(due, m)
		}
	}
	return due
}

// attachVisitors writes what was found into the alerts. The first shell of an
// alert keeps its visitors when a later one had none.
func attachVisitors(state *State, visits siteVisits, due []shellMoment) bool {
	changed := false
	for _, m := range due {
		i := alertCiting(state, m.event)
		if i < 0 {
			continue
		}
		found := visits.around(m.at)
		if old := state.Alerts[i].Visitors; old != nil && len(old.Nearest) > 0 && len(found.Nearest) == 0 {
			continue
		}
		state.Alerts[i].Visitors = &found
		changed = true
	}
	return changed
}

// settleShells forgets the shells that were answered and those too old to be.
func (a *Agent) settleShells(done []shellMoment, now time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.shellMoments = slices.DeleteFunc(a.shellMoments, func(m shellMoment) bool {
		return slices.Contains(done, m) || now.Sub(m.at) > shellExpire
	})
}

// VisitorView is a visitor as the console shows it.
type VisitorView struct {
	AlertVisitor
	// Local is this host asking itself; Protected is on the owner's allowlist.
	Local     bool `json:"local,omitempty"`
	Protected bool `json:"protected,omitempty"`
}

func (a *Agent) visitorsLocked(alert Alert) map[string]any {
	if repeatKind(alert.Kind) != "web_shell" {
		return nil
	}
	if alert.Visitors == nil {
		return map[string]any{"state": "unread"}
	}
	rows := []VisitorView{}
	for _, v := range alert.Visitors.Nearest {
		ip, err := netip.ParseAddr(v.Source)
		if err != nil {
			continue
		}
		rows = append(rows, VisitorView{AlertVisitor: v, Local: ip.IsLoopback(), Protected: a.config.Protected(ip)})
	}
	return map[string]any{"state": "read", "nearest": rows, "sources": alert.Visitors.Sources, "partial": alert.Visitors.Partial}
}

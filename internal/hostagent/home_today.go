package hostagent

import (
	"sort"
	"time"
)

// todayGroup is one kind of thing that happened today, in the words the first
// screen uses. A single total ("181 次") tells the reader nothing they can act
// on: they need to know which things happened, how many times each, and when
// the first and last one were seen.
type todayGroup struct {
	Kind     string           `json:"kind"`
	Label    string           `json:"label"`
	Count    int              `json:"count"`
	First    time.Time        `json:"first"`
	Last     time.Time        `json:"last"`
	Examples []map[string]any `json:"examples"`
}

// todayLocked groups the alerts recorded since local midnight. "Info" records
// (routine maintenance, baselines) are left out of the count and stay visible
// in the full record; counting them as "异常" is how a quiet day looks busy.
func (a *Agent) todayLocked(now time.Time) map[string]any {
	local := now.In(time.Local)
	since := time.Date(local.Year(), local.Month(), local.Day(), 0, 0, 0, 0, time.Local)
	groups := map[string]*todayGroup{}
	total := 0
	for _, alert := range a.state.Alerts {
		if alert.Time.Before(since) || alert.Severity == "info" {
			continue
		}
		n := alert.Count
		if n < 1 {
			n = 1
		}
		total += n
		// A merged record's Count covers every observation since it started.
		// The span starts at FirstSeen when that is today, so the reader can
		// see whether "N 次" really sits inside the window being described.
		start := alert.Time
		if !alert.FirstSeen.IsZero() && !alert.FirstSeen.Before(since) && alert.FirstSeen.Before(start) {
			start = alert.FirstSeen
		}
		g := groups[alert.Kind]
		if g == nil {
			g = &todayGroup{Kind: alert.Kind, Label: kindLabel(alert.Kind), First: start, Last: alert.Time}
			groups[alert.Kind] = g
		}
		g.Count += n
		if start.Before(g.First) {
			g.First = start
		}
		if alert.Time.After(g.Last) {
			g.Last = alert.Time
		}
		if len(g.Examples) < 5 {
			g.Examples = append(g.Examples, map[string]any{
				"id": alert.ID, "time": alert.Time, "source": alert.Source,
				"summary": alert.Summary, "severity": alert.Severity,
			})
		}
	}
	out := make([]*todayGroup, 0, len(groups))
	for _, g := range groups {
		out = append(out, g)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Last.After(out[j].Last)
	})
	return map[string]any{"since": since, "count": total, "groups": out}
}

package hostagent

import (
	"cmp"
	"path"
	"slices"
	"strings"
	"time"
)

// One alert takes in everything of its kind for ten minutes and links the last
// 128 records. Installing a plugin writes thousands of scripts, so a script
// somebody else drops in those minutes would be one more in a count: not named
// in the list, not in the detail, not given to the assistant.
//
// Places keep where the changes were, in bounded space. What belongs together
// is folded into the directory it shares; what lies apart keeps its own line.
const (
	maxAlertPlaces = 12
	maxShownPlaces = maxInboxItems
)

const (
	placeFiles = "files" // files directly in Path
	placeTree  = "tree"  // Path and everything below it
)

type AlertPlace struct {
	Path   string    `json:"path"`
	Scope  string    `json:"scope,omitempty"` // empty: one file
	Count  int       `json:"count"`
	First  time.Time `json:"first"`
	Last   time.Time `json:"last"`
	Latest string    `json:"latest,omitempty"` // the last file changed there
	Event  string    `json:"event,omitempty"`  // a record that shows it
	Alert  string    `json:"alert,omitempty"`  // whose change was the last, where alerts are listed together
}

func placesOf(ev Event) []AlertPlace {
	if repeatKind(ev.Kind) != "web_script_write" || !strings.HasPrefix(ev.Path, "/") {
		return nil
	}
	return []AlertPlace{{Path: path.Clean(ev.Path), Count: 1, First: ev.Time, Last: ev.Time, Event: ev.ID}}
}

func (p AlertPlace) dir() string {
	if p.Scope == "" {
		return path.Dir(p.Path)
	}
	return p.Path
}

func (p AlertPlace) several() int {
	return min(len(p.Scope), 1)
}

func (p AlertPlace) latest() string {
	if p.Scope == "" {
		return p.Path
	}
	return p.Latest
}

func below(dir, p string) bool {
	return p == dir || strings.HasPrefix(p, strings.TrimSuffix(dir, "/")+"/")
}

func (p AlertPlace) covers(q AlertPlace) bool {
	switch p.Scope {
	case placeTree:
		return below(p.Path, q.dir())
	case placeFiles:
		return q.Scope != placeTree && q.dir() == p.Path
	}
	return false
}

func (p *AlertPlace) take(q AlertPlace) {
	p.Count += q.Count
	if q.First.Before(p.First) {
		p.First = q.First
	}
	if p.Event == "" {
		p.Event = q.Event
	}
	if q.Last.Before(p.Last) {
		return
	}
	p.Last, p.Alert = q.Last, q.Alert
	if p.Scope != "" {
		p.Latest = q.latest()
	}
	if q.Event != "" {
		p.Event = q.Event
	}
}

// addPlaces merges more into have and returns a new list of at most limit.
func addPlaces(have, more []AlertPlace, limit int) []AlertPlace {
	if len(more) == 0 && len(have) <= limit {
		return have
	}
	out := slices.Clone(have)
	for _, q := range more {
		out = placeInto(out, q)
	}
	for len(out) > limit {
		out = foldClosest(out)
	}
	return out
}

func placeInto(places []AlertPlace, q AlertPlace) []AlertPlace {
	in, beside := -1, false
	for i, p := range places {
		if p.Path == q.Path && p.Scope == q.Scope {
			places[i].take(q)
			return places
		}
		if p.covers(q) && (in < 0 || len(p.Path) > len(places[in].Path)) {
			in = i
		}
		beside = beside || p.Scope == "" && q.Scope == "" && p.dir() == q.dir()
	}
	switch {
	case in < 0:
		return gather(places, q, false)
	case beside && places[in].Scope == placeTree:
		// A second file next to one that stands alone: the two belong together
		// more than either belongs to the wide directory above them.
		return gather(append(places, q), AlertPlace{Path: q.dir(), Scope: placeFiles}, true)
	}
	places[in].take(q)
	return places
}

// gather appends q together with the places it covers. A lone file below it
// keeps its own line unless it is what q was made for.
func gather(places []AlertPlace, q AlertPlace, lone bool) []AlertPlace {
	kept := places[:0]
	for _, p := range places {
		if !q.covers(p) || p.Scope == "" && !lone {
			kept = append(kept, p)
			continue
		}
		if q.Count == 0 {
			q.First = p.First
		}
		q.take(p)
	}
	return append(kept, q)
}

// foldClosest joins the places that lie closest together: those whose shared
// directory is deepest, files side by side before the branches next to them. Of
// equals it leaves lone files alone, then takes the directory that joins more.
// A lone file elsewhere shares only a directory near the top with the rest, so
// it is the last to lose its line.
func foldClosest(places []AlertPlace) []AlertPlace {
	// Everything below one directory is adjacent in this order, so the deepest
	// shared directory is that of two neighbours.
	slices.SortStableFunc(places, func(a, b AlertPlace) int {
		return cmp.Or(cmp.Compare(a.dir()+"/", b.dir()+"/"), cmp.Compare(a.Scope, b.Scope))
	})
	var best AlertPlace
	bestRank, bestLone := []int{-1, 0, 0}, false
	for i, q := range places[1:] {
		p := places[i]
		c := AlertPlace{Path: sharedDir(p.dir(), q.dir()), Scope: placeTree}
		depth := 2 * strings.Count(strings.TrimSuffix(c.Path, "/"), "/")
		if p.Scope != placeTree && q.Scope != placeTree && p.dir() == q.dir() {
			c.Scope = placeFiles
			depth += 3
		}
		joined, folded := 0, 0
		for _, r := range places {
			if c.covers(r) {
				joined++
				folded += r.several()
			}
		}
		if rank := []int{depth, min(folded, 2) / 2, joined}; slices.Compare(rank, bestRank) > 0 {
			best, bestRank, bestLone = c, rank, folded < 2
		}
	}
	return gather(places, best, bestLone)
}

func sharedDir(a, b string) string {
	for !below(a, b) {
		a = path.Dir(a)
	}
	return a
}

// shownPlaces is the short form for a reader: what stands alone comes first.
func shownPlaces(places []AlertPlace, limit int) []AlertPlace {
	out := slices.Clone(addPlaces(places, nil, limit))
	slices.SortStableFunc(out, func(a, b AlertPlace) int {
		return cmp.Or(cmp.Compare(a.several(), b.several()), cmp.Compare(a.Count, b.Count), b.Last.Compare(a.Last))
	})
	return out
}

// ownPlaces are the places of an alert, marked as its own.
func (al Alert) ownPlaces() []AlertPlace {
	out := slices.Clone(al.Places)
	for i := range out {
		out[i].Alert = al.ID
	}
	return out
}

func placeItems(places []AlertPlace, prefix string) []InboxItem {
	shown := shownPlaces(places, maxShownPlaces)
	out := make([]InboxItem, 0, len(shown))
	for _, p := range shown {
		out = append(out, InboxItem{AlertID: p.Alert, Time: p.Last, Text: prefix + p.text(), Count: p.Count})
	}
	return out
}

// text names the place in one line.
func (p AlertPlace) text() string {
	switch p.Scope {
	case placeFiles:
		return strings.TrimSuffix(p.Path, "/") + "/ 里的多个文件，最近一个是 " + path.Base(p.Latest)
	case placeTree:
		return strings.TrimSuffix(p.Path, "/") + "/ 及其子目录，最近一个是 " + strings.TrimPrefix(strings.TrimPrefix(p.Latest, p.Path), "/")
	}
	return p.Path
}

// placedFirst orders the evidence of an alert so that a reader who takes only a
// few records gets one from every place.
func (al Alert) placedFirst() []string {
	if len(al.Places) == 0 {
		return al.Evidence
	}
	out := make([]string, 0, len(al.Evidence))
	for _, p := range shownPlaces(al.Places, maxAlertPlaces) {
		if stringIn(al.Evidence, p.Event) {
			out = appendString(out, p.Event)
		}
	}
	for _, id := range al.Evidence {
		out = appendString(out, id)
	}
	return out
}

// trimEvidence keeps the latest records and one for every place.
func (al *Alert) trimEvidence(limit int) {
	excess := len(al.Evidence) - limit
	if excess <= 0 {
		return
	}
	held := map[string]bool{}
	for _, p := range al.Places {
		held[p.Event] = true
	}
	al.Evidence = slices.DeleteFunc(slices.Clone(al.Evidence), func(id string) bool {
		if excess > 0 && !held[id] {
			excess--
			return true
		}
		return false
	})
}

// chatPlaces is what the assistant is told: every place, not only those whose
// record happens to be among the few it is shown.
func chatPlaces(al Alert, z *aliaser) []map[string]any {
	out := []map[string]any{}
	located := 0
	for _, p := range shownPlaces(al.Places, maxAlertPlaces) {
		located += p.Count
		row := map[string]any{"path": z.text(p.Path), "changes": p.Count, "last": p.Last.Format(time.RFC3339)}
		switch p.Scope {
		case placeFiles:
			row["covers"] = "这个目录里的多个文件"
		case placeTree:
			row["covers"] = "这个目录及其子目录"
		}
		if p.Latest != "" {
			row["latest_file"] = z.text(p.Latest)
		}
		out = append(out, row)
	}
	if rest := max(1, al.Count) - located; rest > 0 {
		out = append(out, map[string]any{"path": "位置没有记录", "changes": rest})
	}
	return out
}

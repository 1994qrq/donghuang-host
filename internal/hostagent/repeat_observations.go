package hostagent

import (
	"path"
	"slices"
	"strconv"
	"strings"
	"time"
)

// A site may rewrite its own cached PHP once a second, call a shell for every
// page, or connect to its database for every request. Each of those used to be
// urgent evidence, so each one saved the whole host state again, and together
// they pushed one another out of the single alert they shared. A script that
// somebody else dropped during such a run would have lost its evidence within
// a minute.
//
// What has already been reported is remembered here, in memory only:
//
//   - the first sight of a thing is saved at once, as before;
//   - the same program doing the same thing to the same target again is still
//     recorded, but waits for the ordinary checkpoint;
//   - after repeatEvidence times it is counted, and sampled now and then.
//
// Nothing here ignores a directory. Whoever breaks into a site can write to its
// cache too, so a script not seen before is reported from there like anywhere.
const (
	repeatWindow    = 10 * time.Minute // how long an alert takes in further observations
	repeatMemory    = 24 * time.Hour
	repeatEvidence  = 12 // a few rewrites, each of them a create, a write and a chmod
	maxRepeatKeys   = 4096
	maxWriteSeries  = 1024
	seriesNewFiles  = 8 // new files with one name pattern in an hour make a series
	seriesPeriod    = time.Hour
	urgentBurst     = 12
	urgentRefill    = 3 * time.Minute
	repeatSample    = 5 * time.Minute
	maxRepeatSample = 6 * time.Hour
	repeatRecall    = 256 // counted writes that can still be tied to an upload
)

const siteRewriteKind = "web_script_rewrite"

// These are the audit observations a busy but healthy site can produce without
// end. Everything else keeps its own limits.
var repeatableKinds = map[string]bool{"web_script_write": true, "web_shell": true, webMailKind: true, "web_egress": true, "temporary_script": true, "suspicious_process": true}

type repeatVerdict int

const (
	repeatFirst   repeatVerdict = iota // file it, and save now
	repeatKept                         // file it; the checkpoint is soon enough
	repeatListed                       // one more new file of a series: keep the record, count it on the alert
	repeatSampled                      // file it as a sample of what is being counted
	repeatCounted
)

type repeatObservations struct {
	targets map[string]*repeatTarget
	series  map[string]*writeSeries
	budgets map[string]*urgentBudget
	counted map[string]countedRepeats
	shells  map[string]shellSpell // by service
	records []Event               // audit records taken back most recently
	writes  []Event               // site writes counted most recently
}

// shellSpell is a time in which a service has been starting shells.
type shellSpell struct{ since, last time.Time }

type repeatTarget struct {
	first    string // the event that introduced it
	saved    bool   // that event is known to be on disk
	last     time.Time
	count    int
	inSeries bool
	sample   repeatSampler
}

type writeSeries struct {
	last   time.Time
	fresh  []time.Time // when its latest new files appeared
	sample repeatSampler
}

// repeatSampler spaces samples further and further apart while something goes on.
type repeatSampler struct {
	last    time.Time
	next    time.Time
	step    time.Duration
	skipped int
}

func (s *repeatSampler) due(at time.Time, longest time.Duration) bool {
	if at.Before(s.next) && s.next.Sub(at) <= longest {
		s.skipped++
		return false
	}
	if s.step == 0 {
		s.step = min(repeatSample, longest)
	}
	s.last, s.next = at, at.Add(s.step)
	s.step = min(2*s.step, longest)
	return true
}

// urgentBudget bounds how often one kind of observation may ask for an
// immediate full save. Beyond it the evidence waits for the checkpoint, three
// minutes away at most. Until then it is safe in the journal, which is read
// again from the last saved position after a crash; only an agent that also
// stays down until the record is older than the five minutes audit records are
// accepted for would lose it, and it counts those.
type urgentBudget struct {
	left float64
	at   time.Time
}

func newRepeatObservations(events []Event) *repeatObservations {
	r := &repeatObservations{targets: map[string]*repeatTarget{}, series: map[string]*writeSeries{}, budgets: map[string]*urgentBudget{}, counted: map[string]countedRepeats{}, shells: map[string]shellSpell{}}
	rewritten := map[*writeSeries][]*repeatTarget{}
	saved := func(string) (bool, bool) { return true, true }
	for _, ev := range events {
		if ev.Sensor != "auditd" || ev.Category != "" || !repeatableKinds[repeatKind(ev.Kind)] {
			continue
		}
		r.observe(ev, saved)
		if t := r.targets[repeatKey(ev)]; ev.Kind == siteRewriteKind {
			// It was being counted already, so it must not be news after a restart.
			t.count = max(t.count, repeatEvidence+1)
			if s := r.seriesOf(ev); !slices.Contains(rewritten[s], t) {
				rewritten[s] = append(rewritten[s], t)
			}
		}
	}
	// Several files with one name pattern were a series. A single one was only
	// written often, and is news again once it has been left alone for a while.
	for _, targets := range rewritten {
		for _, t := range targets {
			t.inSeries = t.inSeries || len(targets) > 1
		}
	}
	return r
}

func repeatKind(kind string) string {
	if kind == siteRewriteKind {
		return "web_script_write"
	}
	return kind
}

func eventProgram(ev Event) string {
	if len(ev.ProcessChain) == 0 {
		return ""
	}
	return ev.ProcessChain[0].Executable
}

func repeatKey(ev Event) string {
	return strings.Join([]string{repeatKind(ev.Kind), ev.Path, ev.Destination, strconv.Itoa(int(ev.Port)), eventProgram(ev), ev.UID, strings.Join(ev.AssetIDs, ",")}, "\x00")
}

// scriptSeries is the name pattern a generated file shares with its siblings:
// cache_<md5>.php becomes cache_#.php, and 3f/9a/<sha1>.php becomes #/#/#.php.
func scriptSeries(p string) string {
	ext := path.Ext(p)
	name := strings.TrimSuffix(p, ext)
	var out strings.Builder
	for i := 0; i < len(name); {
		j := i
		for j < len(name) && isAlphanumeric(name[j]) {
			j++
		}
		if j == i {
			out.WriteByte(name[i])
			i++
			continue
		}
		if generatedToken(name[i:j]) {
			out.WriteByte('#')
		} else {
			out.WriteString(name[i:j])
		}
		i = j
	}
	return out.String() + ext
}

func isAlphanumeric(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

func generatedToken(s string) bool {
	digits, hex := 0, 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= '0' && c <= '9' {
			digits++
		}
		if c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F' {
			hex++
		}
	}
	if hex == len(s) {
		return digits > 0 || len(s) <= 2
	}
	return len(s) >= 16 && digits > 0
}

// observe decides what one observation is worth. held reports whether an event
// is part of the state being built, and whether it is on disk: when a failed
// save took the first report of something with it, the next one is the first.
func (r *repeatObservations) observe(ev Event, held func(string) (held, saved bool)) repeatVerdict {
	key := repeatKey(ev)
	t := r.targets[key]
	if t != nil && !t.saved {
		present, saved := held(t.first)
		if t.saved = saved; !present && !saved {
			t = nil
		}
	}
	if t != nil && (ev.Time.Sub(t.last) > repeatMemory || t.last.Sub(ev.Time) > repeatWindow) {
		t = nil
	}
	fresh := t == nil
	if fresh {
		t = &repeatTarget{first: ev.ID, last: ev.Time}
		if len(r.targets) >= maxRepeatKeys {
			forgetOldest(r.targets, func(t *repeatTarget) time.Time { return t.last })
		}
		r.targets[key] = t
	}
	quiet := ev.Time.Sub(t.last)
	if ev.Time.After(t.last) {
		t.last = ev.Time
	}
	if !t.inSeries && quiet > repeatWindow && ev.Kind != "web_egress" {
		// It had stopped, and whoever does it now need not be who did it before:
		// a page edited a dozen times by its owner is still worth reporting when
		// it changes at night. A connection names its destination, so a pause in
		// those says nothing new.
		t.count, t.sample = 0, repeatSampler{skipped: t.sample.skipped}
	}
	t.count++
	if ev.Kind == "web_shell" {
		for _, asset := range ev.AssetIDs {
			if len(r.shells) >= maxWriteSeries {
				forgetOldest(r.shells, func(s shellSpell) time.Time { return s.last })
			}
			spell := r.shells[asset]
			if ev.Time.Sub(spell.last) > emergencyWindow {
				spell.since = ev.Time
			}
			spell.last = ev.Time
			r.shells[asset] = spell
		}
	}
	site := repeatKind(ev.Kind) == "web_script_write"
	var series *writeSeries
	if site {
		series = r.seriesOf(ev)
		if fresh {
			t.inSeries = series.add(ev.Time)
		}
	}
	if !t.inSeries && t.count <= repeatEvidence {
		if fresh || quiet > repeatWindow {
			return repeatFirst
		}
		return repeatKept
	}
	sample, longest := &t.sample, maxRepeatSample
	switch {
	case t.inSeries:
		sample = &series.sample
	case ev.Kind == "web_shell":
		// The emergency rules look for a shell within half an hour. One that
		// keeps coming back has to stay visible to them.
		longest = repeatWindow
	case ev.Kind == "web_egress":
		// They also look for a connection of the same service beside it.
		for _, asset := range ev.AssetIDs {
			if spell := r.shells[asset]; ev.Time.Sub(spell.last) <= emergencyWindow {
				longest = repeatWindow
				if sample.last.Before(spell.since) {
					sample.next = time.Time{}
				}
			}
		}
	}
	switch {
	case sample.due(ev.Time, longest):
		return repeatSampled
	case fresh:
		return repeatListed
	}
	return repeatCounted
}

// skippedBefore says how many observations a sample stands for, once.
func (r *repeatObservations) skippedBefore(ev Event) int {
	t := r.targets[repeatKey(ev)]
	sample := &t.sample
	if t.inSeries {
		sample = &r.seriesOf(ev).sample
	}
	n := sample.skipped
	sample.skipped = 0
	return n
}

func (r *repeatObservations) seriesOf(ev Event) *writeSeries {
	key := strings.Join([]string{scriptSeries(ev.Path), eventProgram(ev), ev.UID, strings.Join(ev.AssetIDs, ",")}, "\x00")
	s := r.series[key]
	if s == nil || ev.Time.Sub(s.last) > repeatMemory {
		if s == nil && len(r.series) >= maxWriteSeries {
			forgetOldest(r.series, func(s *writeSeries) time.Time { return s.last })
		}
		s = &writeSeries{}
		r.series[key] = s
	}
	if ev.Time.After(s.last) {
		s.last = ev.Time
	}
	return s
}

// add notes one more new file and reports whether its pattern is by now a
// series. A single odd name in the same directory has a pattern of its own.
func (s *writeSeries) add(at time.Time) bool {
	crowded := len(s.fresh) >= seriesNewFiles && at.Sub(s.fresh[len(s.fresh)-seriesNewFiles]) <= seriesPeriod
	s.fresh = append(s.fresh, at)
	if len(s.fresh) > seriesNewFiles {
		s.fresh = slices.Clone(s.fresh[len(s.fresh)-seriesNewFiles:])
	}
	return crowded
}

func forgetOldest[T any](m map[string]T, last func(T) time.Time) {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b string) int { return last(m[a]).Compare(last(m[b])) })
	for _, k := range keys[:max(1, len(keys)/8)] {
		delete(m, k)
	}
}

func (r *repeatObservations) spendUrgent(kind string, now time.Time) bool {
	b := r.budgets[kind]
	if b == nil {
		b = &urgentBudget{left: urgentBurst, at: now}
		r.budgets[kind] = b
	}
	if now.After(b.at) {
		b.left = min(urgentBurst, b.left+float64(now.Sub(b.at))/float64(urgentRefill))
	}
	b.at = now
	if b.left < 1 {
		return false
	}
	b.left--
	return true
}

// countedRepeats waits for the next full save. Changing the alert at once would
// make every small append in between fall back to a full save again.
type countedRepeats struct {
	alert Alert
	since time.Time
}

func alertSeries(a Alert) string {
	return a.Kind + "|" + a.Source + "|" + strings.Join(a.AssetIDs, ",")
}

func (r *repeatObservations) count(ev Event, severity string) {
	alert := Alert{Kind: ev.Kind, Source: ev.Source, AssetIDs: ev.AssetIDs, Severity: severity, Time: ev.Time, Count: 1, Places: placesOf(ev)}
	for i := range alert.Places {
		alert.Places[i].Event = "" // counted only: there is no record to open
	}
	key := alertSeries(alert)
	c, ok := r.counted[key]
	if !ok {
		c = countedRepeats{alert: alert, since: ev.Time}
	} else {
		c.alert.Count++
		c.alert.Places = addPlaces(c.alert.Places, alert.Places, maxAlertPlaces)
		if ev.Time.After(c.alert.Time) {
			c.alert.Time = ev.Time
		}
	}
	r.counted[key] = c
}

// applyCounted adds the counted repeats to the open alert they belong to, also
// after a pause: it is still the same program doing the same thing. Repeats of
// something the owner has closed do not open it again; the next sample does,
// and says how many there were.
func (r *repeatObservations) applyCounted(state *State, now time.Time) {
	if len(r.counted) == 0 {
		return
	}
	state.Alerts = slices.Clone(state.Alerts)
	for key, c := range r.counted {
		for i := len(state.Alerts) - 1; i >= 0; i-- {
			old := &state.Alerts[i]
			if alertSeries(*old) != key || c.since.Sub(old.Time) > repeatMemory || old.Time.Sub(c.alert.Time) > repeatWindow {
				continue
			}
			if !openReview(state, old.ID) && !(state.Reviews[old.ID].Status == "suppressed" && stillSuppressed(state, c.alert, now)) {
				continue
			}
			old.Count = max(1, old.Count) + c.alert.Count
			old.Places = addPlaces(old.Places, c.alert.Places, maxAlertPlaces)
			if c.alert.Time.After(old.Time) {
				old.Time = c.alert.Time
			}
			break
		}
	}
}

// settleRepeats goes before every full save and repeatsSettled after it. Counts
// live in memory until then; a crash loses those of the last checkpoint period.
func (a *Agent) settleRepeats(state *State, now time.Time) {
	if a.repeats != nil {
		a.repeats.applyCounted(state, now)
	}
}

func (a *Agent) repeatsSettled() {
	if a.repeats != nil {
		clear(a.repeats.counted)
	}
}

func (a *Agent) repeatsLocked() *repeatObservations {
	if a.repeats == nil {
		a.repeats = newRepeatObservations(a.state.Events)
	}
	return a.repeats
}

// fileObservationLocked records one audit observation according to how often
// the same thing has been seen, and returns the event as filed or counted.
func (a *Agent) fileObservationLocked(state *State, ev Event, severity string, now time.Time) Event {
	has := func(events []Event, id string) bool {
		return slices.ContainsFunc(events, func(e Event) bool { return e.ID == id })
	}
	if ev.Category != "" || !repeatableKinds[ev.Kind] || has(state.Events, ev.ID) {
		a.addObservationLocked(state, ev, severity)
		return ev
	}
	repeats := a.repeatsLocked()
	verdict := repeats.observe(ev, func(id string) (bool, bool) { return has(state.Events, id), has(a.state.Events, id) })
	if verdict == repeatListed || verdict == repeatSampled || verdict == repeatCounted {
		if ev.Kind == "web_script_write" {
			ev.Kind, severity = siteRewriteKind, "low"
			ev.Summary = "同一程序反复改写或成批生成同一类网站脚本，已改为计数"
			ev.Detail += "；没有检查文件内容"
		}
	}
	before := a.urgentEvidence
	if verdict != repeatCounted {
		// Another file of the same call may have been counted a moment ago and
		// have taken the record they share with it.
		a.returnRecordsLocked(state, ev)
	}
	a.urgentEvidence = false
	switch verdict {
	case repeatListed:
		a.addObservationLocked(state, ev, "")
		repeats.count(ev, severity)
	case repeatCounted:
		repeats.count(ev, severity)
		repeats.dropAuditRecord(state, ev.CausalIDs)
		if ev.Kind == siteRewriteKind {
			repeats.writes = append(repeats.writes[max(0, len(repeats.writes)-repeatRecall+1):], ev)
		}
	case repeatSampled:
		if n := repeats.skippedBefore(ev); n > 0 {
			ev.Detail += "；同类行为重复出现时只计数并定期留样，上一份样本之后另有 " + strconv.Itoa(n) + " 次"
		}
		a.addObservationLocked(state, ev, severity)
	default:
		a.addObservationLocked(state, ev, severity)
	}
	wanted := a.urgentEvidence && (verdict == repeatFirst || verdict == repeatSampled && ev.Kind == "web_shell")
	a.urgentEvidence = before || wanted && repeats.spendUrgent(ev.Kind, now)
	return ev
}

// dropAuditRecord takes back the system-call record behind an observation that
// was only counted, unless something kept from the same call refers to it. At
// thousands an hour these would push every other record out of the state.
func (r *repeatObservations) dropAuditRecord(state *State, causes []string) {
	recent := state.Events[max(0, len(state.Events)-64):]
	for _, id := range causes {
		if slices.ContainsFunc(recent, func(e Event) bool { return stringIn(e.CausalIDs, id) }) {
			continue
		}
		state.Events = slices.DeleteFunc(state.Events, func(e Event) bool {
			if e.ID != id || e.Kind != "audit_record" {
				return false
			}
			r.records = append(r.records[max(0, len(r.records)-repeatRecall+1):], e)
			return true
		})
	}
}

// returnRecordsLocked puts back the audit records an event refers to.
func (a *Agent) returnRecordsLocked(state *State, ev Event) {
	for _, record := range a.repeatsLocked().records {
		if stringIn(ev.CausalIDs, record.ID) {
			record.Sequence = 0
			a.addObservationLocked(state, record, "")
		}
	}
}

// returnWriteLocked puts back a write that was only counted, because an upload
// turned out to be behind it.
func (a *Agent) returnWriteLocked(state *State, ev Event) {
	if slices.ContainsFunc(state.Events, func(e Event) bool { return e.ID == ev.ID }) {
		return
	}
	a.returnRecordsLocked(state, ev)
	a.addObservationLocked(state, ev, "")
}

package hostagent

import (
	"strings"
	"time"
)

// Response lengths are observations, not proof of SQL injection. Ordinary
// APIs can alternate lengths too. No payload/body is read here and this signal
// alone must never authorize containment or a database/code repair.

const (
	// replyFloor is how many requests to one path, all answered with the same
	// status, before the size pattern is worth examining.
	replyFloor = 12
	// replyFlipShare is the share of requests that must switch between two
	// sizes. Human reloads drift; a boolean probe alternates most of the time.
	replyFlipShare = 40
	// replyMaxSizes is how many distinct lengths still count as the two-state
	// shape. A page that returns many sizes is just a page.
	replyMaxSizes = 3
	// replyMinSize is the smallest response that can carry the answer to a
	// boolean question. Below it the body is a status word, not a page: an
	// API that answers "ok" / "no session" is 4 and 16 bytes, and a game
	// client polling it flips between exactly those two all evening. A real
	// case: the owner's own WeChat mini-game endpoint was called twelve times,
	// answered 4 and 16 bytes, and was reported as a blind injection and
	// banned. Both sizes have to be big enough to be content before their
	// difference can mean anything.
	replyMinSize = 64
	// replyMaxPaths and replyMaxSources bound the memory.
	replyMaxPaths          = 32
	replyMaxSources        = 2048
	replyObservationWindow = 5 * time.Minute
)

type replyPattern struct {
	requests int
	status   int
	sizes    [replyMaxSizes]int
	nSizes   int
	last     int
	flips    int
	// drifting marks a page whose size keeps taking new values. A boolean
	// probe answers with a fixed few; a page that grows by a little every
	// request would otherwise fill the three slots and look the same.
	drifting bool
	first    time.Time
	lastAt   time.Time
	alerted  time.Time
}

// add returns true when this size differs from the previous one.
func (p *replyPattern) add(size, status int, now time.Time) bool {
	if !p.first.IsZero() && (now.Before(p.first) || now.Sub(p.first) > replyObservationWindow) {
		*p = replyPattern{}
	}
	if p.requests == 0 {
		p.status, p.first = status, now
	} else if status != p.status {
		// A change of status is a different conversation; do not let two
		// unrelated pages add up to a two-state pattern.
		*p = replyPattern{requests: 1, status: status, sizes: [replyMaxSizes]int{size}, nSizes: 1, last: size, first: now, lastAt: now}
		return false
	}
	p.requests++
	p.lastAt = now
	known := false
	for i := 0; i < p.nSizes; i++ {
		if p.sizes[i] == size {
			known = true
			break
		}
	}
	if !known {
		if p.nSizes < replyMaxSizes {
			p.sizes[p.nSizes] = size
			p.nSizes++
		} else {
			p.drifting = true
		}
	}
	flipped := p.last != size
	if flipped {
		p.flips++
	}
	p.last = size
	return flipped
}

// replyState is one source's bounded memory of response sizes per path.
type replyState struct {
	paths map[string]*replyPattern
	seen  time.Time
}

// observeReply folds one web log line into the per-(source, path) size pattern
// and reports when the shape of a boolean probe appears. It runs on every line
// and allocates only when a new path or source is seen for the first time.
func (d *Detector) observeReply(ev Event, now time.Time) (Event, bool) {
	if ev.Source == "" || ev.Source == "local" || ev.Kind != "web_access" && ev.Kind != "web_probe" && ev.Kind != "web_honeypot" {
		return Event{}, false
	}
	if ev.Category == "self_check" || ev.Category == "maintenance" || ev.Category == "assistant_check" {
		return Event{}, false
	}
	// A zero length is either a 304/HEAD or a log format that does not carry
	// the field; either way there is no size to compare.
	if ev.ReplyBytes <= 0 || ev.Path == "" || ev.HTTPStatus < 200 || ev.HTTPStatus >= 500 {
		return Event{}, false
	}
	if d.replies == nil {
		d.replies = map[string]*replyState{}
	}
	st := d.replies[ev.Source]
	if st == nil {
		if len(d.replies) >= replyMaxSources {
			d.repliesOverflow++
			return Event{}, false
		}
		st = &replyState{paths: map[string]*replyPattern{}}
		d.replies[ev.Source] = st
	}
	st.seen = now
	key := strings.ToLower(ev.VHost) + "\x00" + strings.Join(ev.AssetIDs, ",") + "\x00" + strings.ToUpper(ev.Method) + "\x00" + ev.Path
	p := st.paths[key]
	if p == nil {
		if len(st.paths) >= replyMaxPaths {
			// Refusing to grow is a coverage gap, not a clean result.
			d.repliesOverflow++
			return Event{}, false
		}
		p = &replyPattern{}
		st.paths[key] = p
	}
	if ev.Time.IsZero() || ev.Time.After(now.Add(time.Minute)) || now.Sub(ev.Time) > replyObservationWindow {
		return Event{}, false
	}
	p.add(ev.ReplyBytes, ev.HTTPStatus, ev.Time)
	if p.requests < replyFloor || p.nSizes < 2 || p.drifting {
		return Event{}, false
	}
	// Every observed size must be big enough to be content. Status words that
	// flip between 4 and 16 bytes are the shape of an API, not of a page whose
	// rendering reveals a hidden answer.
	for i := 0; i < p.nSizes; i++ {
		if p.sizes[i] < replyMinSize {
			return Event{}, false
		}
	}
	if p.flips*100/p.requests < replyFlipShare {
		return Event{}, false
	}
	if now.Sub(p.alerted) < reconWindow {
		return Event{}, false
	}
	p.alerted = now
	sizes := make([]string, 0, p.nSizes)
	for i := 0; i < p.nSizes; i++ {
		sizes = append(sizes, itoa(p.sizes[i]))
	}
	out := Event{
		ID:     sensorID("reply", ev.Source, key, now.UTC().Format(time.RFC3339)),
		Time:   now.UTC(),
		Kind:   "web_response_pattern",
		Sensor: "web_log",
		// Same source, same status, two lengths: the shape of a question that
		// is answered by the size of the page.
		Pattern:  "reply_length_oscillation",
		Source:   ev.Source,
		Protocol: "TCP",
		Path:     ev.Path,
		VHost:    ev.VHost, Method: ev.Method, HTTPStatus: ev.HTTPStatus,
		AssetIDs: append([]string{}, ev.AssetIDs...),
		Summary: "同一来源对 " + ev.Path + " 请求了 " + itoa(p.requests) + " 次，状态码始终是 " + itoa(p.status) +
			"，返回长度只在 " + strings.Join(sizes, " 和 ") + " 字节之间来回跳 " + itoa(p.flips) + " 次；" +
			"仅记录响应模式，尚无独立攻击证据",
		Detail: "只读取访问日志中的状态码和响应长度；正常业务与异常请求都可能产生这种模式，不能证明 SQL 注入、信息泄露或入侵，也不单独授权自动封禁或代码修复",
	}
	if ev.HTTPStatus == 401 || ev.HTTPStatus == 403 {
		out.Pattern = "auth_response_pattern"
		out.Summary = "接口返回认证或权限拒绝（" + itoa(ev.HTTPStatus) + "），响应长度发生变化；需核对凭据与业务调用，不能据此认定攻击"
	}
	return out, true
}

// pruneReplies drops sources that have been silent for the recon window so the
// memory returns to baseline after an episode ends.
func (d *Detector) pruneReplies(now time.Time) {
	for source, st := range d.replies {
		if now.Sub(st.seen) > reconWindow {
			delete(d.replies, source)
		}
	}
}

// Correct the old inferred label without deleting events, prior verdicts or
// execution receipts. The original wording remains in explicit audit fields.
func normalizeLegacyResponseObservations(state *State) {
	neutral := func(summary string) string {
		facts, _, _ := strings.Cut(summary, "；")
		if !strings.HasPrefix(facts, "同一来源对 ") {
			facts = "历史响应长度模式记录"
		}
		return facts + "；旧版攻击定性已撤回，尚无独立攻击证据"
	}
	for i := range state.Events {
		e := &state.Events[i]
		if e.Kind != "web_blind_probe" {
			continue
		}
		e.OriginalSummary, e.Summary, e.Kind = e.Summary, neutral(e.Summary), "web_response_pattern"
		e.Detail = "旧版仅凭状态码和响应长度将此记录定性为盲注，现已纠正为观察信号；原摘要保留在 original_summary，历史处置回执不变"
	}
	for i := range state.Alerts {
		a := &state.Alerts[i]
		if strings.HasPrefix(a.ActionDetail, "这个地址同时带着许多不同的客户端，是 CDN、运营商共享出口") {
			a.OriginalActionDetail = a.ActionDetail
			a.ActionDetail = "旧版按未经核实的共享出口推断，仅记录而未封禁；这一豁免依据现已撤回。保留历史记录，不据旧事件自动追封；当前限制与白名单请看来源保护"
		}
		if a.Kind != "web_blind_probe" {
			continue
		}
		a.OriginalSummary, a.OriginalSeverity = a.Summary, a.Severity
		a.Summary, a.Kind, a.Severity = neutral(a.Summary), "web_response_pattern", "low"
	}
}

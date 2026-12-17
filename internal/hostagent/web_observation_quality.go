package hostagent

import (
	"slices"
	"sort"
	"strings"
	"time"
)

// Keep operational symptoms scoped to a site. Sharing an nginx PID or a
// source address does not make errors from two applications the same episode.
func webObservationScope(e Event) string {
	log := ""
	if e.Request != nil {
		log = e.Request.LogPath
	}
	ids := slices.Clone(e.AssetIDs)
	slices.Sort(ids)
	// Host values in access logs may originate in a client header. They must
	// not split the counters used for blocking; the opened log is trusted scope.
	return sensorID(log, strings.Join(ids, ","), itoa(int(e.Port)))
}

func webErrorFamily(status int) string {
	switch {
	case status >= 500 && status < 600:
		return "server_error_burst"
	case status == 401 || status == 403:
		return "auth_error_burst"
	case status >= 400 && status < 500:
		return "client_error_burst"
	default:
		return ""
	}
}

type webErrorWindow struct {
	Window   time.Time `json:"window"`
	LastSeen time.Time `json:"seen"`
	Counts   [3]int    `json:"counts"`
	Raised   [3]bool   `json:"raised"`
}

// Operational aggregation has its own bounded counters. It must never reset,
// partition or otherwise change the established security/probe counters.
func observeWebErrorWindow(s *SensorState, e Event, now time.Time) (string, bool) {
	family := webErrorFamily(e.HTTPStatus)
	if family == "" {
		return "", false
	}
	if s.WebErrors == nil {
		s.WebErrors = map[string]webErrorWindow{}
	}
	key := sensorID(e.Source, webObservationScope(e))
	w, exists := s.WebErrors[key]
	if !exists && len(s.WebErrors) >= 1024 {
		s.WebClientOverflow++
		return family, false
	}
	if e.Time.Before(w.Window) {
		return family, false
	}
	if w.Window.IsZero() || e.Time.Sub(w.Window) > time.Minute {
		w = webErrorWindow{Window: e.Time}
	}
	i := 0
	if family == "auth_error_burst" {
		i = 1
	} else if family == "server_error_burst" {
		i = 2
	}
	w.Counts[i]++
	w.LastSeen = now
	raised := w.Counts[i] >= 20 && !w.Raised[i]
	if raised {
		w.Raised[i] = true
	}
	s.WebErrors[key] = w
	return family, raised
}

func webErrorSummary(pattern string) string {
	switch pattern {
	case "server_error_burst":
		return "同一来源在一分钟内收到至少 20 次服务端错误（5xx）；请检查上游服务和容量，不能据此认定攻击"
	case "auth_error_burst":
		return "同一来源在一分钟内收到至少 20 次认证或权限拒绝（401/403）；需核对凭据和业务调用，尚无独立攻击证据"
	default:
		return "同一来源在一分钟内收到至少 20 次客户端请求错误（4xx）；需核对请求及业务状态，不能据此认定扫描"
	}
}

func operationalObservation(a Alert) bool {
	return a.Kind == "web_error_burst" && a.ObservationKey != "" && a.Action == "observe" && a.Severity != "critical" && len(a.FindingIDs) == 0 && len(a.RiskEvidence) == 0 && (a.Compromise == "" || a.Compromise == "unconfirmed") && a.CorrelationState == ""
}

// Read-only episode projection. Raw alert IDs, reviews and all retained events
// remain in State; old direct links still resolve. The latest episode ends
// after one hour of silence and never absorbs independent security evidence.
func displayAlerts(state *State) []Alert {
	rows := slices.Clone(state.Alerts)
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].Time.Before(rows[j].Time) })
	out := make([]Alert, 0, len(rows))
	last := map[string]int{}
	for _, row := range rows {
		if !operationalObservation(row) || !openReview(state, row.ID) {
			out = append(out, row)
			continue
		}
		key := row.Source + "|" + row.ObservationKey
		if idx, ok := last[key]; ok && row.Time.Sub(out[idx].Time) <= time.Hour {
			old := &out[idx]
			old.Evidence = slices.Clone(old.Evidence)
			old.MemberIDs = slices.Clone(old.MemberIDs)
			old.MemberIDs = appendString(old.MemberIDs, row.ID)
			for _, id := range row.MemberIDs {
				old.MemberIDs = appendString(old.MemberIDs, id)
			}
			for _, id := range row.Evidence {
				old.Evidence = appendString(old.Evidence, id)
			}
			if len(old.Evidence) > 128 {
				old.Evidence = old.Evidence[len(old.Evidence)-128:]
			}
			if len(old.MemberIDs) > maxHostAlerts {
				old.MemberIDs = old.MemberIDs[len(old.MemberIDs)-maxHostAlerts:]
			}
			if old.FirstSeen.IsZero() {
				old.FirstSeen = old.Time
			}
			old.Count = max(1, old.Count) + max(1, row.Count)
			old.Time = row.Time
			continue
		}
		last[key] = len(out)
		out = append(out, row)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Time.Before(out[j].Time) })
	return out
}

func operationalReviewIDs(state *State, requested []string) []string {
	out := slices.Clone(requested)
	wanted := map[string]bool{}
	for _, id := range requested {
		wanted[id] = true
	}
	for _, row := range displayAlerts(state) {
		if !wanted[row.ID] || !operationalObservation(row) {
			continue
		}
		for _, id := range row.MemberIDs {
			if !wanted[id] {
				out = append(out, id)
				wanted[id] = true
			}
		}
	}
	return out
}

func normalizeWebObservationQuality(state *State) {
	events := make(map[string]Event, len(state.Events))
	for i := range state.Events {
		e := &state.Events[i]
		if e.Kind == "web_error_burst" && webErrorFamily(e.HTTPStatus) != "" {
			if e.OriginalSummary == "" {
				e.OriginalSummary = e.Summary
			}
			e.Pattern = webErrorFamily(e.HTTPStatus)
			e.Summary = webErrorSummary(e.Pattern)
		}
		if e.Kind == "web_response_pattern" && (e.HTTPStatus == 401 || e.HTTPStatus == 403) {
			if e.OriginalSummary == "" {
				e.OriginalSummary = e.Summary
			}
			e.Pattern = "auth_response_pattern"
			e.Summary = "接口返回认证或权限拒绝（" + itoa(e.HTTPStatus) + "），响应长度发生变化；需核对凭据与业务调用，不能据此认定攻击"
		}
		if e.Kind == "web_recon" && (e.Pattern == "recon_slow" || e.Pattern == "recon_sustained") {
			if e.OriginalSummary == "" {
				e.OriginalSummary = e.Summary
			}
			facts, _, _ := strings.Cut(e.Summary, "；")
			e.Summary = facts + "；可能是失效链接、业务调用或路径探测；没有独立攻击证据，不单凭错误路径数量自动封禁"
		}
		events[e.ID] = *e
	}
	for i := range state.Alerts {
		a := &state.Alerts[i]
		if a.Kind == "web_error_burst" || a.Kind == "web_response_pattern" {
			var sample Event
			key := ""
			complete := len(a.Evidence) > 0
			for _, id := range a.Evidence {
				e, ok := events[id]
				if !ok || e.Kind != a.Kind {
					complete = false
					break
				}
				k := webObservationScope(e) + "|" + e.Pattern
				if key != "" && key != k {
					complete = false
					break
				}
				key = k
				sample = e
			}
			if complete && (a.Kind == "web_error_burst" && webErrorFamily(sample.HTTPStatus) != "" || sample.Pattern == "auth_response_pattern") {
				if a.OriginalSummary == "" {
					a.OriginalSummary = a.Summary
				}
				a.Summary, a.Pattern = sample.Summary, sample.Pattern
				if a.Kind == "web_error_burst" {
					a.ObservationKey = key
				}
			}
		}
		if a.Kind == "web_recon" && (a.Pattern == "recon_slow" || a.Pattern == "recon_sustained") && len(a.FindingIDs) == 0 && len(a.RiskEvidence) == 0 && a.Severity != "critical" && (a.Compromise == "" || a.Compromise == "unconfirmed") {
			if a.OriginalSummary == "" {
				a.OriginalSummary = a.Summary
			}
			if a.OriginalSeverity == "" {
				a.OriginalSeverity = a.Severity
			}
			facts, _, _ := strings.Cut(a.Summary, "；")
			a.Summary = facts + "；可能是失效链接、业务调用或路径探测；没有独立攻击证据，不单凭错误路径数量自动封禁"
			a.Severity = "medium"
		}
	}
}

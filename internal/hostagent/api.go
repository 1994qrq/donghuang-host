package hostagent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

type AlertItem struct {
	Alert
	SourceResponse *alertSourceResponse `json:"source_response,omitempty"`
	Review         AlertReview          `json:"review"`
	EvidenceCount  int                  `json:"evidence_count"`
}
type ActiveBlock struct {
	Source  string    `json:"source"`
	Expires time.Time `json:"expires"`
	Origin  string    `json:"origin"`
	// Dropped is how many packets the kernel has discarded from this source
	// while blocked; Counted is false when the host cannot count them.
	Dropped uint64 `json:"dropped"`
	Counted bool   `json:"counted"`
	// A source that is shut out needs a reason on the same screen. Without it
	// the reader is asked to trust a number with no story behind it.
	Reason    string    `json:"reason,omitempty"`
	BlockedAt time.Time `json:"blocked_at,omitzero"`
	AlertID   string    `json:"alert_id,omitempty"`
	Times     int       `json:"times,omitempty"`
	Permanent bool      `json:"permanent,omitempty"`
}
type Page struct {
	Items     any    `json:"items"`
	Total     int    `json:"total"`
	Page      int    `json:"page"`
	Limit     int    `json:"limit"`
	Watermark uint64 `json:"watermark"`
}

func (a *Agent) activeBlocksLocked(now time.Time) []ActiveBlock {
	// The reason a source is shut out is the last alert that got it blocked,
	// and how many times it was blocked before. Scan once for all sources.
	latest := map[string]Alert{}
	times := map[string]int{}
	for _, alert := range a.state.Alerts {
		if alert.Action != "blocked" || alert.Source == "" {
			continue
		}
		times[alert.Source]++
		if prev, ok := latest[alert.Source]; !ok || alert.Time.After(prev.Time) {
			latest[alert.Source] = alert
		}
	}
	out := []ActiveBlock{}
	for _, group := range []struct {
		origin string
		blocks map[string]time.Time
	}{{"automatic", a.state.Blocks}, {"manual", a.state.ManualBlocks}} {
		for source, until := range group.blocks {
			if until.After(now) || group.origin == "manual" && until.IsZero() {
				effect, counted := a.currentBlockEffectsLocked()[source]
				block := ActiveBlock{Source: source, Expires: until, Origin: group.origin, Dropped: effect.Packets, Counted: counted && !plainBlockSets.Load(), Permanent: group.origin == "manual" && until.IsZero(), Times: times[source]}
				if group.origin == "manual" {
					// A ban the agent placed lives in the same set as a
					// hand-placed one, because that set is the only one that
					// carries a rule across a restart and past a restart is
					// the only way a permanent ban can survive. The receipt or
					// the alert that ordered it says who decided; the console
					// must not credit the owner with a decision they did not
					// make.
					if receipt := a.manualBlockReceiptLocked(source, until); receipt != nil && receipt.Origin == "autonomous" {
						block.Origin = "autonomous"
					} else if block.Permanent && a.permanentBanOrderedByAutomationLocked(source) {
						block.Origin = "automatic"
					}
				}
				if alert, ok := latest[source]; ok {
					block.Reason = kindLabel(alert.Kind)
					block.BlockedAt = alert.Time
					block.AlertID = alert.ID
				}
				out = append(out, block)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Expires.Before(out[j].Expires) })
	return out
}

func (a *Agent) activePortRestrictionsLocked(now time.Time) []PortRestriction {
	out := []PortRestriction{}
	for _, p := range permittedPortRestrictions(a.config, a.state.PortRestrictions, now) {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Expires.Before(out[j].Expires) })
	return out
}

type portPolicyView struct {
	PortRestriction
	ManagementSources []string `json:"management_sources"`
}

func (a *Agent) portPolicyViews(now time.Time) []portPolicyView {
	items := []portPolicyView{}
	management := append([]string{}, a.config.ManagementAllowlist...)
	for _, policy := range a.activePortRestrictionsLocked(now) {
		items = append(items, portPolicyView{policy, management})
	}
	return items
}
func alertItem(alert Alert, reviews map[string]AlertReview) AlertItem {
	review := reviews[alert.ID]
	if review.Status == "" {
		review.Status = "open"
	}
	count := len(alert.Evidence)
	alert.Evidence = nil
	return AlertItem{Alert: alert, Review: review, EvidenceCount: count}
}
func (a *Agent) Summary() map[string]any {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	result, _, _, _, err := a.summarySnapshot(ctx, nil)
	if err != nil {
		return map[string]any{"read_model_state": "unavailable", "error": err.Error()}
	}
	return result
}

func (a *Agent) summaryLocked(ctx context.Context, hints summaryHints, trace *summaryTiming) (map[string]any, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	now := a.readNow()
	trace.phase("basic")
	open := []AlertItem{}
	risk := "info"
	scores := map[string]int{"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
	responses := sourceResponseIndex(a.state.Actions)
	for i, alert := range displayAlerts(&a.state) {
		if i%64 == 0 && ctx.Err() != nil {
			return nil, ctx.Err()
		}
		item := alertWithSourceResponse(alertItem(alert, a.state.Reviews), responses)
		if item.Review.Status == "open" && alert.Kind != "maintenance_change" {
			open = append(open, item)
			if scores[alert.Severity] > scores[risk] {
				risk = alert.Severity
			}
		}
	}
	sort.SliceStable(open, func(i, j int) bool {
		si, sj := scores[open[i].Severity], scores[open[j].Severity]
		if si != sj {
			return si > sj
		}
		return open[i].Time.After(open[j].Time)
	})
	count := len(open)
	if len(open) > 3 {
		open = open[:3]
	}
	// Only the three returned alerts need detached metadata. Event evidence is
	// omitted above; do not copy every retained alert just to build the summary.
	for i := range open {
		open[i].AssetContext = append([]AssetContext(nil), open[i].AssetContext...)
		open[i].RiskEvidence = append([]RiskEvidence(nil), open[i].RiskEvidence...)
		open[i].AssetIDs = append([]string(nil), open[i].AssetIDs...)
		open[i].MemberIDs = append([]string(nil), open[i].MemberIDs...)
		open[i].FindingIDs = append([]string(nil), open[i].FindingIDs...)
	}
	trend := make([]map[string]any, 24)
	counts := make([]int, 24)
	start := now.Truncate(time.Hour).Add(-23 * time.Hour)
	for i, event := range a.state.Events {
		if i%256 == 0 && ctx.Err() != nil {
			return nil, ctx.Err()
		}
		slot := int(event.Time.Sub(start) / time.Hour)
		if !event.Time.Before(start) && slot >= 0 && slot < 24 {
			counts[slot]++
		}
	}
	for i := range trend {
		trend[i] = map[string]any{"time": start.Add(time.Duration(i) * time.Hour), "count": counts[i]}
	}
	first := time.Time{}
	if len(a.state.Events) > 0 {
		first = a.state.Events[0].Time
	}
	wildcard, loopback, profiled := 0, 0, 0
	for i, asset := range a.inventory.Assets {
		if i%256 == 0 && ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if asset.BindScope == "all_interfaces" {
			wildcard++
		}
		if asset.BindScope == "loopback" {
			loopback++
		}
		if asset.Profile.Status == "ready" {
			profiled++
		}
	}
	trace.mark("basic")
	outcomes := a.outcomesLocked()
	trace.mark("outcomes")
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	vulnerabilities := a.vulnerabilitySummaryLocked(trace)
	a.releaseSummaryGroups()
	trace.mark("vulnerabilities")
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	trace.phase("inbox")
	inbox, err := a.inboxCountsContext(ctx, now, hints.names)
	trace.mark("inbox")
	if err != nil {
		return nil, err
	}
	trace.phase("posture")
	posture := a.postureSummaryLocked(now)
	trace.mark("posture")
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	trace.phase("remaining_state")
	result := map[string]any{"outcomes": outcomes, "vulnerabilities": vulnerabilities, "status": a.status, "revision": a.revision, "risk": risk, "open_alerts": count, "top_alerts": open, "event_count": len(a.state.Events), "alert_count": len(a.state.Alerts), "event_limit": maxHostEvents, "retained_since": first, "trend": trend, "active_blocks": a.activeBlocksLocked(now), "active_port_restrictions": a.portPolicyViews(now), "server_time": now, "generated_at": now, "checks": a.readinessChecksLocked(now), "watermark": a.state.EventSequence, "surface": map[string]any{"state": a.inventoryState, "assets": len(a.inventory.Assets), "all_interfaces": wildcard, "loopback": loopback, "profiled": profiled}, "web_sensor": a.webSensor, "web_queue_dropped": a.webDropped, "file_integrity": a.fimStatusLocked(), "kernel_events": a.kernelStatusLocked(), "service_logs": a.serviceLogCoverageLocked(), "exposure": a.exposureStatusLocked(), "inbox": inbox, "today": a.todayLocked(now), "maintenance": a.maintenanceLocked(now), "stopped_services": a.stoppedLocked(), "emergency": map[string]any{"enabled": a.config.EmergencyStop, "available": hints.available, "rules": emergencyRules()}, "protection": a.protectionSummaryLocked(now), "posture": posture, "remedies": a.remediesLocked(hints.remedies), "egress_watch": a.config.NetworkMonitor && !noEgressWatch.Load()}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return result, nil
}
func pagination(r *http.Request) (int, int, error) {
	page, limit := 1, 25
	var err error
	if v := r.URL.Query().Get("page"); v != "" {
		page, err = strconv.Atoi(v)
		if err != nil {
			return 0, 0, err
		}
	}
	if v := r.URL.Query().Get("limit"); v != "" {
		limit, err = strconv.Atoi(v)
		if err != nil {
			return 0, 0, err
		}
	}
	if page < 1 || page > 10000 || limit < 1 || limit > 100 || len(r.URL.RawQuery) > 2048 {
		return 0, 0, errors.New("分页参数超出范围")
	}
	return page, limit, nil
}
func pageBounds(total, page, limit int) (int, int) {
	start := (page - 1) * limit
	if start > total {
		start = total
	}
	end := start + limit
	if end > total {
		end = total
	}
	return start, end
}
func (a *Agent) listEvents(r *http.Request) (Page, error) {
	page, limit, err := pagination(r)
	if err != nil {
		return Page{}, err
	}
	q := r.URL.Query()
	var watermark uint64
	if raw := q.Get("watermark"); raw != "" {
		watermark, err = strconv.ParseUint(raw, 10, 64)
		if err != nil {
			return Page{}, err
		}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if watermark == 0 {
		watermark = a.state.EventSequence
	}
	out := []Event{}
	search := strings.ToLower(q.Get("q"))
	for i := len(a.state.Events) - 1; i >= 0; i-- {
		e := a.state.Events[i]
		if e.Sequence > watermark {
			continue
		}
		if kind := q.Get("kind"); kind != "" && e.Kind != kind {
			continue
		}
		if source := q.Get("source"); source != "" && e.Source != source {
			continue
		}
		if search != "" && !strings.Contains(strings.ToLower(e.Summary+" "+e.Source+" "+e.Kind+" "+e.Path+" "+strconv.Itoa(int(e.Port))), search) {
			continue
		}
		out = append(out, e)
	}
	start, end := pageBounds(len(out), page, limit)
	return Page{out[start:end], len(out), page, limit, watermark}, nil
}
func (a *Agent) listAlerts(r *http.Request) (Page, error) {
	page, limit, err := pagination(r)
	if err != nil {
		return Page{}, err
	}
	q := r.URL.Query()
	search := strings.ToLower(q.Get("q"))
	a.mu.Lock()
	defer a.mu.Unlock()
	out := []AlertItem{}
	rows := displayAlerts(&a.state)
	responses := sourceResponseIndex(a.state.Actions)
	for i := len(rows) - 1; i >= 0; i-- {
		e := rows[i]
		item := alertWithSourceResponse(alertItem(e, a.state.Reviews), responses)
		if q.Get("status") == "open" && e.Kind == "maintenance_change" {
			continue
		}
		if kind := q.Get("kind"); kind != "" && kind != e.Kind {
			continue
		}
		if s := q.Get("severity"); s != "" && s != e.Severity {
			continue
		}
		if s := q.Get("status"); s != "" && s != item.Review.Status {
			continue
		}
		if s := q.Get("source"); s != "" && s != e.Source {
			continue
		}
		if search != "" && !strings.Contains(strings.ToLower(e.Summary+" "+e.Source+" "+e.Kind), search) {
			continue
		}
		out = append(out, item)
	}
	start, end := pageBounds(len(out), page, limit)
	return Page{out[start:end], len(out), page, limit, a.state.EventSequence}, nil
}
func (a *Agent) alertDetail(id string) (map[string]any, bool) {
	a.mu.Lock()
	for _, alert := range a.state.Alerts {
		if alert.ID != id {
			continue
		}
		for _, group := range displayAlerts(&a.state) {
			if group.ID == id {
				alert = group
				break
			}
		}
		ids := map[string]bool{}
		for _, id := range alert.Evidence {
			ids[id] = true
		}
		events := []Event{}
		ports := map[uint16]bool{}
		var sites []webSurface
		if view := a.webSurfaces.Load(); view != nil {
			sites = *view
		}
		for _, e := range a.state.Events {
			if ids[e.ID] {
				e.Request = requestForDisplay(e, sites)
				events = append(events, e)
				if e.Port > 0 {
					ports[e.Port] = true
				}
			}
		}
		sort.Slice(events, func(i, j int) bool { return events[i].Time.Before(events[j].Time) })
		result := map[string]any{"alert": alertWithSourceResponse(alertItem(alert, a.state.Reviews), sourceResponseIndex(a.state.Actions)), "evidence": events, "missing_evidence": len(ids) - len(events), "port_count": len(ports), "strategy_suggestions": a.suggestedCapabilitiesLocked(alert), "correlation": a.correlationDetailsLocked(alert), "actions": a.actionsForAlertLocked(id, alert.Source)}
		result["automatic_followups"] = a.automaticFollowupsLocked(alert)
		if visitors := a.visitorsLocked(alert); visitors != nil {
			result["visitors"] = visitors
		}
		if validIP(alert.Source) {
			result["source_protection"] = a.sourceProtectionLocked(alert.Source, time.Now())
		}
		root, eligible := a.requestLogsLocked()
		a.mu.Unlock()
		if len(eligible) > 0 {
			a.recoverRequests(root, eligible, events)
		}
		return result, true
	}
	a.mu.Unlock()
	return nil, false
}
func (a *Agent) actionsForAlertLocked(id, _ string) []ActionReceipt {
	out := []ActionReceipt{}
	var alert Alert
	for _, candidate := range a.state.Alerts {
		if candidate.ID == id {
			alert = candidate
			break
		}
	}
	for _, action := range a.state.Actions {
		if exactAlertAction(alert, action) {
			out = append(out, action)
		}
	}
	return out
}

func (a *Agent) listSources(r *http.Request) (Page, error) {
	page, limit, err := pagination(r)
	if err != nil {
		return Page{}, err
	}
	type group struct {
		Source   string    `json:"source"`
		Count    int       `json:"count"`
		Open     int       `json:"open_alerts"`
		Severity string    `json:"severity"`
		Last     time.Time `json:"last_time"`
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	groups := map[string]*group{}
	score := map[string]int{"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
	for _, alert := range a.state.Alerts {
		if q := strings.ToLower(r.URL.Query().Get("q")); q != "" && !strings.Contains(strings.ToLower(alert.Source), q) {
			continue
		}
		g := groups[alert.Source]
		if g == nil {
			g = &group{Source: alert.Source, Severity: "info"}
			groups[alert.Source] = g
		}
		g.Count++
		if a.state.Reviews[alert.ID].Status == "" || a.state.Reviews[alert.ID].Status == "open" {
			g.Open++
		}
		if score[alert.Severity] > score[g.Severity] {
			g.Severity = alert.Severity
		}
		if alert.Time.After(g.Last) {
			g.Last = alert.Time
		}
	}
	out := []group{}
	for _, g := range groups {
		out = append(out, *g)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Last.After(out[j].Last) })
	start, end := pageBounds(len(out), page, limit)
	return Page{out[start:end], len(out), page, limit, a.state.EventSequence}, nil
}
func decodeBody(w http.ResponseWriter, r *http.Request, out any) error {
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32768))
	d.DisallowUnknownFields()
	if err := d.Decode(out); err != nil {
		return errors.New("请求内容无效")
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return errors.New("请求只能包含一个 JSON 对象")
	}
	return nil
}
func writeAPI(w http.ResponseWriter, v any) { _ = json.NewEncoder(w).Encode(v) }
func apiError(w http.ResponseWriter, err error) {
	if errors.Is(err, errVulnerabilityVersionChanged) {
		w.WriteHeader(http.StatusConflict)
		writeAPI(w, map[string]string{"code": "evidence_changed", "error": err.Error()})
		return
	}
	var local localChatFailure
	if errors.As(err, &local) {
		w.WriteHeader(http.StatusConflict)
		writeAPI(w, map[string]any{"error": local.text, "code": local.code, "applied": false})
		return
	}
	if errors.Is(err, errEvidencePreparing) || errors.Is(err, errReadModelsStopped) {
		w.Header().Set("Retry-After", "5")
		w.WriteHeader(http.StatusServiceUnavailable)
		writeAPI(w, map[string]any{"error": err.Error(), "code": "evidence_preparing", "retry_after_seconds": 5, "applied": false})
		return
	}
	var state *actionStateError
	if errors.As(err, &state) {
		w.WriteHeader(http.StatusConflict)
		writeAPI(w, map[string]any{"error": state.Error(), "code": state.Preview.Outcome, "preview": state.Preview, "applied": false})
		return
	}
	status := http.StatusBadRequest
	var op *ConfigOperationError
	if errors.Is(err, ErrHostBusy) && !errors.As(err, &op) {
		w.Header().Set("Retry-After", "2")
		w.WriteHeader(http.StatusServiceUnavailable)
		writeAPI(w, map[string]any{"error": "主机正忙，此请求尚未提交，请稍后重试。", "code": "host_busy", "applied": false})
		return
	}
	if errors.Is(err, ErrHostConfigConflict) || errors.Is(err, ErrModelProtocolRequired) || errors.Is(err, ErrReasoningOmitted) {
		status = http.StatusConflict
	} else if errors.As(err, &op) || errors.Is(err, ErrStorageUnavailable) {
		status = http.StatusServiceUnavailable
	}
	w.WriteHeader(status)
	body := map[string]any{"error": err.Error()}
	if op != nil {
		body["applied"] = op.Applied
	}
	writeAPI(w, body)
}

func (a *Agent) serveV1(w http.ResponseWriter, r *http.Request, runner CommandRunner) {
	path := strings.TrimPrefix(r.URL.Path, "/api/v1/")
	if path == "attention" {
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		a.serveAttention(w, r)
		return
	}
	if a.serveAutonomy(w, r, path) {
		return
	}
	if a.serveUpdate(w, r, path) {
		return
	}
	if a.serveRepair(w, r, path) {
		return
	}
	if a.serveTriage(w, r, path) {
		return
	}
	if a.serveChat(w, r, path) || a.serveNotify(w, r, path) || a.servePosture(w, r, path) || a.serveAssessment(w, r, path) {
		return
	}
	if (path == "ai" || strings.HasPrefix(path, "ai/")) && path != "ai/export-preview" && a.serveAI(w, r, path) {
		return
	}
	if path == "vulnerabilities" || strings.HasPrefix(path, "vulnerabilities/") {
		a.serveVulnerabilities(w, r, path)
		return
	}
	switch {
	case path == "console-language" && r.Method == http.MethodPut:
		a.serveConsoleLanguage(w, r)
	case path == "sensors/audit-status" && r.Method == http.MethodGet:
		if err := a.mu.LockContext(r.Context(), time.Second); err != nil {
			apiError(w, err)
			return
		}
		root, lag, replay, feed := a.sensorRoot, a.journalLagSeconds, a.status.Replay, a.auditIntakeLocked()
		a.mu.Unlock()
		now := time.Now().UTC()
		h := AuditHealth{State: "unavailable"}
		if root != "" && !replay {
			h = readAuditHealth(root, now)
		}
		writeAPI(w, map[string]any{"state": h.State, "updated": h.Updated, "sampled_at": now, "lost": h.Lost, "rules": h.Rules, "journal_lag_seconds": lag, "delivery": feed.delivery(h, now)})
	case path == "resources" && r.Method == http.MethodGet:
		writeAPI(w, a.resourceStatus())
	case path == "source-protection" && r.Method == http.MethodGet:
		if source := r.URL.Query().Get("source"); source != "" {
			writeAPI(w, a.currentSourceProtection(source))
			return
		}
		page, limit, err := pagination(r)
		if err != nil {
			apiError(w, err)
			return
		}
		writeAPI(w, a.sourceProtectionPage(page, limit))
	case path == "strategies" && r.Method == "GET":
		writeAPI(w, a.strategyCatalog())
	case path == "graph" && r.Method == "GET":
		writeAPI(w, a.evidenceGraph(r))
	case path == "assets/evaluation" && r.Method == "GET":
		a.mu.Lock()
		metrics := a.identityMetricsLocked()
		a.mu.Unlock()
		writeAPI(w, metrics)
	case path == "maintenance":
		a.serveMaintenance(w, r)
	case path == "maintenance/window":
		a.serveMaintenanceWindow(w, r)
	case path == "protection" && r.Method == "GET":
		allow := []string{}
		for _, raw := range strings.Split(r.URL.Query().Get("allow"), ",") {
			if raw = strings.TrimSpace(raw); raw != "" && len(allow) < 64 {
				allow = append(allow, raw)
			}
		}
		writeAPI(w, a.protectionDetail(allow, r.URL.Query().Get("web") == "1"))
	case path == "sensors" && r.Method == "GET":
		if err := a.mu.LockContext(r.Context(), time.Second); err != nil {
			apiError(w, err)
			return
		}
		s := a.state.Sensors
		root := a.sensorRoot
		result := map[string]any{"sources": append([]SensorSourceStatus{}, a.sensorSources...), "learning_until": s.LearningUntil, "initialized": s.Initialized, "incomplete_records": s.Incomplete, "oversize_lines": s.Oversize, "rotation_gaps": s.RotationGaps, "cursor_evictions": s.CursorEvictions, "journal_lag_seconds": a.journalLagSeconds, "stale_audit_records": s.StaleAudit, "options": a.config.Clone().Sensors}
		result["stale_web_records"] = s.StaleWeb
		result["web_client_overflow"] = s.WebClientOverflow
		// What the file watcher covers, and what it could not: a path that was
		// never watched must not read as a path where nothing changed.
		result["file_integrity"] = a.fimStatusLocked()
		result["kernel_events"] = a.kernelStatusLocked()
		// Which service logs are being read, and which supported formats are
		// not present. Silence from a service nobody is reading must not look
		// like that service having nothing to report.
		result["service_logs"] = a.serviceLogCoverageLocked()
		surfaces, gaps, ports := a.webSurfaces.Load(), a.webSurfaceGaps.Load(), a.webSessionPorts.Load()
		feed := a.auditIntakeLocked()
		result["captured_at"] = time.Now().UTC()
		result["generation"] = a.ReadModelGeneration()
		a.mu.Unlock()
		health := readAuditHealth(root, time.Now())
		delivery := feed.delivery(health, time.Now())
		result["audit_delivery"] = delivery
		targets, policyState := assistantHTTPPolicy()
		result["assistant_http"] = map[string]any{"state": policyState, "targets": len(targets)}
		if surfaces != nil {
			out := append([]webSurface{}, (*surfaces)...)
			for i := range out {
				out[i].AuditState = siteAuditState(health, delivery, out[i].Root)
			}
			result["web_surfaces"] = out
		}
		if gaps != nil {
			result["web_surface_gaps"] = append([]string{}, (*gaps)...)
		}
		// Which non-web listeners are watched for repeated password connections,
		// and what program holds each. A port missing from this list is not a
		// port where nothing happened; it is a port where nothing is counted.
		if ports != nil {
			result["service_ports"] = sessionPortList(*ports)
		}
		result["audit_health"] = health
		a.exposureMu.Lock()
		result["exposure_check_overflow"] = a.exposureOverflow
		a.exposureMu.Unlock()
		writeAPI(w, result)
	case path == "assets" && r.Method == "GET":
		v, err := a.listAssets(r)
		if err != nil {
			apiError(w, err)
			return
		}
		writeAPI(w, v)
	case path == "app-environments" && r.Method == "GET":
		v, err := a.listAppEnvironments(r)
		if err != nil {
			apiError(w, err)
			return
		}
		writeAPI(w, v)
	case strings.HasPrefix(path, "app-environments/") && r.Method == "GET":
		v, ok, err := a.appEnvironmentDetail(r, strings.TrimPrefix(path, "app-environments/"))
		if err != nil {
			apiError(w, err)
			return
		}
		if !ok {
			http.NotFound(w, r)
			return
		}
		writeAPI(w, v)
	case path == "runtimes" && r.Method == "GET":
		v, err := a.listRuntimes(r)
		if err != nil {
			apiError(w, err)
			return
		}
		writeAPI(w, v)
	case strings.HasPrefix(path, "runtimes/") && r.Method == "GET":
		v, ok := a.runtimeDetail(strings.TrimPrefix(path, "runtimes/"))
		if !ok {
			http.NotFound(w, r)
			return
		}
		writeAPI(w, v)
	case strings.HasPrefix(path, "assets/") && r.Method == "GET":
		v, ok := a.assetDetail(strings.TrimPrefix(path, "assets/"))
		if !ok {
			http.NotFound(w, r)
			return
		}
		writeAPI(w, v)
	case path == "inventory" && r.Method == "GET":
		writeAPI(w, a.InventorySnapshot())
	case path == "ai/export-preview" && r.Method == "GET":
		a.mu.Lock()
		snapshot := a.inventory
		a.mu.Unlock()
		writeAPI(w, map[string]any{"schema": "asset_profile_v1", "assets": snapshot.OutboundAssets(), "excluded_fields": []string{"raw IP", "PID", "UID", "absolute paths", "environment", "command line values and positional arguments", "raw logs"}, "included_hints": []string{"systemd unit name", "command flag names", "script or module base names", "application manifest name"}})
	case path == "engagement" && r.Method == "GET":
		a.serveEngagement(w, r)
	case path == "summary" && r.Method == "GET":
		a.serveSummary(w, r)
	case path == "events" && r.Method == "GET":
		v, err := a.listEvents(r)
		if err != nil {
			apiError(w, err)
			return
		}
		writeAPI(w, v)
	case path == "sources" && r.Method == "GET":
		v, err := a.listSources(r)
		if err != nil {
			apiError(w, err)
			return
		}
		writeAPI(w, v)
	case path == "inbox" && r.Method == "GET":
		projection, generation, err := a.capturePlainReadProjection(r.Context())
		if err != nil {
			apiError(w, err)
			return
		}
		names := accountNamesAt(projection.sensorRoot)
		groups, err := projection.inboxContextLocked(r.Context(), projection.readNow(), names)
		if err != nil {
			apiError(w, err)
			return
		}
		a.inboxChats(groups)
		writeAPI(w, map[string]any{"groups": groups, "counts": inboxCounts(groups), "chat_summary_state": a.inboxChatState(), "revision": projection.revision, "captured_at": projection.readNow(), "generation": generation})
	case path == "alerts" && r.Method == "GET":
		v, err := a.listAlerts(r)
		if err != nil {
			apiError(w, err)
			return
		}
		writeAPI(w, v)
	case strings.HasPrefix(path, "alerts/") && r.Method == "GET":
		v, ok := a.alertDetail(strings.TrimPrefix(path, "alerts/"))
		if !ok {
			http.NotFound(w, r)
			return
		}
		writeAPI(w, v)
	case path == "changes" && r.Method == http.MethodGet:
		a.serveChanges(w, r)
	case path == "actions" && r.Method == "GET":
		page, limit, err := pagination(r)
		if err != nil {
			apiError(w, err)
			return
		}
		a.mu.Lock()
		items := append([]ActionReceipt{}, a.state.Actions...)
		blocks := a.activeBlocksLocked(time.Now())
		portPolicies := a.portPolicyViews(time.Now())
		revision := a.revision
		a.mu.Unlock()
		for i, j := 0, len(items)-1; i < j; i, j = i+1, j-1 {
			items[i], items[j] = items[j], items[i]
		}
		start, end := pageBounds(len(items), page, limit)
		writeAPI(w, map[string]any{"items": items[start:end], "total": len(items), "page": page, "limit": limit, "active_blocks": blocks, "active_port_restrictions": portPolicies, "revision": revision})
	case (path == "actions" || path == "actions/preview") && r.Method == "POST":
		var request ActionRequest
		if err := decodeBody(w, r, &request); err != nil {
			apiError(w, err)
			return
		}
		if err := a.rejectHistoricalAction(request.ConversationID); err != nil {
			apiError(w, err)
			return
		}
		if path == "actions/preview" {
			writeAPI(w, a.PreviewAction(request))
			return
		}
		revision, err := strconv.ParseUint(strings.Trim(r.Header.Get("If-Match"), `"`), 10, 64)
		if err != nil || revision == 0 {
			w.WriteHeader(http.StatusPreconditionRequired)
			writeAPI(w, map[string]string{"error": "操作需要 If-Match 版本"})
			return
		}
		receipt, err := a.PerformAction(r.Context(), request, revision, runner)
		if err != nil {
			apiError(w, err)
			return
		}
		writeAPI(w, receipt)
	case path == "config/preview" && r.Method == "POST":
		var c Config
		if err := decodeBody(w, r, &c); err != nil {
			apiError(w, err)
			return
		}
		if err := c.Validate(); err != nil {
			apiError(w, err)
			return
		}
		if err := a.mu.LockContext(r.Context(), time.Second); err != nil {
			apiError(w, err)
			return
		}
		auto := permittedBlocks(c, a.state.Blocks, time.Now())
		manual := permittedManualBlocks(c, a.state.ManualBlocks, time.Now())
		withdrawn := []string{}
		for _, b := range a.activeBlocksLocked(time.Now()) {
			if !auto[b.Source].After(time.Now()) && !manualBlocked(manual, b.Source, time.Now()) {
				withdrawn = append(withdrawn, b.Source)
			}
		}
		revision := a.revision
		a.mu.Unlock()
		writeAPI(w, map[string]any{"revision": revision, "withdrawn_sources": withdrawn, "mode": c.Mode, "network_monitor": c.NetworkMonitor, "forward_monitor": c.ForwardMonitor})
	case path == "stream" && r.Method == "GET":
		a.stream(w, r)
	default:
		http.Error(w, "接口不存在或请求方法不支持", http.StatusNotFound)
	}
}

// Send bounded invalidations, never tokens or the complete event store. Clients
// preserve local UI state and refresh only the visible page. Request cancellation,
// deadlines and a connection cap also cover slow or disconnected consumers.
func (a *Agent) stream(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	if a.streams >= 4 {
		a.mu.Unlock()
		http.Error(w, "实时连接数已达上限", 429)
		return
	}
	a.streams++
	a.mu.Unlock()
	defer func() { a.mu.Lock(); a.streams--; a.mu.Unlock() }()
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("X-Accel-Buffering", "no")
	controller := http.NewResponseController(w)
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	lifetime := time.NewTimer(30 * time.Minute)
	defer lifetime.Stop()
	last, lastDeep := "", ""
	heartbeat := 0
	for {
		a.mu.Lock()
		active := 0
		now := time.Now()
		for _, until := range a.state.Blocks {
			if until.After(now) {
				active++
			}
		}
		for source := range a.state.ManualBlocks {
			if manualBlocked(a.state.ManualBlocks, source, now) {
				active++
			}
		}
		active += len(a.activePortRestrictionsLocked(now))
		active += len(a.activePortRestrictionsLocked(now))
		watermark := a.state.EventSequence
		// The record counter and the read-model generation move on every
		// journal line, so a host that is merely busy used to wake every open
		// console into a full reload every two seconds. What a page shows is
		// the first group; the counters are a separate, calmer signal.
		deep := fmt.Sprintf("%d/%d/%s/%s/%s/%t/%s/%d/%d/%d", watermark, a.revision, a.status.Collector, a.status.Network, a.status.Behavior, a.status.StorageOK, a.status.BehaviorLastScan, a.assetRevision, active, a.ReadModelGeneration())
		key := fmt.Sprintf("%s/%d", deep, a.status.Records)
		a.mu.Unlock()
		if key != last || heartbeat >= 10 {
			if err := controller.SetWriteDeadline(time.Now().Add(5 * time.Second)); err != nil {
				return
			}
			kind, refresh := "heartbeat", false
			if deep != lastDeep {
				kind, refresh = "change", true
			} else if key != last {
				kind = "status"
			}
			if _, err := fmt.Fprintf(w, "event: %s\ndata: {\"refresh\":%t,\"watermark\":%d}\n\n", kind, refresh, watermark); err != nil {
				return
			}
			if controller.Flush() != nil {
				return
			}
			// Idle heartbeats must not inherit the previous write's expired deadline.
			if controller.SetWriteDeadline(time.Time{}) != nil {
				return
			}
			last, lastDeep = key, deep
			heartbeat = 0
		}
		heartbeat++
		select {
		case <-r.Context().Done():
			return
		case <-lifetime.C:
			return
		case <-ticker.C:
		}
	}
}

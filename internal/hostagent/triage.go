package hostagent

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Retention keeps alert evidence ahead of bulk telemetry. A busy host can emit
// thousands of exec/probe records per hour; plain FIFO trimming silently removed
// the evidence behind still-open alerts.
const eventTrimTarget = maxHostEvents * 95 / 100
const alertTrimTarget = maxHostAlerts * 95 / 100

func bulkEvent(e Event) bool {
	return e.Category == "maintenance" || e.Kind == "audit_exec" || e.Kind == "audit_user_cmd" || e.Kind == "network_probe" || e.Kind == "web_access" || e.Kind == "audit_path" || e.Kind == "audit_record" || e.Kind == siteRewriteKind
}

func openReview(state *State, id string) bool {
	s := state.Reviews[id].Status
	return s == "" || s == "open"
}

// trimEvents evicts, oldest first: unreferenced bulk telemetry, other
// unreferenced events, evidence of closed alerts, then evidence of open alerts.
func trimEvents(state *State) {
	if len(state.Events) <= maxHostEvents {
		return
	}
	tier := map[string]int{}
	for _, alert := range state.Alerts {
		level := 2
		if openReview(state, alert.ID) {
			level = 3
		}
		if alert.CorrelationState == "pending" {
			level = 4
		}
		for _, id := range alert.Evidence {
			if tier[id] < level {
				tier[id] = level
			}
		}
		if alert.CorrelationState == "pending" && alert.CorrelationBasis != nil && alert.CorrelationBasis.EventID != "" {
			tier[alert.CorrelationBasis.EventID] = 4
		}
	}
	excess := len(state.Events) - eventTrimTarget
	drop := make([]bool, len(state.Events))
	for level := 0; level <= 4 && excess > 0; level++ {
		for i, e := range state.Events {
			if excess == 0 {
				break
			}
			t, pinned := tier[e.ID]
			if !pinned {
				t = 1
				if bulkEvent(e) {
					t = 0
				}
			}
			if !drop[i] && t == level {
				drop[i] = true
				excess--
			}
		}
	}
	kept := make([]Event, 0, eventTrimTarget)
	lost := map[string]bool{}
	for i, e := range state.Events {
		if !drop[i] {
			kept = append(kept, e)
		} else {
			lost[e.ID] = true
		}
	}
	for i, alert := range state.Alerts {
		if alert.CorrelationState != "pending" {
			continue
		}
		if alert.CorrelationBasis != nil && lost[alert.CorrelationBasis.EventID] {
			markCorrelationLoss(state, &alert, "event_evicted", time.Now().UTC())
			state.Alerts[i] = alert
			continue
		}
		for _, id := range alert.Evidence {
			if lost[id] {
				markCorrelationLoss(state, &alert, "event_evicted", time.Now().UTC())
				state.Alerts[i] = alert
				break
			}
		}
	}
	state.Events = kept
}

// trimAlerts evicts closed or suppressed alerts before any open alert.
func trimAlerts(state *State) {
	if len(state.Alerts) <= maxHostAlerts {
		return
	}
	excess := len(state.Alerts) - alertTrimTarget
	drop := make([]bool, len(state.Alerts))
	for level := 0; level <= 2; level++ {
		for i, alert := range state.Alerts {
			if excess == 0 {
				break
			}
			tier := 0
			if openReview(state, alert.ID) {
				tier = 1
			}
			if alert.CorrelationState == "pending" {
				tier = 2
			}
			if !drop[i] && tier == level {
				drop[i] = true
				excess--
			}
		}
	}
	kept := make([]Alert, 0, alertTrimTarget)
	for i, alert := range state.Alerts {
		if !drop[i] {
			kept = append(kept, alert)
		} else {
			markCorrelationLoss(state, &alert, "alert_evicted", time.Now().UTC())
		}
	}
	state.Alerts = kept
}

type SuppressionRule struct {
	ID      string    `json:"id"`
	Kind    string    `json:"kind"`
	Source  string    `json:"source,omitempty"`
	AssetID string    `json:"asset_id,omitempty"`
	Reason  string    `json:"reason"`
	Created time.Time `json:"created_at"`
	Expires time.Time `json:"expires"`
	Hits    int       `json:"hits"`
}

const maxSuppressions = 64
const maxSuppressionTTL = 30 * 24 * time.Hour

// Signals that indicate a possible compromise or a correlated vulnerability are
// never auto-closed by a rule; an administrator must review each one.
var unsuppressibleKinds = map[string]bool{"web_shell": true, "web_script_write": true, "ssh_success_after_failures": true, webLoginAfterGuesses: true, "service_stopped": true}

func suppressible(alert Alert) bool {
	return !unsuppressibleKinds[alert.Kind] && alert.Severity != "critical" && len(alert.RiskEvidence) == 0
}

func (r SuppressionRule) matches(alert Alert) bool {
	if r.Kind != alert.Kind || r.Source != "" && r.Source != alert.Source {
		return false
	}
	return r.AssetID == "" || stringIn(alert.AssetIDs, r.AssetID)
}

func (r SuppressionRule) live(now time.Time) bool {
	return validPolicyID(r.ID) && r.Expires.After(now)
}

// stillSuppressed reports whether a new observation may be folded into an
// already suppressed alert: the observation itself must remain suppressible
// and a live rule must still cover it. Otherwise it opens a fresh alert so an
// escalation, a revoked rule or an expired rule is never hidden by merging.
func stillSuppressed(state *State, observation Alert, now time.Time) bool {
	if !suppressible(observation) {
		return false
	}
	for _, r := range state.Suppressions {
		if r.live(now) && r.matches(observation) {
			return true
		}
	}
	return false
}

// applySuppressions marks matching new open alerts as suppressed. Alerts and
// their evidence stay recorded; only the review state changes.
func applySuppressions(state *State, now time.Time) {
	if len(state.Suppressions) == 0 {
		return
	}
	if state.Reviews == nil {
		state.Reviews = map[string]AlertReview{}
	}
	for i := range state.Alerts {
		alert := state.Alerts[i]
		if state.Reviews[alert.ID].Status != "" || !suppressible(alert) {
			continue
		}
		for j := range state.Suppressions {
			r := &state.Suppressions[j]
			if r.live(now) && !alert.Time.Before(r.Created) && r.matches(alert) {
				state.Reviews[alert.ID] = AlertReview{Status: "suppressed", Reason: "忽略规则 " + r.ID[:8] + "：" + r.Reason, Time: now.UTC()}
				r.Hits++
				break
			}
		}
	}
}

func activeSuppressions(rules []SuppressionRule, now time.Time) []SuppressionRule {
	out := []SuppressionRule{}
	for _, r := range rules {
		if r.Expires.After(now) {
			out = append(out, r)
		}
	}
	return out
}

type SuppressionRequest struct {
	AlertID       string `json:"alert_id,omitempty"`
	MatchSource   bool   `json:"match_source"`
	MatchAsset    bool   `json:"match_asset"`
	TTL           int    `json:"ttl_seconds"`
	Reason        string `json:"reason"`
	ApplyExisting bool   `json:"apply_existing"`
	RevokeID      string `json:"revoke_id,omitempty"`
}

type BulkReviewRequest struct {
	IDs    []string `json:"ids"`
	Status string   `json:"status"`
	Reason string   `json:"reason"`
}

func randomID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func ifMatch(r *http.Request) uint64 {
	v, _ := strconv.ParseUint(strings.Trim(r.Header.Get("If-Match"), `"`), 10, 64)
	return v
}

func (a *Agent) beginTriageLocked(expected uint64) error {
	if a.status.Replay {
		return errors.New("离线回放不执行操作")
	}
	if !a.status.StorageOK {
		return ErrStorageUnavailable
	}
	if expected == 0 || expected != a.revision {
		return ErrHostConfigConflict
	}
	return nil
}

func (a *Agent) BulkReview(ctx context.Context, req BulkReviewRequest, expected uint64) (ActionReceipt, error) {
	status := map[string]string{"resolve": "resolved", "false_positive": "false_positive", "reopen": "open"}[req.Status]
	reason := strings.TrimSpace(req.Reason)
	if status == "" || len(req.IDs) == 0 || len(req.IDs) > 200 || reason == "" || len(reason) > 500 {
		return ActionReceipt{}, errors.New("需要 1～200 条告警、有效的处理结论和不超过 500 字节的原因")
	}
	a.processMu.Lock()
	defer a.processMu.Unlock()
	if err := ctx.Err(); err != nil {
		return ActionReceipt{}, err
	}
	a.mu.Lock()
	if err := a.beginTriageLocked(expected); err != nil {
		a.mu.Unlock()
		return ActionReceipt{}, err
	}
	state := a.stateCopyLocked(a.effectiveCursorLocked())
	a.revision++
	a.touchReadModelLocked()
	a.mu.Unlock()
	known := map[string]bool{}
	for _, alert := range state.Alerts {
		known[alert.ID] = true
	}
	now := time.Now().UTC()
	changed := 0
	ids := req.IDs
	if req.Status != "reopen" {
		ids = operationalReviewIDs(&state, ids)
	}
	for _, id := range ids {
		if !known[id] {
			continue
		}
		state.Reviews[id] = AlertReview{Status: status, Reason: reason, Time: now}
		changed++
	}
	if changed == 0 {
		return ActionReceipt{}, errors.New("所选告警已不在保留范围内")
	}
	id, err := randomID()
	if err != nil {
		return ActionReceipt{}, err
	}
	entry := ActionReceipt{ID: id, Kind: "bulk_" + req.Status, Reason: reason, Status: "applied", Detail: "已批量更新 " + strconv.Itoa(changed) + " 条告警的处理状态；原始证据保留", Time: now, Origin: "manual"}
	state.Actions = append(state.Actions, entry)
	if len(state.Actions) > 500 {
		state.Actions = state.Actions[len(state.Actions)-500:]
	}
	if err := a.commitEvidenceFor(saveTriage, state, now); err != nil {
		return entry, err
	}
	return entry, nil
}

func (a *Agent) Suppress(ctx context.Context, req SuppressionRequest, expected uint64) (ActionReceipt, error) {
	reason := strings.TrimSpace(req.Reason)
	if len(reason) > 500 || req.RevokeID == "" && (reason == "" || req.TTL < 3600 || time.Duration(req.TTL)*time.Second > maxSuppressionTTL) {
		return ActionReceipt{}, errors.New("忽略规则需要原因，期限为 1 小时～30 天")
	}
	a.processMu.Lock()
	defer a.processMu.Unlock()
	if err := ctx.Err(); err != nil {
		return ActionReceipt{}, err
	}
	a.mu.Lock()
	if err := a.beginTriageLocked(expected); err != nil {
		a.mu.Unlock()
		return ActionReceipt{}, err
	}
	state := a.stateCopyLocked(a.effectiveCursorLocked())
	a.mu.Unlock()
	now := time.Now().UTC()
	state.Suppressions = activeSuppressions(state.Suppressions, now)
	id, err := randomID()
	if err != nil {
		return ActionReceipt{}, err
	}
	entry := ActionReceipt{ID: id, Reason: reason, Status: "applied", Time: now, Origin: "manual"}
	if req.RevokeID != "" {
		kept := []SuppressionRule{}
		for _, r := range state.Suppressions {
			if r.ID != req.RevokeID {
				kept = append(kept, r)
			}
		}
		if len(kept) == len(state.Suppressions) {
			return ActionReceipt{}, errors.New("忽略规则不存在或已到期")
		}
		state.Suppressions = kept
		entry.Kind, entry.Detail = "suppression_revoke", "已撤销忽略规则；之后的同类告警恢复为待处理，已忽略记录不自动重开"
	} else {
		var alert *Alert
		for i := range state.Alerts {
			if state.Alerts[i].ID == req.AlertID {
				alert = &state.Alerts[i]
			}
		}
		if alert == nil {
			return ActionReceipt{}, errors.New("告警不存在或已超出保留范围")
		}
		if !suppressible(*alert) {
			return ActionReceipt{}, errors.New("可能失陷、关联漏洞或严重级别的告警不能设置忽略规则，需要逐条处理")
		}
		if len(state.Suppressions) >= maxSuppressions {
			return ActionReceipt{}, errors.New("忽略规则已达 64 条上限，请先撤销不再需要的规则")
		}
		rule := SuppressionRule{ID: id, Kind: alert.Kind, Reason: reason, Created: now, Expires: now.Add(time.Duration(req.TTL) * time.Second)}
		if req.MatchSource {
			rule.Source = alert.Source
		}
		if req.MatchAsset {
			if len(alert.AssetIDs) != 1 {
				return ActionReceipt{}, errors.New("该告警没有唯一关联资产，不能按资产抑制")
			}
			rule.AssetID = alert.AssetIDs[0]
		}
		if req.ApplyExisting {
			rule.Created = time.Time{}
		}
		state.Suppressions = append(state.Suppressions, rule)
		applySuppressions(&state, now)
		state.Suppressions[len(state.Suppressions)-1].Created = now
		entry.Kind, entry.AlertID = "suppression_create", alert.ID
		entry.Detail = "已创建忽略规则，命中 " + strconv.Itoa(state.Suppressions[len(state.Suppressions)-1].Hits) + " 条现有告警；记录与证据继续保留"
	}
	a.mu.Lock()
	if expected != a.revision {
		a.mu.Unlock()
		return ActionReceipt{}, ErrHostConfigConflict
	}
	a.revision++
	a.touchReadModelLocked()
	a.mu.Unlock()
	state.Actions = append(state.Actions, entry)
	if len(state.Actions) > 500 {
		state.Actions = state.Actions[len(state.Actions)-500:]
	}
	if err := a.commitEvidenceFor(saveTriage, state, now); err != nil {
		return entry, err
	}
	return entry, nil
}

func (a *Agent) serveTriage(w http.ResponseWriter, r *http.Request, path string) bool {
	switch {
	case path == "alerts/review" && r.Method == "POST":
		var req BulkReviewRequest
		if err := decodeBody(w, r, &req); err != nil {
			apiError(w, err)
			return true
		}
		receipt, err := a.BulkReview(r.Context(), req, ifMatch(r))
		if err != nil {
			apiError(w, err)
			return true
		}
		writeAPI(w, receipt)
	case path == "suppressions" && r.Method == "GET":
		a.mu.Lock()
		items := activeSuppressions(a.state.Suppressions, time.Now())
		revision := a.revision
		a.mu.Unlock()
		sort.Slice(items, func(i, j int) bool { return items[i].Created.After(items[j].Created) })
		writeAPI(w, map[string]any{"items": items, "revision": revision, "limit": maxSuppressions})
	case path == "suppressions" && r.Method == "POST":
		var req SuppressionRequest
		if err := decodeBody(w, r, &req); err != nil {
			apiError(w, err)
			return true
		}
		receipt, err := a.Suppress(r.Context(), req, ifMatch(r))
		if err != nil {
			apiError(w, err)
			return true
		}
		writeAPI(w, receipt)
	default:
		return false
	}
	return true
}

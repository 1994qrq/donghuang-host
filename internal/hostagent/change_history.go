package hostagent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"sort"
	"strings"
	"time"
)

type changeRecord struct {
	ID             string         `json:"id"`
	Kind           string         `json:"kind"`
	Target         string         `json:"target"`
	Time           time.Time      `json:"time,omitzero"`
	Origin         string         `json:"origin"`
	Result         string         `json:"result"`
	Current        string         `json:"current,omitempty"`
	Detail         string         `json:"detail,omitempty"`
	Related        string         `json:"related_receipt,omitempty"`
	ConversationID string         `json:"conversation_id,omitempty"`
	AlertID        string         `json:"alert_id,omitempty"`
	Receipt        *ActionReceipt `json:"receipt,omitempty"`
	Recovery       *ActionRequest `json:"recovery,omitempty"`
	BackupID       string         `json:"backup_id,omitempty"`
}

func changeOrigin(origin, conversation, suggestion string) string {
	switch origin {
	case "autonomous", "ai":
		return "autonomous"
	case "automatic":
		return "rule"
	case "manual":
		if conversation != "" && suggestion != "" {
			return "confirmed_ai"
		}
		return "manual"
	}
	return "unknown"
}

func systemChange(kind string) bool {
	switch kind {
	case "block", "release", "allowlist", "restrict_port", "limit_rate", "release_port", "stop_service", "start_service", "quarantine_file", "restore_file", "kill_process", "disable_unit", "enable_unit":
		return true
	}
	return false
}

func changeTarget(entry ActionReceipt) string {
	if entry.Port != 0 {
		return strings.ToUpper(entry.Protocol) + " / " + itoa(int(entry.Port))
	}
	for _, value := range []string{entry.Path, entry.Unit, entry.Source, entry.AssetID} {
		if value != "" {
			return value
		}
	}
	if entry.PID != 0 {
		return "PID " + itoa(entry.PID)
	}
	return "对象未记录"
}

func (a *Agent) hostChanges(now time.Time, origin string) []changeRecord {
	items := []changeRecord{}
	activePorts := permittedPortRestrictions(a.config, a.state.PortRestrictions, now)
	released := map[string]ActionReceipt{}
	recordedAutomatic := map[string]bool{}
	for _, entry := range a.state.Actions {
		if entry.Origin == "automatic" && entry.AlertID != "" {
			recordedAutomatic[entry.AlertID] = true
		}
		if entry.Kind == "release_port" && entry.Status == "applied" && entry.RestrictionID != "" {
			released[entry.RestrictionID] = entry
		}
	}
	for index := range a.state.Actions {
		entry := &a.state.Actions[index]
		actor := changeOrigin(entry.Origin, entry.ConversationID, entry.SuggestionID)
		if !systemChange(entry.Kind) || origin != "" && origin != actor && !(origin == "ai" && (actor == "autonomous" || actor == "confirmed_ai")) {
			continue
		}
		item := changeRecord{ID: entry.ID, Time: entry.Time, Kind: entry.Kind, Target: changeTarget(*entry), Origin: actor, Result: entry.Status, Detail: entry.Detail, Receipt: entry, AlertID: entry.AlertID, ConversationID: entry.ConversationID, Related: entry.RecoveryOf}
		if entry.Status == "applied" {
			switch entry.Kind {
			case "restrict_port", "limit_rate":
				if release, ok := released[entry.RestrictionID]; ok && !release.Time.Before(entry.Time) {
					item.Current, item.Related = "released", release.ID
				} else if !entry.Expires.IsZero() && !entry.Expires.After(now) {
					item.Current = "expired"
				} else if policy, ok := activePorts[entry.RestrictionID]; ok && a.status.Network == "active" && a.status.StorageOK && !a.status.Replay && policy.Created.Equal(entry.Time) {
					item.Current = "configured"
					item.Recovery, _ = a.recoveryLocked(*entry)
				}
			case "release_port":
				item.Related = entry.RestrictionID
			case "block":
				if !entry.Expires.IsZero() && !entry.Expires.After(now) {
					item.Current = "expired"
				} else if entry.Origin == "automatic" && a.status.Network == "active" && a.state.Blocks[entry.Source].Equal(entry.Expires) && entry.Expires.After(now) {
					item.Current = "configured"
				} else if reverse, _ := a.recoveryLocked(*entry); reverse != nil {
					item.Current, item.Recovery = "configured", reverse
				}
			}
		}
		items = append(items, item)
	}
	if origin == "" || origin == "rule" {
		for _, alert := range a.state.Alerts {
			if recordedAutomatic[alert.ID] || alert.ActionReused || (alert.Action != "blocked" && alert.Action != "failed" && alert.Action != "pending") || !sourceEpisode(alert) {
				continue
			}
			item := changeRecord{ID: alert.ID, AlertID: alert.ID, Origin: "rule", Kind: "block", Time: alert.Time, Target: alert.Source, Result: alert.Action, Detail: alert.ActionDetail}
			if item.Result == "blocked" {
				item.Result = "applied"
				if !alert.Expires.IsZero() && !alert.Expires.After(now) {
					item.Current = "expired"
				}
			}
			items = append(items, item)
		}
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].Time.Equal(items[j].Time) {
			return items[i].ID < items[j].ID
		}
		return items[i].Time.After(items[j].Time)
	})
	return items
}

func repairChangeResult(receipt map[string]any) string {
	state, _ := receipt["state"].(string)
	switch {
	case repairRecoveryConflicted(receipt) || fieldString(receipt, "recovery_error") != "":
		return "partial"
	case receipt["automatically_restored"] == true:
		return "restored"
	case knownNoWrite(receipt) && receipt["preflight_code"] == "package_no_candidate":
		return "no_candidate"
	case knownNoWrite(receipt) && receipt["phase"] == "preflight":
		return "preflight_rejected"
	case knownNoWrite(receipt):
		return "not_started"
	case state == "failed":
		return "failed_unknown"
	case state == "succeeded":
		return "succeeded"
	case state == "queued" || state == "running" || state == "backed_up" || state == "delayed":
		return "pending"
	default:
		return "uncertain"
	}
}

func (a *Agent) repairChange(id string) (*changeRecord, error) {
	request, receipt, err := a.readRepair(id)
	if err != nil || !repairIsExecution(request.Operation) {
		return nil, err
	}
	var plan RepairPlan
	if err := json.Unmarshal([]byte(request.PlanJSON), &plan); err != nil {
		return nil, err
	}
	origin := "manual"
	if request.Operation == "autonomous" {
		origin = "autonomous"
	}
	detail := fieldString(receipt, "detail")
	if detail == "" {
		detail = fieldString(receipt, "error")
	}
	if hint := packageHistoryGuidance(plan, receipt); hint != "" {
		detail += "。当前维护建议：" + hint
	}
	return &changeRecord{ID: id, Kind: "repair", Time: request.Created, Origin: changeOrigin(origin, plan.ConversationID, plan.SuggestionID), Target: plan.Title, Result: repairChangeResult(receipt), Detail: detail, ConversationID: plan.ConversationID, BackupID: fieldString(receipt, "backup_id")}, nil
}

type repairCandidate struct {
	id   string
	time time.Time
}

func (a *Agent) repairChangePage(ctx context.Context, archived bool, page, limit int) ([]changeRecord, int, error) {
	dir := a.repairSpool()
	if archived {
		dir = a.repairArchive()
	}
	entries, err := os.ReadDir(dir)
	if err != nil && !os.IsNotExist(err) {
		return nil, 0, errors.New("修复记录目录不可读")
	}
	candidates := []repairCandidate{}
	for _, entry := range entries {
		if !entry.IsDir() || !repairID(entry.Name()) {
			continue
		}
		candidate := repairCandidate{id: entry.Name()}
		if !archived {
			if info, err := entry.Info(); err == nil {
				candidate.time = info.ModTime()
			}
		}
		candidates = append(candidates, candidate)
	}
	if !archived {
		sort.SliceStable(candidates, func(i, j int) bool { return candidates[i].time.After(candidates[j].time) })
	}
	start, end := pageBounds(len(candidates), page, limit)
	items := []changeRecord{}
	for _, candidate := range candidates[start:end] {
		if err := ctx.Err(); err != nil {
			return nil, 0, err
		}
		item, err := a.repairChange(candidate.id)
		if err != nil {
			items = append(items, changeRecord{ID: candidate.id, Kind: "unreadable", Origin: "unknown", Result: "uncertain", Target: "作业记录不可读", Detail: "无法确认这项作业是否修改过系统，请核对原始记录。"})
		} else if item != nil {
			items = append(items, *item)
		}
	}
	return items, len(candidates), nil
}

func (a *Agent) serveChanges(w http.ResponseWriter, r *http.Request) {
	page, limit, err := pagination(r)
	if err != nil || limit > 25 {
		apiError(w, errors.New("每页变更记录须为 1～25 条"))
		return
	}
	section := r.URL.Query().Get("section")
	var items []changeRecord
	var total int
	captured := time.Now().UTC()
	switch section {
	case "repairs", "archive":
		items, total, err = a.repairChangePage(r.Context(), section == "archive", page, limit)
	case "", "host":
		var projection *Agent
		projection, _, err = a.capturePlainReadProjection(r.Context())
		if err == nil {
			captured = projection.readNow()
			items = projection.hostChanges(captured, r.URL.Query().Get("origin"))
			if search := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q"))); search != "" {
				matched := items[:0]
				for _, item := range items {
					if strings.Contains(strings.ToLower(item.Target+" "+item.ID+" "+item.Related), search) {
						matched = append(matched, item)
					}
				}
				items = matched
			}
			total = len(items)
			start, end := pageBounds(total, page, limit)
			items = items[start:end]
		}
	default:
		err = errors.New("未知的变更记录分类")
	}
	if err != nil {
		apiError(w, err)
		return
	}
	writeAPI(w, map[string]any{"items": items, "total": total, "page": page, "limit": limit, "captured_at": captured})
}

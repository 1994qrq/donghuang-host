package hostagent

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// A maintenance window is the owner saying "the next changes on this host are
// mine". While it is open, changes made on the host itself (new start-up
// entries, programs run from temporary directories) are filed as maintenance
// instead of raised for review. It never covers signs of a break-in through a
// service, logins, attacks from the network, or the SSH key list.

type MaintenanceWindow struct {
	Started time.Time `json:"started"`
	Until   time.Time `json:"until"`
	Reason  string    `json:"reason"`
}

type MaintenanceWindowRequest struct {
	Minutes int    `json:"minutes"`
	Reason  string `json:"reason"`
}

const maxMaintenanceMinutes = 240

var windowKinds = map[string]bool{"suspicious_process": true, "temporary_script": true, "persistence_new": true, "persistence_changed": true, "persistence_removed": true, "machine_speed": true, "tunnel_tool": true, "ssh_forward": true}

func (w *MaintenanceWindow) covers(at time.Time) bool {
	return w != nil && !at.Before(w.Started) && at.Before(w.Until)
}

// windowOperation names the maintenance window as the reason for a local
// change, or returns "" when the window does not apply.
func windowOperation(s SensorState, kind, path string, at time.Time) string {
	if !windowKinds[kind] || strings.HasSuffix(path, "/authorized_keys") || !s.Maintenance.covers(at) {
		return ""
	}
	return "maintenance_window"
}

func (a *Agent) maintenanceLocked(now time.Time) *MaintenanceWindow {
	w := a.state.Sensors.Maintenance
	if w == nil || !now.Before(w.Until) {
		return nil
	}
	copy := *w
	return &copy
}

func (a *Agent) SetMaintenanceWindow(ctx context.Context, req *MaintenanceWindowRequest, expected uint64) (ActionReceipt, error) {
	reason := ""
	if req != nil {
		reason = strings.TrimSpace(req.Reason)
		if req.Minutes < 5 || req.Minutes > maxMaintenanceMinutes || len(reason) > 200 {
			return ActionReceipt{}, errors.New("维护时长需要在 5 到 240 分钟之间")
		}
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
	now := time.Now().UTC()
	id, err := randomID()
	if err != nil {
		return ActionReceipt{}, err
	}
	entry := ActionReceipt{ID: id, Status: "applied", Time: now, Origin: "manual"}
	if req == nil {
		if state.Sensors.Maintenance == nil || !now.Before(state.Sensors.Maintenance.Until) {
			return ActionReceipt{}, errors.New("当前没有进行中的维护")
		}
		state.Sensors.Maintenance = nil
		entry.Kind, entry.Detail = "maintenance_window_end", "已结束维护；之后的本机变更恢复为正常提醒"
	} else {
		if reason == "" {
			reason = "计划内维护"
		}
		until := now.Add(time.Duration(req.Minutes) * time.Minute)
		state.Sensors.Maintenance = &MaintenanceWindow{Started: now, Until: until, Reason: reason}
		entry.Kind, entry.Reason, entry.Expires = "maintenance_window", reason, until
		entry.Detail = "维护 " + strconv.Itoa(req.Minutes) + " 分钟：期间本机上的自启项变更和临时目录里运行的程序记为维护；入侵迹象、登录和网络攻击照常提醒"
	}
	state.Actions = append(state.Actions, entry)
	if len(state.Actions) > 500 {
		state.Actions = state.Actions[len(state.Actions)-500:]
	}
	if err := a.commitEvidenceFor(saveMaintenance, state, now); err != nil {
		return entry, err
	}
	return entry, nil
}

func (a *Agent) serveMaintenanceWindow(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		a.mu.Lock()
		window, revision := a.maintenanceLocked(time.Now().UTC()), a.revision
		a.mu.Unlock()
		writeAPI(w, map[string]any{"window": window, "revision": revision, "max_minutes": maxMaintenanceMinutes})
	case http.MethodPost:
		var req MaintenanceWindowRequest
		if err := decodeBody(w, r, &req); err != nil {
			apiError(w, err)
			return
		}
		receipt, err := a.SetMaintenanceWindow(r.Context(), &req, ifMatch(r))
		if err != nil {
			apiError(w, err)
			return
		}
		writeAPI(w, receipt)
	case http.MethodDelete:
		receipt, err := a.SetMaintenanceWindow(r.Context(), nil, ifMatch(r))
		if err != nil {
			apiError(w, err)
			return
		}
		writeAPI(w, receipt)
	default:
		http.NotFound(w, r)
	}
}

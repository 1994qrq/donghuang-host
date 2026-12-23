package hostagent

import (
	"errors"
	"net/http"
	"path"
	"strconv"
	"strings"
	"time"
)

type DeploymentApproval struct {
	ID         string    `json:"id"`
	PID        int       `json:"pid"`
	StartTicks string    `json:"start_ticks"`
	UID        string    `json:"uid"`
	Paths      []string  `json:"paths"`
	Expires    time.Time `json:"expires"`
	Reason     string    `json:"reason"`
}
type MaintenanceRequest struct {
	PID        int      `json:"pid"`
	StartTicks string   `json:"start_ticks"`
	Paths      []string `json:"paths"`
	TTL        int      `json:"ttl_seconds"`
	Reason     string   `json:"reason"`
	Confirmed  bool     `json:"confirmed"`
	RevokeID   string   `json:"revoke_id,omitempty"`
}

func allowedMaintenancePath(p string) bool {
	if p == "" || p != path.Clean(p) || len(p) > 1024 || strings.ContainsAny(p, "\x00\r\n") || strings.Contains(p, "/.ssh") || strings.HasSuffix(p, "authorized_keys") {
		return false
	}
	return p == "/tmp" || p == "/var/tmp" || strings.HasPrefix(p, "/opt/") || strings.HasPrefix(p, "/srv/") || p == "/var/www" || strings.HasPrefix(p, "/var/www/") || p == "/etc/systemd/system" || p == "/etc/cron.d"
}
func deploymentOperation(s SensorState, chain []ProcessEvidence, p string, now time.Time) string {
	if strings.HasSuffix(p, "/authorized_keys") {
		return ""
	}
	for _, d := range s.Deployments {
		if !d.Expires.After(now) {
			continue
		}
		match := false
		for _, root := range d.Paths {
			match = match || p == root || strings.HasPrefix(p, root+"/")
		}
		if !match {
			continue
		}
		for _, actor := range chain {
			if actor.PID == d.PID && actor.StartTicks != "" && actor.StartTicks == d.StartTicks && actor.UID == d.UID {
				return "approved_deployment:" + d.ID
			}
		}
	}
	return ""
}
func (a *Agent) serveMaintenance(w http.ResponseWriter, r *http.Request) {
	if r.Method == "GET" {
		a.mu.Lock()
		items := []DeploymentApproval{}
		for _, d := range a.state.Sensors.Deployments {
			if d.Expires.After(time.Now()) {
				items = append(items, d)
			}
		}
		revision := a.revision
		a.mu.Unlock()
		writeAPI(w, map[string]any{"items": items, "revision": revision})
		return
	}
	if r.Method != "POST" {
		http.NotFound(w, r)
		return
	}
	var req MaintenanceRequest
	if err := decodeBody(w, r, &req); err != nil {
		apiError(w, err)
		return
	}
	a.processMu.Lock()
	defer a.processMu.Unlock()
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.status.Replay || !a.status.StorageOK {
		apiError(w, errors.New("当前状态不允许登记维护"))
		return
	}
	expected, err := strconv.ParseUint(strings.Trim(r.Header.Get("If-Match"), `"`), 10, 64)
	if req.Confirmed && (err != nil || expected != a.revision) {
		apiError(w, ErrHostConfigConflict)
		return
	}
	state := a.stateCopyLocked(a.effectiveCursorLocked())
	now := time.Now().UTC()
	for id, d := range state.Sensors.Deployments {
		if !d.Expires.After(now) {
			delete(state.Sensors.Deployments, id)
		}
	}
	if req.RevokeID != "" {
		if !req.Confirmed {
			apiError(w, errors.New("撤销需要确认"))
			return
		}
		if _, ok := state.Sensors.Deployments[req.RevokeID]; !ok {
			apiError(w, errors.New("维护授权不存在或已到期"))
			return
		}
		delete(state.Sensors.Deployments, req.RevokeID)
	} else {
		if req.PID <= 1 || req.TTL < 30 || req.TTL > 1800 || len(req.Paths) == 0 || len(req.Paths) > 16 || len(req.Reason) > 500 {
			apiError(w, errors.New("需指定部署进程、限定路径及 30～1800 秒期限"))
			return
		}
		for _, p := range req.Paths {
			if !allowedMaintenancePath(p) {
				apiError(w, errors.New("维护路径无效或包含受保护授权密钥目录"))
				return
			}
		}
		for _, asset := range a.inventory.Assets {
			for _, p := range asset.Processes {
				if p.PID == req.PID {
					apiError(w, errors.New("不能将正在监听的服务进程登记为部署根进程"))
					return
				}
			}
		}
		pr, err := readProcessEvidence(a.sensorRoot, req.PID)
		if err != nil || pr.StartTicks == "" {
			apiError(w, errors.New("部署进程不存在或身份无法核验"))
			return
		}
		if !req.Confirmed {
			writeAPI(w, map[string]any{"allowed": true, "process": pr, "paths": req.Paths, "ttl_seconds": req.TTL, "revision": a.revision, "detail": "只归类该进程后代在指定路径内的变更；不是全局免报窗口，SSH 授权密钥变更仍告警"})
			return
		}
		if req.StartTicks != pr.StartTicks {
			apiError(w, errors.New("进程已变化，请重新预览维护登记"))
			return
		}
		if len(state.Sensors.Deployments) >= 16 {
			apiError(w, errors.New("并行维护授权已达上限"))
			return
		}
		id := sensorID("maintenance", strconv.Itoa(req.PID), pr.StartTicks, now.String())
		state.Sensors.Deployments[id] = DeploymentApproval{ID: id, PID: req.PID, StartTicks: pr.StartTicks, UID: pr.UID, Paths: req.Paths, Expires: now.Add(time.Duration(req.TTL) * time.Second), Reason: req.Reason}
		state.Actions = append(state.Actions, ActionReceipt{ID: id, Kind: "maintenance_approve", Reason: req.Reason, Status: "applied", Detail: "绑定部署 PID / 启动身份 / 路径范围；未执行任何命令", Time: now, Expires: state.Sensors.Deployments[id].Expires, Origin: "manual"})
		if len(state.Actions) > 500 {
			state.Actions = state.Actions[len(state.Actions)-500:]
		}
	}
	a.revision++
	a.touchReadModelLocked()
	state.ConfigRevision = a.revision
	a.settleRepeats(&state, now)
	numberEvents(&state)
	a.mu.Unlock()
	if err := a.persistFor(saveMaintenance, state); err != nil {
		a.mu.Lock()
		a.status.StorageOK = false
		a.touchReadModelLocked()
		apiError(w, err)
		return
	}
	attention := buildAttentionProjection(state, now)
	a.mu.Lock()
	if webSemanticChanged(a.state.Sensors, state.Sensors) {
		a.assetRevision++
		a.touchReadModelLocked()
	}
	a.publishStateLocked(state, attention)
	a.pendingCursor = ""
	a.pendingState = nil
	a.repeatsSettled()
	a.lastCursorPersist = now
	a.assetRevision++
	a.touchReadModelLocked()
	writeAPI(w, map[string]any{"items": state.Sensors.Deployments, "revision": a.revision, "applied": true})
}

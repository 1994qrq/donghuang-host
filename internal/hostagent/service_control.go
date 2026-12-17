package hostagent

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"donghuang/internal/inventory"
)

// Stopping a service is the heaviest thing this product does, so it is split
// across a privilege boundary. The agent (unprivileged) only files a request;
// a small root helper re-checks it against its own rules and runs systemctl.
// Both sides refuse the units that an operator needs to log in and look.

type StoppedService struct {
	Unit     string    `json:"unit"`
	AssetID  string    `json:"asset_id,omitempty"`
	Label    string    `json:"label"`
	Time     time.Time `json:"time"`
	Origin   string    `json:"origin"`
	Reason   string    `json:"reason"`
	AlertID  string    `json:"alert_id,omitempty"`
	ActionID string    `json:"action_id"`
}

// ServiceController carries a stop or start request to whatever is allowed to
// act on it. Tests substitute a recorder.
type ServiceController interface {
	Available() bool
	// Can reports whether the installed helper knows an action; one from an
	// older package only stops and starts services.
	Can(action string) bool
	Request(ctx context.Context, action, unit string) error
	// Submit files any request the helper understands; see remedy.go.
	Submit(ctx context.Context, request map[string]any) error
}

var unitName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9@_.:-]{0,120}\.service$`)

// Units an operator needs for login, networking, logging and boot. The root helper
// carries the same list; a request for one of these is refused on both sides.
var protectedUnits = []string{
	"ssh.service", "sshd.service", "ssh@*.service", "sshd@*.service",
	"donghuang-*.service", "systemd-*.service", "dbus*.service", "polkit.service",
	"getty@*.service", "serial-getty@*.service", "user@*.service", "user-runtime-dir@*.service",
	"NetworkManager*.service", "network.service", "networking.service", "networkd-dispatcher.service", "wpa_supplicant*.service",
	"auditd.service", "rsyslog.service", "cron.service", "crond.service", "atd.service",
	"nftables.service", "ufw.service", "firewalld.service", "iptables*.service",
	"docker.service", "containerd.service", "snapd*.service", "cloud-*.service",
	"multipathd.service", "lvm2-*.service", "udev*.service", "apparmor.service", "kmod*.service",
	"emergency.service", "rescue.service", "plymouth*.service", "open-vm-tools.service", "vgauth.service",
}

func protectedUnit(unit string) bool {
	for _, pattern := range protectedUnits {
		if ok, _ := path.Match(pattern, unit); ok {
			return true
		}
	}
	return false
}

// stoppableUnit names the systemd service that owns an asset's listener.
func stoppableUnit(asset inventory.Asset) string {
	for _, p := range asset.Processes {
		if unitName.MatchString(p.Unit) {
			return p.Unit
		}
	}
	return ""
}

func assetLabel(asset inventory.Asset) string {
	return assetRefLabel(asset)
}

type spoolController struct {
	dir    string
	status string
	marker string
}

func (c spoolController) Available() bool {
	_, err := os.Stat(c.marker)
	return err == nil
}

func (c spoolController) Can(action string) bool {
	if action == "stop" || action == "start" {
		return true
	}
	b, err := readLimited(c.status, 256<<10)
	if err != nil {
		return false
	}
	var status struct {
		Actions []string `json:"actions"`
	}
	return json.Unmarshal(b, &status) == nil && stringIn(status.Actions, action)
}

func (c spoolController) Request(ctx context.Context, action, unit string) error {
	return c.Submit(ctx, map[string]any{"action": action, "unit": unit})
}

func (c spoolController) Submit(ctx context.Context, request map[string]any) error {
	id, _ := request["id"].(string)
	if id == "" {
		var err error
		if id, err = randomID(); err != nil {
			return err
		}
	}
	err := os.MkdirAll(c.dir, 0700)
	if err != nil {
		return errors.New("无法写入停服务请求")
	}
	fields := map[string]any{"id": id, "time": time.Now().UTC().Format(time.RFC3339)}
	for key, value := range request {
		fields[key] = value
	}
	fields["id"] = id
	body, _ := json.Marshal(fields)
	tmp := filepath.Join(c.dir, id+".tmp")
	if err = os.WriteFile(tmp, body, 0600); err != nil {
		return errors.New("无法写入停服务请求")
	}
	// The helper watches for *.json; the rename makes the request appear whole.
	if err = os.Rename(tmp, filepath.Join(c.dir, id+".json")); err != nil {
		_ = os.Remove(tmp)
		return errors.New("无法写入停服务请求")
	}
	// The helper answers within a few seconds; this stays inside the console's
	// HTTP write timeout. Moving a large file across filesystems takes longer.
	wait := 8 * time.Second
	if request["action"] == "quarantine" || request["action"] == "restore" {
		wait = 25 * time.Second
	}
	deadline := time.Now().Add(wait)
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(300 * time.Millisecond):
		}
		b, readErr := readLimited(c.status, 256<<10)
		if readErr != nil {
			continue
		}
		var status struct {
			Results map[string]struct {
				OK     bool   `json:"ok"`
				Detail string `json:"detail"`
			} `json:"results"`
		}
		if json.Unmarshal(b, &status) != nil {
			continue
		}
		if r, ok := status.Results[id]; ok {
			if r.OK {
				return nil
			}
			return errors.New(clipRunes(r.Detail, 200))
		}
	}
	_ = os.Remove(filepath.Join(c.dir, id+".json"))
	return errors.New("停服务助手没有回应；请检查 donghuang-service-control.path 是否已启用")
}

func (a *Agent) stoppedLocked() []StoppedService {
	out := []StoppedService{}
	for _, s := range a.state.Sensors.Stopped {
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Time.After(out[j].Time) })
	return out
}

// previewServiceLocked resolves what a stop or start request would touch and
// whether it may proceed.
func (a *Agent) previewServiceLocked(request ActionRequest) (ActionPreview, StoppedService) {
	p := ActionPreview{Revision: a.revision, Kind: request.Kind, Ports: []uint16{}, Warnings: []string{}, AssetID: request.AssetID}
	target := StoppedService{AlertID: request.AlertID}
	switch {
	case a.status.Replay:
		p.Reason = "离线回放不执行操作"
	case !a.status.StorageOK:
		p.Reason = "证据存储异常，暂停写操作"
	case len(request.Reason) > 500 || len(request.AlertID) > 160:
		p.Reason = "说明或告警标识过长"
	case a.services == nil || !a.services.Available():
		p.Reason = "停服务助手还没有安装：请用新版安装包重新安装一次（sudo bash install.sh）"
	}
	if p.Reason != "" {
		return p, target
	}
	if request.Kind == "start_service" {
		stopped, ok := a.state.Sensors.Stopped[request.Unit]
		if !ok {
			p.Reason = "这个服务不是由东皇钟停止的，或者已经恢复"
			return p, target
		}
		p.Allowed, p.Scope = true, "恢复服务 "+stopped.Unit
		p.Warnings = append(p.Warnings, "恢复前请确认导致停服的问题已经处理，否则攻击可能继续")
		if stopped.Origin == "ai" {
			p.Warnings = append(p.Warnings, "这是 AI 紧急停止的服务；由你恢复后，24 小时内 AI 不会再次自动停止它")
		}
		return p, stopped
	}
	if request.autonomous && request.AssetID == "" && unitName.MatchString(request.Unit) {
		unit := request.Unit
		if protectedUnit(unit) {
			p.Reason = "这是保持管理、监测或启动的受保护服务"
			return p, target
		}
		if a.state.Sensors.Overrides[unit].After(time.Now()) {
			p.Reason = "管理员最近恢复了此服务，24小时人工优先窗口内不自动停服"
			return p, target
		}
		if _, exists := a.state.Sensors.Stopped[unit]; exists {
			p.Reason = "这个服务已经被停止"
			return p, target
		}
		target.Unit, target.Label = unit, unit
		p.Allowed, p.Scope = true, "停止已由当前service工具核验的服务 "+unit
		p.Warnings = []string{"将停止整个服务；root执行器还会核验当前对象及整机授权，不表示漏洞已修复"}
		return p, target
	}
	for _, asset := range a.inventory.Assets {
		if asset.ID != request.AssetID {
			continue
		}
		unit := stoppableUnit(asset)
		target.Unit, target.AssetID, target.Label = unit, asset.ID, assetLabel(asset)
		switch {
		case unit == "":
			p.Reason = "这个服务不是由 systemd 管理的独立服务，东皇钟暂时不能停止它"
		case protectedUnit(unit):
			p.Reason = "这是保持服务器可登录、可联网或可监测的关键服务，不会被停止"
		case request.autonomous && a.state.Sensors.Overrides[unit].After(time.Now()):
			p.Reason = "管理员最近恢复了此服务，24小时人工优先窗口内不自动停服"
		default:
			if _, already := a.state.Sensors.Stopped[unit]; already {
				p.Reason = "这个服务已经被停止"
				return p, target
			}
			for _, other := range a.inventory.Assets {
				if stoppableUnit(other) == unit && other.Port > 0 && len(p.Ports) < 16 {
					p.Ports = append(p.Ports, other.Port)
				}
			}
			p.Allowed, p.Scope = true, "停止服务 "+unit
			p.Warnings = append(p.Warnings, "停止后这个服务对所有人都不可用，直到你点「恢复服务」", "不改变开机启动设置：服务器重启后它会重新启动")
		}
		return p, target
	}
	p.Reason = "没有找到这个服务，可能已经不在运行"
	return p, target
}

// performService stops or starts one unit and records what happened. Origin
// "ai" is the emergency path: it carries no revision because no person
// previewed it, and is gated by the caller instead.
var errEmergencyChanged = errors.New("紧急停服条件或目标已变化，未执行；请管理员核对")

func (a *Agent) performService(ctx context.Context, request ActionRequest, expected uint64, origin string) (ActionReceipt, error) {
	a.processMu.Lock()
	defer a.processMu.Unlock()
	if err := ctx.Err(); err != nil {
		return ActionReceipt{}, err
	}
	if origin == "manual" && !request.Confirmed {
		return ActionReceipt{}, errors.New("需要先核对影响并确认操作")
	}
	a.mu.Lock()
	if origin == "ai" {
		c := request.emergency
		if c == nil || request.Kind != "stop_service" || c.Alert.ID != request.AlertID || c.Asset.ID != request.AssetID ||
			a.chatReadyLocked() != nil || len(a.emergencyCandidatesLocked(time.Now().UTC(), c)) != 1 {
			a.mu.Unlock()
			return ActionReceipt{}, errEmergencyChanged
		}
	}
	if origin == "manual" && (expected == 0 || expected != a.revision) {
		a.mu.Unlock()
		return ActionReceipt{}, ErrHostConfigConflict
	}
	preview, target := a.previewServiceLocked(request)
	if origin == "ai" && target.Unit != request.emergency.Unit {
		a.mu.Unlock()
		return ActionReceipt{}, errEmergencyChanged
	}
	a.decorateActionPreviewLocked(request, &preview)
	if !preview.Allowed {
		a.mu.Unlock()
		return ActionReceipt{}, errors.New(preview.Reason)
	}
	controller := a.services
	if err := a.consumeLifecycleTicketLocked(request, preview); err != nil {
		a.mu.Unlock()
		return ActionReceipt{}, err
	}
	a.mu.Unlock()

	id, err := randomID()
	if err != nil {
		return ActionReceipt{}, err
	}
	now := time.Now().UTC()
	entry := ActionReceipt{ID: id, Kind: request.Kind, Source: target.Unit, AlertID: request.AlertID, Reason: strings.TrimSpace(request.Reason), Status: "applied", Time: now, Origin: origin}
	bindActionReceipt(&entry, request)
	entry.Unit = target.Unit
	if entry.Reason == "" {
		entry.Reason = "管理员人工确认"
	}
	action := "stop"
	if request.Kind == "start_service" {
		action = "start"
	}
	// A client that disconnects must not turn a stop that happened into a
	// recorded failure.
	runErr := controller.Request(context.WithoutCancel(ctx), action, target.Unit)

	a.mu.Lock()
	state := a.stateCopyLocked(a.effectiveCursorLocked())
	a.revision++
	a.touchReadModelLocked()
	state.ConfigRevision = a.revision
	a.mu.Unlock()
	stopped := map[string]StoppedService{}
	for k, v := range state.Sensors.Stopped {
		stopped[k] = v
	}
	overrides := map[string]time.Time{}
	for k, v := range state.Sensors.Overrides {
		if v.After(now) {
			overrides[k] = v
		}
	}
	switch {
	case runErr != nil:
		entry.Status, entry.Detail = "failed", "未能执行："+runErr.Error()
	case action == "stop":
		target.Time, target.Origin, target.Reason, target.ActionID = now, origin, entry.Reason, id
		stopped[target.Unit] = target
		entry.Detail = "已停止 " + target.Unit + "；恢复前它不再对外提供服务"
	default:
		delete(stopped, target.Unit)
		if target.Origin == "ai" || target.Origin == "autonomous" {
			overrides[target.Unit] = now.Add(24 * time.Hour)
		}
		// The matter raised for an emergency stop is settled by the restore.
		for _, alert := range state.Alerts {
			if alert.Kind == "service_stopped" && openReview(&state, alert.ID) && strings.HasSuffix(alert.Summary, target.Unit) {
				state.Reviews[alert.ID] = AlertReview{Status: "resolved", Reason: "服务已由管理员恢复", Time: now}
			}
		}
		entry.Detail = "已恢复 " + target.Unit
	}
	state.Sensors.Stopped, state.Sensors.Overrides = stopped, overrides
	settleRelated(&state, &entry, preview.RelatedAlerts)
	state.Actions = append(state.Actions, entry)
	if len(state.Actions) > 500 {
		state.Actions = state.Actions[len(state.Actions)-500:]
	}
	if err := a.commitEvidenceFor(saveServiceControl, state, now); err != nil {
		return entry, err
	}
	if runErr != nil {
		return entry, errors.New(entry.Detail)
	}
	return entry, nil
}

func isServiceAction(kind string) bool { return kind == "stop_service" || kind == "start_service" }

// UseServiceControl connects the root helper installed with the package. The
// helper announces itself through a status file only root can write.
func (a *Agent) UseServiceControl(spool string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.services = spoolController{dir: spool, status: "/run/donghuang-service-control.json", marker: "/run/donghuang-service-control.json"}
	a.touchReadModelLocked()
}

package hostagent

import (
	"donghuang/internal/buildinfo"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"
)

// The unprivileged agent can request only a check or the exact staged release.
// An independent root helper owns receipts and performs the actual upgrade.
type updateRequest struct {
	ID                   string    `json:"id"`
	Kind                 string    `json:"kind"`
	Created              time.Time `json:"created"`
	Current              string    `json:"current"`
	Version              string    `json:"version,omitempty"`
	SHA256               string    `json:"sha256,omitempty"`
	Confirm              bool      `json:"confirm,omitempty"`
	InterruptObservation bool      `json:"interrupt_observation,omitempty"`
	Observations         []string  `json:"observations,omitempty"`
}

func (a *Agent) updateRoot() string {
	if a.sensorRoot != "" && a.sensorRoot != "/" {
		return filepath.Join(a.sensorRoot, "var/lib/donghuang-update-control")
	}
	return "/var/lib/donghuang-update-control"
}
func (a *Agent) updateRequestPath() string {
	return filepath.Join(filepath.Dir(a.path), "update-request.json")
}
func updateJSON(path string) map[string]any {
	var result map[string]any
	b, err := readLimited(path, 32768)
	if err == nil {
		_ = json.Unmarshal(b, &result)
	}
	return result
}

// The worker refreshes this view asynchronously. During an upgrade an older
// view can outlive the binary. Do not display or accept its unbound offer.
func (a *Agent) updateChannel() map[string]any {
	channel := updateJSON(filepath.Join(a.updateRoot(), "channel.json"))
	if channel == nil {
		return nil
	}
	binding, bound := channel["binding"].(string)
	candidate, _ := channel["candidate"].(map[string]any)
	if !bound || (candidate != nil && (binding == "" || stringField(candidate, "repository") != binding)) {
		return map[string]any{"error": "更新来源已变更，请等待本机重新核对或手动检查更新"}
	}
	return channel
}

func (a *Agent) pendingUpdate() (updateRequest, bool) {
	var request updateRequest
	b, err := readLimited(a.updateRequestPath(), 4096)
	status := updateJSON(filepath.Join(a.updateRoot(), "status.json"))
	expired := a.sealExpiredWait(status)
	// An accepted job belongs to the root worker. Restarting the agent or
	// losing/replacing its inbox file cannot reopen admission while draining.
	if !expired && (status["state"] == "waiting" || status["state"] == "installing") && status["kind"] == "apply" {
		encoded, _ := json.Marshal(status)
		if json.Unmarshal(encoded, &request) == nil && request.ID != "" {
			a.updateWake.Store(true)
			return request, true
		}
	}
	if err != nil || json.Unmarshal(b, &request) != nil || request.ID == "" {
		return request, false
	}
	if status["id"] == request.ID {
		if expired {
			return request, false
		}
		switch status["state"] {
		case "checking", "waiting", "installing":
			return request, true
		default:
			return request, false
		}
	}
	// Never replay an old request after a dead helper returns. The helper applies
	// the same two-minute admission deadline before creating a root-owned job.
	return request, time.Since(request.Created) < 2*time.Minute
}

// With the root worker/timer offline, its last waiting receipt must not lock
// the host indefinitely. An ID-bound durable veto under the dispatch lock is
// necessary: time alone cannot tell us which side won a simultaneous install.
func (a *Agent) sealExpiredWait(status map[string]any) bool {
	id := stringField(status, "id")
	if status["state"] != "waiting" || status["kind"] != "apply" || !repairID(id) {
		return false
	}
	path := filepath.Join(filepath.Dir(a.path), "update-expired.json")
	if updateJSON(path)["id"] == id {
		return true
	}
	deadline, err := time.Parse(time.RFC3339Nano, stringField(status, "expires_at"))
	if err != nil || time.Now().Before(deadline) {
		return false
	}
	unlock, err := lockUpdateDecision(filepath.Join(a.updateRoot(), "decision.lock"))
	if err != nil {
		return false
	}
	defer unlock()
	latest := updateJSON(filepath.Join(a.updateRoot(), "status.json"))
	if latest["id"] != id || latest["state"] != "waiting" || latest["expires_at"] != status["expires_at"] || time.Now().Before(deadline) {
		return false
	}
	b, _ := json.Marshal(map[string]string{"id": id})
	return a.writeConfigBytes(path, b) == nil
}

var errUpdateAdmissionBusy = errors.New("升级已确认，暂时不能开始新的变更或 AI 任务；请查看顶部升级进度")

func (a *Agent) beginUpdateWork() error {
	a.upgradeMu.Lock()
	defer a.upgradeMu.Unlock()
	if request, busy := a.pendingUpdate(); busy && request.Kind == "apply" {
		return errUpdateAdmissionBusy
	}
	a.upgradeWork++
	return nil
}
func (a *Agent) endUpdateWork() {
	a.upgradeMu.Lock()
	a.upgradeWork--
	idle := a.upgradeWork == 0
	a.upgradeMu.Unlock()
	if idle {
		a.wakeWaitingUpdate()
	}
}

func (a *Agent) wakeWaitingUpdate() {
	if !a.updateWake.Load() {
		return
	}
	at := time.Now()
	last := a.lastUpdateWake.Load()
	if last == at.Unix() || !a.lastUpdateWake.CompareAndSwap(last, at.Unix()) {
		return
	}
	status := updateJSON(filepath.Join(a.updateRoot(), "status.json"))
	if s := status["state"]; s == "installing" || s == "waiting" {
		if s == "installing" {
			return
		}
	} else if r, busy := a.pendingUpdate(); !busy || r.Kind != "apply" {
		a.updateWake.Store(false)
		return
	}
	// PathChanged also watches close-after-write. Never create or rewrite
	// the request: the original confirmation time and content remain fixed.
	if f, e := os.OpenFile(a.updateRequestPath(), os.O_WRONLY, 0); e == nil {
		_ = f.Close()
	}
}

func (a *Agent) updateBlockersLocked() []string {
	var reasons []string
	if a.upgradeWork > 0 {
		reasons = append(reasons, "正在完成已开始的操作或扫描")
	}
	if !a.chatMu.TryLock() {
		reasons = append(reasons, "正在核对 AI 会话状态")
	} else {
		if a.chatRunning > 0 {
			reasons = append(reasons, "AI 会话仍在回复")
		}
		a.chatMu.Unlock()
	}
	if !a.assessMu.TryLock() {
		reasons = append(reasons, "正在核对 AI 巡检状态")
	} else {
		if a.assessRun != nil {
			reasons = append(reasons, "AI 巡检正在运行")
		}
		a.assessMu.Unlock()
	}
	if a.reservedVulnerabilityScans.Load() > 0 || len(a.vulnJobs) > 0 {
		reasons = append(reasons, "正在完成已受理的漏洞扫描")
	}
	return reasons
}

func (a *Agent) updateCancelPath() string {
	return filepath.Join(filepath.Dir(a.path), "update-cancel.json")
}
func (a *Agent) cancelRequested(id string) bool {
	return id != "" && updateJSON(a.updateCancelPath())["id"] == id
}

// Automatic profiles only read redacted assets and publish each validated batch
// atomically. They must not starve an operator's upgrade forever. A pending
// upgrade pauses the next batch; the service's normal shutdown context cancels
// any in-flight read-only model call. Manual operations retain their interlock.
func (a *Agent) pauseProfileForUpgrade() bool {
	a.upgradeMu.Lock()
	request, busy := a.pendingUpdate()
	a.upgradeMu.Unlock()
	if !busy || request.Kind != "apply" {
		return false
	}
	a.mu.Lock()
	a.aiStatus.State = "partial"
	a.aiStatus.Detail = "升级已确认，自动资产画像暂停；已完成结果保留，重启后继续"
	a.assetRevision++
	a.touchReadModelLocked()
	a.mu.Unlock()
	return true
}

func (a *Agent) updateStatus() map[string]any {
	ready := updateJSON(filepath.Join(a.updateRoot(), "ready.json"))
	heartbeat, _ := time.Parse(time.RFC3339Nano, stringField(ready, "time"))
	age := time.Since(heartbeat)
	available := !heartbeat.IsZero() && age >= 0 && age < time.Minute && stringField(ready, "request_path") == a.updateRequestPath()
	installed := ""
	versionPath := "/usr/local/share/donghuang-host/VERSION"
	if a.sensorRoot != "" && a.sensorRoot != "/" {
		versionPath = filepath.Join(a.sensorRoot, versionPath)
	}
	if b, err := readLimited(versionPath, 128); err == nil {
		installed = strings.TrimSpace(string(b))
	}
	watch := updateJSON(filepath.Join(a.updateRoot(), "watch-status.json"))
	if stringField(watch, "version") != installed {
		watch = nil
	}
	request, busy := a.pendingUpdate()
	job := updateJSON(filepath.Join(a.updateRoot(), "status.json"))
	if !busy && job["state"] == "waiting" && updateJSON(filepath.Join(filepath.Dir(a.path), "update-expired.json"))["id"] == job["id"] {
		job["state"], job["stage"] = "expired", "预约已到期，已禁止安装并恢复新任务；后台助手恢复后会归档结果"
	}
	cancelling := busy && request.Kind == "apply" && a.cancelRequested(request.ID)
	if request.Kind == "apply" && job["id"] != request.ID {
		state, detail := "queued", "确认已保存，正在交给后台升级助手"
		if !busy {
			state, detail = "expired", "升级助手未在受理时限内接单，没有开始安装"
		}
		job = map[string]any{"id": request.ID, "state": state, "stage": detail, "version": request.Version}
	}
	channel := a.updateChannel()
	source := stringField(channel, "source")
	if source == "" {
		source = "等待本机核对更新来源"
	}
	return map[string]any{
		"current": buildinfo.Version, "revision": buildinfo.Revision, "built_at": buildinfo.BuiltAt,
		"arch": runtime.GOARCH, "installed": installed, "helper_available": available,
		"channel": channel,
		"job":     job, "cancel_requested": cancelling,
		"last_upgrade": updateJSON(filepath.Join(a.updateRoot(), "last-upgrade.json")),
		"watch":        watch,
		"pending":      busy, "request": request, "source": source,
	}
}
func stringField(m map[string]any, key string) string { s, _ := m[key].(string); return s }

func (a *Agent) serveUpdate(w http.ResponseWriter, r *http.Request, route string) bool {
	if route != "updates" && !strings.HasPrefix(route, "updates/") {
		return false
	}
	if route == "updates" && r.Method == http.MethodGet {
		writeAPI(w, a.updateStatus())
		return true
	}
	if route == "updates/guard" && r.Method == http.MethodGet {
		a.upgradeMu.Lock()
		request, busy := a.pendingUpdate()
		blockers := a.updateBlockersLocked()
		writeAPI(w, map[string]any{"id": request.ID, "ready": busy && request.Kind == "apply" && len(blockers) == 0, "current": buildinfo.Version, "blockers": blockers})
		a.upgradeMu.Unlock()
		return true
	}
	if r.Method != http.MethodPost || (route != "updates/check" && route != "updates/apply" && route != "updates/cancel") {
		http.NotFound(w, r)
		return true
	}
	if a.status.Replay {
		apiError(w, errors.New("离线回放不执行更新"))
		return true
	}
	if route == "updates/cancel" {
		a.cancelWaitingUpdate(w, r)
		return true
	}
	var input struct {
		Current              string   `json:"current"`
		Version              string   `json:"version"`
		SHA256               string   `json:"sha256"`
		Confirm              bool     `json:"confirm"`
		InterruptObservation bool     `json:"interrupt_observation"`
		Observations         []string `json:"observations"`
	}
	if err := decodeBody(w, r, &input); err != nil {
		apiError(w, err)
		return true
	}
	a.upgradeMu.Lock()
	defer a.upgradeMu.Unlock()
	slices.Sort(input.Observations)
	input.Observations = slices.Compact(input.Observations)
	if active, busy := a.pendingUpdate(); busy {
		if route == "updates/apply" && active.Kind == "apply" && input.Confirm && active.Current == input.Current && active.Version == input.Version && active.SHA256 == input.SHA256 && active.InterruptObservation == input.InterruptObservation && slices.Equal(active.Observations, input.Observations) {
			w.WriteHeader(http.StatusAccepted)
			writeAPI(w, map[string]string{"id": active.ID, "state": "pending", "detail": "此升级已在后台，无需再次提交"})
			return true
		}
		w.WriteHeader(http.StatusConflict)
		writeAPI(w, map[string]string{"error": "已有更新任务，请先查看其结果；不要重复提交"})
		return true
	}
	status := a.updateStatus()
	if status["helper_available"] != true {
		apiError(w, errors.New("升级助手未就绪，请检查 donghuang-update-control.timer"))
		return true
	}
	kind := "check"
	if route == "updates/apply" {
		kind = "apply"
		channel := a.updateChannel()
		candidate, _ := channel["candidate"].(map[string]any)
		if !input.Confirm || input.Current != buildinfo.Version || input.Version == buildinfo.Version || input.Version != stringField(candidate, "version") || input.SHA256 != stringField(candidate, "sha256") || channel["error"] != nil {
			apiError(w, errors.New("目标版本已变化或尚未完成校验，请重新检查更新并确认"))
			return true
		}
		if input.InterruptObservation || len(input.Observations) > 0 {
			var known []string
			units, _ := channel["observations"].([]any)
			for _, unit := range units {
				if name, ok := unit.(string); ok {
					known = append(known, name)
				}
			}
			slices.Sort(known)
			if !input.InterruptObservation || len(known) == 0 || len(input.Observations) > 16 || !slices.Equal(known, input.Observations) {
				apiError(w, errors.New("连续观察清单已变化，请重新查看或选择等待自然结束"))
				return true
			}
		}
	}
	id, err := randomID()
	if err != nil {
		apiError(w, err)
		return true
	}
	request := updateRequest{ID: id, Kind: kind, Created: time.Now().UTC(), Current: buildinfo.Version, Version: input.Version, SHA256: input.SHA256, Confirm: input.Confirm, InterruptObservation: input.InterruptObservation}
	request.Observations = input.Observations
	b, _ := json.Marshal(request)
	if err = a.writeConfigBytes(a.updateRequestPath(), b); err != nil {
		apiError(w, err)
		return true
	}
	if kind == "apply" {
		a.updateWake.Store(true)
	}
	w.WriteHeader(http.StatusAccepted)
	writeAPI(w, map[string]any{"id": id, "state": "queued", "detail": "任务已提交，可关闭窗口；重新打开版本面板可查看结果"})
	return true
}

func (a *Agent) cancelWaitingUpdate(w http.ResponseWriter, r *http.Request) {
	var in struct {
		ID string `json:"id"`
	}
	if e := decodeBody(w, r, &in); e != nil || !repairID(in.ID) {
		apiError(w, errors.New("取消需要准确的升级任务编号"))
		return
	}
	a.upgradeMu.Lock()
	defer a.upgradeMu.Unlock()
	unlock, e := lockUpdateDecision(filepath.Join(a.updateRoot(), "decision.lock"))
	if e != nil {
		w.WriteHeader(http.StatusConflict)
		writeAPI(w, map[string]string{"error": "升级助手正在切换阶段，未确认取消；请查看任务结果"})
		return
	}
	defer unlock()
	active, busy := a.pendingUpdate()
	s := updateJSON(filepath.Join(a.updateRoot(), "status.json"))
	if s["id"] == in.ID && s["state"] == "cancelled" {
		writeAPI(w, map[string]string{"id": in.ID, "state": "cancelled"})
		return
	}
	if !busy || active.ID != in.ID || active.Kind != "apply" || (s["id"] == in.ID && s["state"] == "installing") {
		w.WriteHeader(http.StatusConflict)
		writeAPI(w, map[string]string{"error": "该任务已开始安装或已结束，不能取消等待"})
		return
	}
	b, _ := json.Marshal(in)
	if e = a.writeConfigBytes(a.updateCancelPath(), b); e != nil {
		apiError(w, e)
		return
	}
	a.wakeWaitingUpdate()
	w.WriteHeader(http.StatusAccepted)
	writeAPI(w, map[string]string{"id": in.ID, "state": "cancelling"})
}

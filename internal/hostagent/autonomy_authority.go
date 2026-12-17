package hostagent

// Administrator control-plane endpoints. Never registered as model tools.
import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strings"
	"time"
)

func authorityHash(value string) bool {
	b, err := hex.DecodeString(value)
	return err == nil && len(b) == 32 && strings.ToLower(value) == value
}

type authorityRequest struct {
	HostConfirmed        bool            `json:"host_all_in_confirmed,omitempty"`
	DeclarationSHA       string          `json:"declaration_sha256,omitempty"`
	ActivateAfterInstall bool            `json:"activate_after_install,omitempty"`
	ControlRevision      string          `json:"control_revision,omitempty"`
	ID                   string          `json:"id"`
	Created              time.Time       `json:"created"`
	Operation            string          `json:"operation"`
	Form                 json.RawMessage `json:"form,omitempty"`
	PreviewID            string          `json:"preview_id,omitempty"`
	PreviewSHA           string          `json:"preview_sha256,omitempty"`
	Confirmed            bool            `json:"confirmed,omitempty"`
	RootConfirmed        bool            `json:"root_commands_confirmed,omitempty"`
	Failures             []string        `json:"acknowledged_failures,omitempty"`
}

func (a *Agent) authorityJob() (map[string]any, bool, error) {
	b, err := readLimited(a.autonomyFile("authorization-job"), 4096)
	if os.IsNotExist(err) {
		return nil, false, nil
	}
	var saved struct {
		ID string `json:"id"`
	}
	if err != nil || json.Unmarshal(b, &saved) != nil || !repairID(saved.ID) {
		return nil, false, errors.New("授权作业索引不可读")
	}
	request, receipt, err := a.readRepair(saved.ID)
	if err != nil {
		if a.repairNeverSubmitted(saved.ID) {
			if err := os.Remove(a.autonomyFile("authorization-job")); err != nil && !os.IsNotExist(err) {
				return nil, false, err
			}
			return nil, false, nil
		}
		return nil, true, err
	}
	if !strings.HasPrefix(request.Operation, "policy_") {
		return nil, true, errors.New("授权作业类型无效")
	}
	state, _ := receipt["state"].(string)
	terminal := state == "succeeded" || state == "failed" || state == "previewed" || state == "observed"
	return map[string]any{"id": saved.ID, "operation": request.Operation, "receipt": receipt}, !terminal, nil
}

func (a *Agent) stopForAuthorization() error {
	c, err := a.autonomyControl()
	if err != nil {
		return err
	}
	c.Enabled, c.Revision, c.Updated = false, randomOr(time.Now().String()), time.Now().UTC()
	if err := a.writeAutonomyControl(c); err != nil {
		return err
	}
	a.supersedeActivationLocked(c.Revision)
	a.chatMu.Lock()
	for _, record := range a.autonomy.Cases {
		if record.State == "investigating" {
			if job, ok := a.chatJobs[record.ConversationID]; ok {
				job.cancel()
			}
		}
	}
	a.chatMu.Unlock()
	a.autonomy.Status = "自主运行已停止；授权变更等待执行器完成当前作业"
	return a.saveAutonomyLocked()
}

// Called with autonomyMu held. Authorization is installed first; enabling then
// uses the existing durable /autonomy endpoint. A failure never implies enabled.
func (a *Agent) serveAutonomyAuthority(w http.ResponseWriter, r *http.Request, route string) bool {
	if route != "autonomy/authorization" && !strings.HasPrefix(route, "autonomy/authorization/") {
		return false
	}
	if r.Method == http.MethodGet && route == "autonomy/authorization" {
		job, pending, err := a.authorityJob()
		problem := ""
		if err != nil {
			problem = err.Error()
		}
		writeAPI(w, map[string]any{"job": job, "pending": pending, "job_error": problem, "authorization": a.autonomyPolicyCapabilities(a.autonomyPolicyView()), "activation": a.autonomy.Activation})
		return true
	}
	if r.Method != http.MethodPost {
		http.NotFound(w, r)
		return true
	}
	op := strings.TrimPrefix(route, "autonomy/authorization/")
	if op != "preview" && op != "install" && op != "revoke" {
		http.NotFound(w, r)
		return true
	}
	if err := a.beginUpdateWork(); err != nil {
		apiError(w, err)
		return true
	}
	defer a.endUpdateWork()
	if !a.repairAvailable() {
		apiError(w, errors.New("执行器离线，不能配置授权"))
		return true
	}
	var management struct {
		Version int `json:"version"`
	}
	if json.Unmarshal(a.autonomyPolicyView().Management, &management) != nil || management.Version != 1 {
		apiError(w, errors.New("执行器尚未支持控制台授权，请先升级主机安装包"))
		return true
	}
	if job, pending, err := a.authorityJob(); (err != nil || pending) && op != "revoke" {
		apiError(w, errors.New("已有授权作业待完成，请查看当前作业，避免重复提交"))
		return true
	} else if pending && op == "revoke" && job != nil && job["operation"] == "policy_revoke" {
		writeAPI(w, job)
		return true
	}
	request := authorityRequest{ID: randomOr(time.Now().String()), Created: time.Now().UTC(), Operation: "policy_" + op}
	activateInterval := 1800
	switch op {
	case "preview":
		var input struct {
			Form            json.RawMessage `json:"form"`
			ChecksConfirmed bool            `json:"checks_confirmed"`
		}
		if err := decodeBody(w, r, &input); err != nil {
			apiError(w, err)
			return true
		}
		var formMode struct {
			Mode string `json:"mode"`
		}
		_ = json.Unmarshal(input.Form, &formMode)
		if formMode.Mode == hostAllIn && !a.hostAuthoritySupported() {
			apiError(w, errors.New("当前执行器不支持整机自主授权，请先升级"))
			return true
		}
		if formMode.Mode != hostAllIn && !input.ChecksConfirmed || len(input.Form) == 0 || len(input.Form) > 256<<10 {
			apiError(w, errors.New("请填写授权范围并确认运行所选独立检查，表单最多 256 KiB"))
			return true
		}
		request.Form = input.Form
	case "install":
		var input struct {
			HostConfirmed        bool     `json:"host_all_in_confirmed"`
			DeclarationSHA       string   `json:"declaration_sha256"`
			ActivateAfterInstall bool     `json:"activate_after_install"`
			ControlRevision      string   `json:"control_revision"`
			Interval             int      `json:"interval_seconds"`
			PreviewID            string   `json:"preview_id"`
			PreviewSHA           string   `json:"preview_sha256"`
			Confirmed            bool     `json:"confirmed"`
			RootConfirmed        bool     `json:"root_commands_confirmed"`
			Failures             []string `json:"acknowledged_failures"`
		}
		if err := decodeBody(w, r, &input); err != nil {
			apiError(w, err)
			return true
		}
		if !input.Confirmed || !repairID(input.PreviewID) || !authorityHash(input.PreviewSHA) {
			apiError(w, errors.New("请确认未过期的授权预览"))
			return true
		}
		request.PreviewID, request.PreviewSHA, request.Confirmed = input.PreviewID, input.PreviewSHA, true
		request.RootConfirmed, request.Failures = input.RootConfirmed, input.Failures
		request.HostConfirmed, request.DeclarationSHA = input.HostConfirmed, input.DeclarationSHA
		request.ActivateAfterInstall = input.ActivateAfterInstall
		if input.ActivateAfterInstall {
			current, e := a.autonomyControl()
			if e != nil || current.Revision != input.ControlRevision || !input.HostConfirmed || !authorityHash(input.DeclarationSHA) || !a.hostAuthoritySupported() {
				apiError(w, errors.New("整机声明或控制版本已变化，请重新预览"))
				return true
			}
			if input.Interval != 0 {
				activateInterval = input.Interval
			}
			if activateInterval < 300 || activateInterval > 86400 {
				apiError(w, errors.New("巡查间隔为5分钟到24小时"))
				return true
			}
		}
	case "revoke":
		var input struct {
			Confirmed bool `json:"confirmed"`
		}
		if err := decodeBody(w, r, &input); err != nil {
			apiError(w, err)
			return true
		}
		if !input.Confirmed {
			apiError(w, errors.New("请确认撤销授权"))
			return true
		}
		request.Confirmed = true
	}
	if op != "preview" {
		if err := a.stopForAuthorization(); err != nil {
			apiError(w, err)
			return true
		}
	}
	if request.ActivateAfterInstall {
		stopped, e := a.autonomyControl()
		if e != nil {
			apiError(w, e)
			return true
		}
		request.ControlRevision = stopped.Revision
		a.autonomy.Activation = &authorityActivation{State: "queued", JobID: request.ID, PreviewID: request.PreviewID, PreviewSHA: request.PreviewSHA, ExpectedRevision: stopped.Revision, Mode: hostAllIn, Interval: activateInterval, Created: request.Created, Updated: request.Created, Detail: "授权安装完成后由后台开启，关闭页面不会取消"}
		if e = a.saveAutonomyLocked(); e != nil {
			apiError(w, e)
			return true
		}
	}
	// Save the index first so a lost HTTP response cannot make an accepted job
	// invisible. On a proven pre-submission failure remove only this new index.
	index, _ := json.Marshal(map[string]string{"id": request.ID})
	previous, previousErr := readLimited(a.autonomyFile("authorization-job"), 4096)
	if err := a.writeConfigBytes(a.autonomyFile("authorization-job"), index); err != nil {
		apiError(w, err)
		return true
	}
	if err := a.writeRepairEnvelope(request.ID, request); err != nil {
		if a.repairNeverSubmitted(request.ID) {
			if previousErr == nil {
				_ = a.writeConfigBytes(a.autonomyFile("authorization-job"), previous)
			} else {
				_ = os.Remove(a.autonomyFile("authorization-job"))
			}
		}
		apiError(w, err)
		return true
	}
	writeAPI(w, map[string]any{"id": request.ID, "operation": request.Operation, "receipt": map[string]string{"state": "queued"}, "activation": a.autonomy.Activation})
	return true
}

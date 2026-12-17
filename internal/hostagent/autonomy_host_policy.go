package hostagent

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	packagerules "donghuang/deploy/linux"
)

const hostAllIn = "host_all_in"

type autonomyPolicyBody struct {
	invalidHostExpiry   bool
	IncludeFutureAssets bool            `json:"include_future_assets,omitempty"`
	DeclarationVersion  string          `json:"declaration_version,omitempty"`
	DeclarationSHA      string          `json:"declaration_sha256,omitempty"`
	MaxBackupBytes      int64           `json:"max_backup_bytes,omitempty"`
	RetainedBackupBytes int64           `json:"retained_backup_bytes,omitempty"`
	Version             int             `json:"version,omitempty"`
	Mode                string          `json:"mode,omitempty"`
	TTLMode             string          `json:"ttl_mode,omitempty"`
	HostID              string          `json:"host_id,omitempty"`
	InstanceNonce       string          `json:"instance_nonce,omitempty"`
	Generation          uint64          `json:"authority_generation,omitempty"`
	Revision            string          `json:"revision"`
	ExpiresAt           float64         `json:"expires_at"`
	Scopes              []autonomyScope `json:"scopes"`
	MaxHour             int             `json:"max_per_hour"`
	MaxDay              int             `json:"max_per_day"`
	MaxFailures         int             `json:"max_failures"`
}

func (p autonomyPolicyBody) hostMode() bool {
	return p.DeclarationVersion == "host-all-in-v3" && fullSHA(p.DeclarationSHA) && !p.invalidHostExpiry && p.Version == 3 && p.Mode == hostAllIn && p.HostID != "" && p.InstanceNonce != "" && p.Generation > 0 && (p.TTLMode == "until_revoked" && p.ExpiresAt == 0 || p.TTLMode == "days" && p.ExpiresAt > 0)
}
func (p *autonomyPolicyBody) UnmarshalJSON(data []byte) error {
	type plain autonomyPolicyBody
	var value plain
	if err := json.Unmarshal(data, &value); err != nil {
		return err
	}
	*p = autonomyPolicyBody(value)
	if p.Version == 3 && p.Mode == hostAllIn && p.TTLMode == "until_revoked" {
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(data, &fields); err != nil {
			return err
		}
		p.invalidHostExpiry = strings.TrimSpace(string(fields["expires_at"])) != "null"
	}
	return nil
}
func (p autonomyPolicyBody) untilRevoked() bool { return p.hostMode() && p.TTLMode == "until_revoked" }
func (p autonomyPolicyBody) MarshalJSON() ([]byte, error) {
	type plain autonomyPolicyBody
	var expiry *float64
	if !p.untilRevoked() {
		expiry = &p.ExpiresAt
	}
	return json.Marshal(struct {
		plain
		Expires *float64 `json:"expires_at"`
	}{plain(p), expiry})
}

// Caller either holds the control write gate, or is initializing an isolated
// agent before workers start. The history is saved before the live revision.
func (a *Agent) writeAutonomyControl(c autonomyControl) error {
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	dir := filepath.Join(filepath.Dir(a.path), "autonomy-controls")
	if err = os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	if err = a.writeConfigBytes(filepath.Join(dir, c.Revision+".json"), b); err != nil {
		return err
	}
	return a.writeConfigBytes(a.autonomyFile("control"), b)
}

type authorityActivation struct {
	State             string    `json:"state"`
	JobID             string    `json:"job_id"`
	PreviewID         string    `json:"preview_id"`
	PreviewSHA        string    `json:"preview_sha256"`
	ExpectedRevision  string    `json:"expected_control_revision"`
	ActivatedRevision string    `json:"activated_revision,omitempty"`
	PolicySHA         string    `json:"policy_sha256,omitempty"`
	Mode              string    `json:"mode"`
	Interval          int       `json:"interval_seconds"`
	Created           time.Time `json:"created_at"`
	InstalledAt       time.Time `json:"installed_at,omitempty"`
	Updated           time.Time `json:"updated_at"`
	Detail            string    `json:"detail"`
}

func (a *Agent) supersedeActivationLocked(revision string) {
	x := a.autonomy.Activation
	if x != nil && x.ExpectedRevision != revision && x.State != "failed" && x.State != "superseded" {
		x.State, x.Detail, x.Updated = "superseded", "管理员已经改变自主控制状态，旧安装回执不会再次开启", time.Now().UTC()
	}
}
func (a *Agent) hostAuthoritySupported() bool {
	var m struct {
		Supported []string `json:"supported_modes"`
	}
	return json.Unmarshal(a.autonomyPolicyView().Management, &m) == nil && slices.Contains(m.Supported, hostAllIn)
}

func (a *Agent) reconcileAuthorityActivationLocked(now time.Time) {
	x := a.autonomy.Activation
	if x == nil || x.State == "failed" || x.State == "superseded" {
		return
	}
	if !a.autonomyGate.TryLock() {
		return
	}
	defer a.autonomyGate.Unlock()
	c, e := a.autonomyControl()
	if e != nil {
		return
	}
	if x.State == "active" {
		if c.Revision != x.ActivatedRevision || !c.Enabled {
			a.supersedeActivationLocked(c.Revision)
			_ = a.saveAutonomyLocked()
		}
		return
	}
	// Reserve the new revision before writing control. Restart can recognize an
	// already applied enable; it may never overwrite a later pause/revoke.
	if x.State == "activating" && x.ActivatedRevision != "" && c.Revision == x.ActivatedRevision && c.Enabled && c.PolicySHA == x.PolicySHA {
		x.State, x.Detail, x.Updated = "active", "整机自主运行已开启", now
		_ = a.saveAutonomyLocked()
		return
	}
	if c.Revision != x.ExpectedRevision || c.Enabled {
		x.State, x.Detail, x.Updated = "superseded", "控制版本已经变化，未从旧授权自动开启", now
		_ = a.saveAutonomyLocked()
		return
	}
	raw, readErr := readLimited(filepath.Join(a.repairSpool(), x.JobID, "request.json"), 2<<20)
	if os.IsNotExist(readErr) {
		raw, readErr = readLimited(filepath.Join(a.repairArchive(), x.JobID, "request.json"), 2<<20)
	}
	var req authorityRequest
	if readErr != nil || json.Unmarshal(raw, &req) != nil {
		if a.repairNeverSubmitted(x.JobID) {
			x.State, x.Detail = "failed", "授权安装请求未提交，未开启"
			_ = a.saveAutonomyLocked()
		}
		return
	}
	if req.Operation != "policy_install" || req.ID != x.JobID || !req.ActivateAfterInstall || req.ControlRevision != x.ExpectedRevision || req.PreviewID != x.PreviewID || req.PreviewSHA != x.PreviewSHA {
		x.State, x.Detail = "failed", "安装意图与作业绑定不一致，未开启"
		_ = a.saveAutonomyLocked()
		return
	}
	_, receipt, err := a.readRepair(x.JobID)
	if err != nil {
		return
	}
	state, _ := receipt["state"].(string)
	if state == "failed" {
		x.State, x.Detail, x.Updated = "failed", "授权安装失败，未开启", now
		_ = a.saveAutonomyLocked()
		return
	}
	if state != "succeeded" {
		if x.State != "installing" {
			x.State, x.Detail, x.Updated = "installing", "等待执行器安装授权", now
			_ = a.saveAutonomyLocked()
		}
		return
	}
	if x.InstalledAt.IsZero() {
		x.InstalledAt = now
		if a.saveAutonomyLocked() != nil {
			return
		}
	}
	p := a.autonomyPolicyView()
	sha, _ := receipt["policy_sha256"].(string)
	if !authorityHash(sha) {
		x.State, x.Detail, x.Updated = "failed", "安装回执缺少可核验的授权摘要，未自动开启", now
		_ = a.saveAutonomyLocked()
		return
	}
	if !p.Available || !p.Policy.hostMode() || sha == "" || sha != p.SHA {
		x.Detail = "授权已安装，等待执行器发布相同版本后开启"
		if now.Sub(x.InstalledAt) > 2*time.Minute {
			x.State, x.Detail, x.Updated = "failed", "安装回执与当前授权持续不一致，未自动开启；请查看当前授权", now
			_ = a.saveAutonomyLocked()
		}
		return
	}
	a.mu.Lock()
	ready := a.chatReadyLocked()
	storage := a.status.StorageOK && !a.status.Replay && !a.config.AI.NoInvestigation && a.sensorRoot != ""
	a.mu.Unlock()
	if ready != nil || !storage || !a.repairAvailable() {
		x.Detail, x.Updated = "授权已安装，等待模型、证据存储与执行器就绪后自动开启", now
		if now.Sub(x.InstalledAt) > 2*time.Minute {
			x.State, x.Detail = "failed", "授权已安装，但模型、证据存储或执行器持续未就绪；没有开启，可就绪后从页面恢复"
		}
		_ = a.saveAutonomyLocked()
		return
	}
	if x.ActivatedRevision == "" {
		x.ActivatedRevision = randomOr(now.String())
	}
	x.State, x.PolicySHA, x.Detail, x.Updated = "activating", p.SHA, "授权已安装，正在持久化开启状态", now
	if a.saveAutonomyLocked() != nil {
		return
	}
	c = autonomyControl{Mode: hostAllIn, HostID: p.Policy.HostID, InstanceNonce: p.Policy.InstanceNonce, Generation: p.Policy.Generation, Enabled: true, Revision: x.ActivatedRevision, PolicySHA: p.SHA, Scopes: []string{}, Interval: x.Interval, Updated: now}
	if err = a.writeAutonomyControl(c); err != nil {
		x.Detail = "开启状态写入未确认，后台继续对账"
		return
	}
	x.State, x.Detail = "active", "整机自主运行已开启；当前及之后发现的资产由后台持续纳入"
	a.autonomy.Status = "已开启，等待动态任务调度"
	_ = a.saveAutonomyLocked()
}

func autonomyEffective(c autonomyControl, p autonomyPolicy) bool {
	if !c.Enabled || !p.Available || c.PolicySHA != p.SHA {
		return false
	}
	if p.Policy.hostMode() {
		return c.Mode == hostAllIn && c.Generation == p.Policy.Generation && c.HostID == p.Policy.HostID && c.InstanceNonce == p.Policy.InstanceNonce
	}
	return c.Mode == "" || c.Mode == "scoped"
}

// Dynamic execution authorization is stronger than the 30-second UI view. The
// root CLI can revoke before its publication becomes visible; the UI reports
// that bounded visibility window rather than claiming instantaneous revocation.
func (a *Agent) liveHostAuthorization(x autonomyCase, now time.Time) (autonomyPolicy, autonomyControl, error) {
	c, e := a.autonomyControl()
	p := a.autonomyPolicyView()
	if e != nil || !c.Enabled || c.Mode != hostAllIn || !p.Available || !p.Policy.hostMode() || c.Revision != x.ControlRevision || c.PolicySHA != x.PolicySHA || p.SHA != x.PolicySHA || p.Policy.Generation != x.Generation || c.Generation != p.Policy.Generation || c.HostID != p.Policy.HostID || c.InstanceNonce != p.Policy.InstanceNonce {
		return p, c, errors.New("整机授权已停止、变化或不能确认")
	}
	age := float64(now.UnixNano())/1e9 - p.PublishedAt
	if p.PublishedAt <= 0 || age < -2 || age > 10 {
		return p, c, errors.New("执行器授权发布超过10秒，暂不启动自主动作")
	}
	return p, c, nil
}

type autonomyReservation struct {
	CaseID     string    `json:"case_id"`
	At         time.Time `json:"at"`
	Failed     bool      `json:"failed"`
	Outcome    string    `json:"outcome,omitempty"`
	OutcomeKey string    `json:"outcome_key,omitempty"`
	CheckedAt  time.Time `json:"checked_at,omitempty"`
}

func (a *Agent) reserveAutonomyCaseLocked(x *autonomyCase, p autonomyPolicy, now time.Time) error {
	if !x.ReservedAt.IsZero() {
		return nil
	}
	if a.reconcileAutonomyBudgetLocked(now) {
		if err := a.saveAutonomyLocked(); err != nil {
			return err
		}
	}
	retained := []autonomyReservation{}
	for _, r := range a.autonomy.Reservations {
		if now.Sub(r.At) >= 24*time.Hour {
			continue
		}
		retained = append(retained, r)
	}
	a.autonomy.Reservations = retained
	if budget := a.autonomyExecutionBudgetLocked(p, now); !budget.Allowed {
		return errors.New(budget.Detail)
	}
	x.ReservedAt = now
	a.autonomy.Reservations = append(a.autonomy.Reservations, autonomyReservation{CaseID: x.ID, At: now})
	return a.saveAutonomyLocked()
}

func validAutonomyRepairPlanShape(plan RepairPlan, c autonomyControl, p autonomyPolicy) bool {
	if c.Mode != hostAllIn && !p.Policy.hostMode() {
		return plan.PackageAction == nil && validRepairPlanShape(plan)
	}
	// A draft can be displayed to an owner without being eligible to run.
	return c.Mode == hostAllIn && p.Policy.hostMode() && plan.PackageAction != nil && validHostRepairDraftShape(plan)
}
func validHostRepairDraftShape(plan RepairPlan) bool {
	if plan.Title == "" || plan.RollbackBoundary == "" || len(plan.Commands) > 0 || len(plan.Verify) > 0 || plan.RestoreBackupID != "" {
		return false
	}
	if v := plan.PackageAction; v != nil {
		if v.Operation != "upgrade" || !slices.Contains([]string{"auto", "apt", "dnf"}, v.Manager) || len(v.Packages) < 1 || len(v.Packages) > packagerules.MaxPackages() || len(plan.Changes) > 0 || plan.ContainerAction != nil || len(plan.RestartUnits) > 0 || plan.Workspace != "" || len(plan.BackupPaths) != 0 {
			return false
		}
		for _, pkg := range v.Packages {
			if pkg.Name == "" || pkg.InstalledVersion == "" || strings.ContainsAny(pkg.Name, " /\\\n\r\t") {
				return false
			}
		}
		return true
	}
	if plan.ContainerAction != nil {
		return plan.ContainerAction.Operation == "stop" && len(plan.Changes) == 0 && validRepairPlanShape(plan)
	}
	if len(plan.Changes) == 0 && len(plan.RestartUnits) == 0 || len(plan.Changes) > 32 || len(plan.RestartUnits) > 16 {
		return false
	}
	for _, unit := range plan.RestartUnits {
		if !unitName.MatchString(unit) || protectedUnit(unit) {
			return false
		}
	}
	for _, change := range plan.Changes {
		if !strings.HasPrefix(change.Path, "/") || !fullSHA(change.Before) || (change.Content == nil && len(change.Edits) == 0) {
			return false
		}
	}
	return true
}

func autonomyRepairEvidence(plan RepairPlan, checks []ChatCheck, host bool) bool {
	if host {
		for _, unit := range plan.RestartUnits {
			found := false
			for _, check := range checks {
				f := check.ExecutionFacts
				if check.Tool == "service" && f != nil && f.Unit == unit && f.Exists != nil && *f.Exists && f.Running != nil {
					found = true
				}
			}
			if !found {
				return false
			}
		}
		if len(plan.Changes) == 0 && len(plan.RestartUnits) > 0 && plan.PackageAction == nil && plan.ContainerAction == nil {
			return true
		}
	}
	if host && plan.PackageAction != nil {
		for _, pkg := range plan.PackageAction.Packages {
			found := false
			for _, check := range checks {
				if check.Tool == "package" && check.ExecutionFacts != nil {
					known := check.ExecutionFacts.Packages
					if len(known) == 1 && known[0].Name == pkg.Name && known[0].InstalledVersion == pkg.InstalledVersion {
						found = true
					}
				}
			}
			if !found {
				return false
			}
		}
		return true
	}
	return autonomyTargetEvidence(plan, checks)
}

func (a *Agent) autonomyPolicyCapabilities(p autonomyPolicy) autonomyPolicy {
	var m map[string]any
	if json.Unmarshal(p.Management, &m) != nil {
		return p
	}
	m["revocation_visibility_seconds"] = 10
	m["revocation_detail"] = "控制台暂停会先持久化停止新动作；直接在root命令行撤销至Agent获知，存在最多10秒的授权发布可见窗口。已开始的有限步骤会收尾。"
	if raw, ok := m["capabilities"].([]any); ok {
		for _, item := range raw {
			cap, ok := item.(map[string]any)
			if !ok {
				continue
			}
			id, _ := cap["id"].(string)
			if id == "file_repair" || autonomyNeedsOwner(id) {
				cap["executor"], cap["available"], cap["requires_owner"], cap["reason"] = "none", false, true, "整机自主模式不执行此操作，须由管理员逐次决定"
				continue
			}
			switch id {
			case "block":
				cap["executor"] = "go_agent"
				a.mu.Lock()
				online := a.status.Network == "active"
				a.mu.Unlock()
				if !online {
					cap["available"], cap["reason"] = false, "主机网络执行器未就绪"
				}
			case "package_upgrade":
				cap["executor"] = "root_helper"
				if cap["available"] == true && packageExecutorManager(p) == "" {
					cap["available"], cap["reason"] = false, "包维护规则版本未对齐，暂不提交升级"
				}
			default:
				cap["executor"], cap["available"] = "none", false
				if cap["reason"] == nil {
					cap["reason"] = "尚未接入自主执行器"
				}
			}
		}
	}
	p.Management, _ = json.Marshal(m)
	return p
}

func (a *Agent) hostCapabilityAvailable(p autonomyPolicy, id string) bool {
	p = a.autonomyPolicyCapabilities(p)
	var m struct {
		Capabilities []struct {
			ID        string `json:"id"`
			Available bool   `json:"available"`
		} `json:"capabilities"`
	}
	if json.Unmarshal(p.Management, &m) != nil {
		return false
	}
	for _, item := range m.Capabilities {
		if item.ID == id {
			return item.Available
		}
	}
	return false
}

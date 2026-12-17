package hostagent

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

type RepairCommand struct {
	Argv         []string `json:"argv"`
	CWD          string   `json:"cwd"`
	Timeout      int      `json:"timeout_seconds"`
	Purpose      string   `json:"purpose"`
	ExpectStdout *string  `json:"expect_stdout,omitempty"`
	RunAs        string   `json:"run_as,omitempty"`
}
type RepairContainerAction struct {
	Operation    string `json:"operation"`
	ID           string `json:"id"`
	RestoreJobID string `json:"restore_job_id,omitempty"`
}
type RepairPackage struct {
	Name             string `json:"name"`
	InstalledVersion string `json:"installed_version"`
	TargetVersion    string `json:"target_version,omitempty"`
}
type RepairPackageAction struct {
	Operation string          `json:"operation"`
	Manager   string          `json:"manager"`
	Packages  []RepairPackage `json:"packages"`
}
type RepairChange struct {
	Path    string       `json:"path"`
	Before  string       `json:"before_sha256"`
	Content *string      `json:"content,omitempty"`
	Edits   []RepairEdit `json:"edits,omitempty"`
}
type RepairEdit struct {
	Old string `json:"old"`
	New string `json:"new"`
}
type RepairPlan struct {
	PackageAction    *RepairPackageAction   `json:"package_action,omitempty"`
	ContainerAction  *RepairContainerAction `json:"container_action,omitempty"`
	ConversationID   string                 `json:"conversation_id,omitempty"`
	SuggestionID     string                 `json:"suggestion_id,omitempty"`
	RestoreBackupID  string                 `json:"restore_backup_id,omitempty"`
	Title            string                 `json:"title"`
	Workspace        string                 `json:"workspace"`
	BackupPaths      []string               `json:"backup_paths"`
	Changes          []RepairChange         `json:"changes"`
	Commands         []RepairCommand        `json:"commands"`
	RestartUnits     []string               `json:"restart_units"`
	Verify           []RepairCommand        `json:"verify"`
	RollbackBoundary string                 `json:"rollback_boundary"`
}
type repairRequest struct {
	PackageRulesSHA     string    `json:"package_rules_sha256,omitempty"`
	Mode                string    `json:"mode,omitempty"`
	HostID              string    `json:"host_id,omitempty"`
	AuthorityGeneration uint64    `json:"authority_generation,omitempty"`
	PolicySHA           string    `json:"policy_sha256,omitempty"`
	ControlRevision     string    `json:"control_revision,omitempty"`
	ScopeID             string    `json:"scope_id,omitempty"`
	CaseKey             string    `json:"case_key,omitempty"`
	EvidenceSHA         string    `json:"evidence_sha256,omitempty"`
	EvidenceAt          int64     `json:"evidence_at,omitempty"`
	ID                  string    `json:"id"`
	Created             time.Time `json:"created"`
	Operation           string    `json:"operation"`
	PlanJSON            string    `json:"plan_json"`
	PlanSHA             string    `json:"plan_sha256"`
	InventoryHash       string    `json:"inventory_hash,omitempty"`
	ConfirmedSHA        string    `json:"confirmed_sha256,omitempty"`
	ApprovedUntil       int64     `json:"approved_until,omitempty"`
	PreviewID           string    `json:"preview_id,omitempty"`
}

func (a *Agent) repairStatusDir() string {
	if a.repairControlRoot != "" {
		return a.repairControlRoot
	}
	if a.sensorRoot != "" && a.sensorRoot != "/" {
		return filepath.Join(a.sensorRoot, "var/lib/donghuang-repair-control")
	}
	return "/var/lib/donghuang-repair-control"
}
func (a *Agent) repairSpool() string { return filepath.Join(filepath.Dir(a.path), "repair-jobs") }

// Only absence of the runtime directory permits the legacy reader. A broken,
// stale or inaccessible runtime publication must never revive old authority.
func (a *Agent) repairViewPath(name string) string {
	if a.repairControlRoot != "" {
		return filepath.Join(a.repairControlRoot, name)
	}
	dir := "/run/donghuang-repair-control"
	if a.sensorRoot != "" && a.sensorRoot != "/" {
		dir = filepath.Join(a.sensorRoot, "run/donghuang-repair-control")
	}
	if _, err := os.Lstat(dir); os.IsNotExist(err) {
		return filepath.Join(a.repairStatusDir(), name)
	}
	return filepath.Join(dir, name)
}

func readRepairView(path string, limit int64) ([]byte, error) {
	for _, p := range []string{filepath.Dir(path), path} {
		info, err := os.Lstat(p)
		if err != nil {
			return nil, err
		}
		if info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0022 != 0 {
			return nil, errors.New("修复执行器发布路径不安全")
		}
	}
	f, err := openStateDeltaFile(path, os.O_RDONLY)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err == nil && int64(len(b)) > limit {
		err = errors.New("修复执行器视图超过读取上限")
	}
	return b, err
}
func (a *Agent) repairAvailable() bool {
	path := a.repairViewPath("ready")
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || time.Since(info.ModTime()) >= 20*time.Second {
		return false
	}
	b, err := readRepairView(path, 4096)
	var ready struct {
		Spool string `json:"spool"`
	}
	return err == nil && json.Unmarshal(b, &ready) == nil && filepath.Clean(ready.Spool) == filepath.Clean(a.repairSpool())
}
func (a *Agent) writeRepair(request repairRequest) error {
	return a.writeRepairEnvelope(request.ID, request)
}
func (a *Agent) writeRepairEnvelope(id string, request any) error {
	a.repairWriteMu.Lock()
	defer a.repairWriteMu.Unlock()
	dir := a.repairSpool()
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	if len(entries) >= 200 {
		if err := a.archiveRepairJobs(); err != nil {
			return err
		}
	}
	job := filepath.Join(dir, id)
	if err := os.Mkdir(job, 0700); err != nil {
		return err
	}
	b, err := json.Marshal(request)
	if err != nil {
		return err
	}
	return a.writeConfigBytes(filepath.Join(job, "request.json"), b)
}
func (a *Agent) readRepair(id string) (repairRequest, map[string]any, error) {
	var request repairRequest
	if !repairID(id) {
		return request, nil, errors.New("修复作业 ID 无效")
	}
	b, err := readLimited(filepath.Join(a.repairSpool(), id, "request.json"), 2<<20)
	if os.IsNotExist(err) {
		b, err = readLimited(filepath.Join(a.repairArchive(), id, "request.json"), 2<<20)
	}
	if err != nil || json.Unmarshal(b, &request) != nil || request.ID != id {
		return request, nil, errors.New("修复作业不存在或格式无效")
	}
	result := map[string]any{"state": "queued"}
	if b, err := readLimited(filepath.Join(a.repairStatusDir(), "jobs", id, "receipt.json"), 1<<20); err == nil {
		if json.Unmarshal(b, &result) != nil {
			return request, nil, errors.New("修复回执无效")
		}
	} else if !os.IsNotExist(err) {
		result = map[string]any{"state": "receipt_unreadable", "error": "无法读取执行器回执，不能确认执行状态；请检查回执权限和存储"}
	} else if !a.repairAvailable() {
		result = map[string]any{"state": "executor_unavailable", "error": "执行器当前不在线，尚未收到此作业的执行回执"}
	} else if time.Since(request.Created) > time.Minute {
		result = map[string]any{"state": "delayed", "error": "作业尚未被执行器接收，可能正在等待其他修复结束；尚不能认定已执行"}
	}
	return request, result, nil
}
func repairID(id string) bool {
	b, err := hex.DecodeString(id)
	return err == nil && len(b) == 16 && strings.ToLower(id) == id
}
func revealRepair(in *RepairPlan, z *aliaser) *RepairPlan {
	b, _ := json.Marshal(in)
	var out RepairPlan
	_ = json.Unmarshal(b, &out)
	out.Title, out.Workspace, out.RollbackBoundary = z.reveal(out.Title), z.reveal(out.Workspace), z.reveal(out.RollbackBoundary)
	for i := range out.BackupPaths {
		out.BackupPaths[i] = z.reveal(out.BackupPaths[i])
	}
	for i := range out.RestartUnits {
		out.RestartUnits[i] = z.reveal(out.RestartUnits[i])
	}
	if out.PackageAction != nil {
		for i := range out.PackageAction.Packages {
			p := &out.PackageAction.Packages[i]
			p.Name, p.InstalledVersion, p.TargetVersion = z.reveal(p.Name), z.reveal(p.InstalledVersion), z.reveal(p.TargetVersion)
		}
	}
	for i := range out.Changes {
		out.Changes[i].Path = z.reveal(out.Changes[i].Path)
		if out.Changes[i].Content != nil {
			value := z.reveal(*out.Changes[i].Content)
			out.Changes[i].Content = &value
		}
		for j := range out.Changes[i].Edits {
			out.Changes[i].Edits[j].Old = z.reveal(out.Changes[i].Edits[j].Old)
			out.Changes[i].Edits[j].New = z.reveal(out.Changes[i].Edits[j].New)
		}
	}
	for _, commands := range [][]RepairCommand{out.Commands, out.Verify} {
		for i := range commands {
			commands[i].CWD = z.reveal(commands[i].CWD)
			commands[i].Purpose = z.reveal(commands[i].Purpose)
			commands[i].RunAs = z.reveal(commands[i].RunAs)
			if commands[i].ExpectStdout != nil {
				value := z.reveal(*commands[i].ExpectStdout)
				commands[i].ExpectStdout = &value
			}
			for j := range commands[i].Argv {
				commands[i].Argv[j] = z.reveal(commands[i].Argv[j])
			}
		}
	}
	return &out
}
func repairRecoveryConflicted(result map[string]any) bool {
	if result["recovery_partial"] == true {
		return true
	}
	if rows, ok := result["recovery_files"].([]any); ok {
		for _, raw := range rows {
			if row, ok := raw.(map[string]any); ok && row["state"] == "not_restored" {
				return true
			}
		}
	}
	return false
}

func (a *Agent) repairView(id string) (map[string]any, error) {
	r, result, err := a.readRepair(id)
	if err != nil {
		return nil, err
	}
	var plan RepairPlan
	if json.Unmarshal([]byte(r.PlanJSON), &plan) != nil {
		return nil, errors.New("计划格式无效")
	}
	eligible := repairIsExecution(r.Operation) && result["backup_verified"] == true && result["automatically_restored"] != true && !repairRecoveryConflicted(result) && (result["state"] == "succeeded" || result["state"] == "failed") && fileRecoveryEligible(plan)
	postimages, ok := result["files_written_sha256"].(map[string]any)
	eligible = eligible && ok && len(postimages) > 0
	if r.Mode == hostAllIn {
		digest, _ := result["bound_plan_sha256"].(string)
		eligible = eligible && fullSHA(digest) && result["recovery_workspace"] == "/"
	}
	if _, err := os.Stat(filepath.Join(a.repairStatusDir(), "jobs", id, "files-restored.json")); err == nil {
		eligible = false
	}
	containerRecovery := repairIsExecution(r.Operation) && result["state"] == "succeeded" && result["container_restore_available"] == true
	containerRecovery = containerRecovery || repairIsExecution(r.Operation) && result["state"] == "failed" && result["container_recovery_check_available"] == true
	if b, err := readLimited(filepath.Join(a.repairStatusDir(), "jobs", id, "restored"), 4096); err == nil {
		var marker struct {
			JobID string `json:"job_id"`
		}
		if json.Unmarshal(b, &marker) == nil && repairID(marker.JobID) {
			_, current, e := a.readRepair(marker.JobID)
			if e != nil || current["state"] != "failed" {
				containerRecovery = false
			}
		}
	}
	return map[string]any{"id": r.ID, "created": r.Created, "operation": r.Operation, "plan": plan, "plan_sha256": r.PlanSHA, "receipt": result, "outcome": repairChangeResult(result), "maintenance_hint": packageHistoryGuidance(plan, result), "file_recovery_available": eligible, "container_recovery_available": containerRecovery}, nil
}

func (a *Agent) repairFeedback(z *aliaser) []map[string]any {
	entries, _ := os.ReadDir(a.repairSpool())
	requests := []repairRequest{}
	for _, e := range entries {
		if !e.IsDir() || !repairID(e.Name()) {
			continue
		}
		r, _, err := a.readRepair(e.Name())
		if err == nil && r.Operation != "container_state" && !strings.HasPrefix(r.Operation, "policy_") {
			requests = append(requests, r)
		}
	}
	sort.Slice(requests, func(i, j int) bool { return requests[i].Created.After(requests[j].Created) })
	out := []map[string]any{}
	for _, r := range requests[:min(len(requests), 5)] {
		_, result, err := a.readRepair(r.ID)
		if err != nil {
			continue
		}
		item := map[string]any{"job_id": r.ID, "operation": r.Operation, "state": result["state"], "verified": result["verified"], "backup_verified": result["backup_verified"], "available_bytes": result["available_bytes"], "required_free_bytes": result["required_free_bytes"], "run_uid": result["run_uid"]}
		if problem, ok := result["error"].(string); ok {
			item["error"] = z.text(maskSecrets(clipRunes(problem, 500)))
		}
		out = append(out, item)
	}
	return out
}

func (a *Agent) serveRepair(w http.ResponseWriter, r *http.Request, route string) bool {
	if route != "repairs" && !strings.HasPrefix(route, "repairs/") {
		return false
	}
	if r.Method == "GET" {
		if route == "repairs/capability" {
			writeAPI(w, map[string]any{"available": a.repairAvailable(), "permission": repairPermissionText})
			return true
		}
		if route == "repairs" {
			entries, _ := os.ReadDir(a.repairSpool())
			items := []map[string]any{}
			for _, e := range entries {
				if !e.IsDir() || !repairID(e.Name()) {
					continue
				}
				v, err := a.repairView(e.Name())
				if err == nil && v["operation"] != "container_state" {
					v["plan"] = nil
					items = append(items, v)
				}
			}
			sort.Slice(items, func(i, j int) bool { return items[i]["created"].(time.Time).After(items[j]["created"].(time.Time)) })
			writeAPI(w, map[string]any{"items": items, "available": a.repairAvailable(), "permission": repairPermissionText})
			return true
		}
		v, err := a.repairView(strings.TrimPrefix(route, "repairs/"))
		if err != nil {
			apiError(w, err)
		} else {
			writeAPI(w, v)
		}
		return true
	}
	if r.Method != "POST" {
		http.NotFound(w, r)
		return true
	}
	a.mu.Lock()
	allowed := a.status.StorageOK && !a.status.Replay
	a.mu.Unlock()
	if !allowed || !a.repairAvailable() {
		apiError(w, errors.New("修复执行器尚未安装或证据存储不可用；不能执行计划"))
		return true
	}
	if strings.HasSuffix(route, "/recovery-plan") {
		id := strings.TrimSuffix(strings.TrimPrefix(route, "repairs/"), "/recovery-plan")
		previous, receipt, err := a.readRepair(id)
		if err != nil {
			apiError(w, err)
			return true
		}
		var plan RepairPlan
		_ = json.Unmarshal([]byte(previous.PlanJSON), &plan)
		if repairIsExecution(previous.Operation) && (receipt["container_restore_available"] == true && receipt["state"] == "succeeded" || receipt["container_recovery_check_available"] == true && receipt["state"] == "failed") && plan.ContainerAction != nil && plan.ContainerAction.Operation == "stop" {
			plan.Title = "恢复容器运行：" + plan.Title
			plan.ConversationID, plan.SuggestionID = "", ""
			plan.ContainerAction = &RepairContainerAction{Operation: "restore", ID: plan.ContainerAction.ID, RestoreJobID: id}
			plan.RollbackBoundary = "重新启动同一容器；只有原停止后的状态和镜像仍未变化时才能执行。不恢复内存、连接或丢失的数据。"
			writeAPI(w, plan)
			return true
		}
		backup, _ := receipt["backup_id"].(string)
		if repairRecoveryConflicted(receipt) {
			apiError(w, errors.New("部分文件已有后续修改或无法恢复，请先核对逐文件恢复回执，再为剩余目标生成新的修复计划"))
			return true
		}
		if !repairIsExecution(previous.Operation) || !repairID(backup) || receipt["backup_verified"] != true || receipt["automatically_restored"] == true {
			apiError(w, errors.New("此作业尚无通过校验的备份"))
			return true
		}
		if !fileRecoveryEligible(plan) || receipt["state"] != "succeeded" && receipt["state"] != "failed" {
			apiError(w, errors.New("本计划含命令、软件升级或尚未结束；文件备份不能还原完整状态，不提供通用撤销"))
			return true
		}
		plan.Title = "恢复文件备份：" + plan.Title
		plan.ConversationID, plan.SuggestionID = "", ""
		plan.RestoreBackupID = backup
		plan.Changes = nil
		plan.Commands = nil
		if previous.Operation == "autonomous" {
			b, _ := json.Marshal(receipt["recovery_verify"])
			var checks []RepairCommand
			hostRecovery := previous.Mode == hostAllIn && receipt["recovery_workspace"] == "/" && fullSHA(fieldString(receipt, "bound_plan_sha256"))
			if json.Unmarshal(b, &checks) != nil || len(checks) == 0 && !hostRecovery {
				apiError(w, errors.New("缺少恢复后的业务检查，不生成无法验证的恢复按钮"))
				return true
			}
			plan.Verify = checks
			if hostRecovery {
				plan.Workspace = "/"
			}
		}
		plan.RollbackBoundary = "仅恢复本次修改且指纹仍匹配的文件，已恢复的文件跳过；恢复前再次备份。若原计划包含服务重启，将按原服务清单重新启动。不能恢复旧进程内存、连接或软件包/数据库/外部命令的副作用。"
		writeAPI(w, plan)
		return true
	}
	if route == "repairs/preview" {
		var plan RepairPlan
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2<<20))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&plan); err != nil {
			apiError(w, errors.New("修复计划 JSON 无效或超过 2 MiB"))
			return true
		}
		plan = normalizeRepairPlan(plan)
		if !a.validRepairPreviewShape(plan) {
			apiError(w, errors.New("计划必须包含目标、备份、恢复边界和验证步骤"))
			return true
		}
		since, err := a.repairOrigin(plan)
		if err != nil {
			apiError(w, err)
			return true
		}
		if err = a.repairAlreadySubmitted(plan, since); err != nil {
			apiError(w, err)
			return true
		}
		b, _ := json.Marshal(plan)
		sum := sha256.Sum256(b)
		id, err := randomID()
		if err != nil {
			apiError(w, err)
			return true
		}
		req := repairRequest{ID: id, Created: time.Now().UTC(), Operation: "inspect", PlanJSON: string(b), PlanSHA: hex.EncodeToString(sum[:])}
		if err := a.writeRepair(req); err != nil {
			apiError(w, err)
			return true
		}
		w.WriteHeader(http.StatusAccepted)
		v, _ := a.repairView(id)
		writeAPI(w, v)
		return true
	}
	if strings.HasSuffix(route, "/execute") {
		id := strings.TrimSuffix(strings.TrimPrefix(route, "repairs/"), "/execute")
		previous, preview, err := a.readRepair(id)
		if err != nil {
			apiError(w, err)
			return true
		}
		var confirmation struct {
			Confirmed bool   `json:"confirmed"`
			Hash      string `json:"plan_sha256"`
			External  bool   `json:"acknowledge_external_effects"`
		}
		if err := decodeBody(w, r, &confirmation); err != nil {
			apiError(w, err)
			return true
		}
		if !confirmation.Confirmed || !confirmation.External || confirmation.Hash != previous.PlanSHA || time.Since(previous.Created) > 15*time.Minute || previous.Operation != "inspect" || preview["state"] != "previewed" || preview["allowed"] != true {
			apiError(w, errors.New("需要有效预览、完整计划校验和及管理员对外部副作用的明确确认"))
			return true
		}
		var plan RepairPlan
		if err := json.Unmarshal([]byte(previous.PlanJSON), &plan); err != nil {
			apiError(w, err)
			return true
		}
		since, err := a.repairOrigin(plan)
		if err != nil {
			apiError(w, err)
			return true
		}
		// Serialize duplicate checks and enqueueing, not the asynchronous helper.
		a.processMu.Lock()
		defer a.processMu.Unlock()
		if err := a.repairAlreadySubmitted(plan, since); err != nil {
			apiError(w, err)
			return true
		}
		// A preview grants exactly one execution. A persistent claim survives
		// concurrent clicks and agent restarts; failures require a new preview.
		claim := filepath.Join(a.repairSpool(), id, "executed")
		f, err := os.OpenFile(claim, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			apiError(w, errors.New("此计划已提交执行，请查看原作业"))
			return true
		}
		f.Close()
		job, err := randomID()
		if err != nil {
			apiError(w, err)
			return true
		}
		inventoryHash, _ := preview["inventory_hash"].(string)
		req := repairRequest{ID: job, Created: time.Now().UTC(), Operation: "execute", PlanJSON: previous.PlanJSON, PlanSHA: previous.PlanSHA, ConfirmedSHA: previous.PlanSHA, InventoryHash: inventoryHash, ApprovedUntil: time.Now().Add(10 * time.Minute).Unix(), PreviewID: id}
		if err := a.writeRepair(req); err != nil {
			apiError(w, err)
			return true
		}
		w.WriteHeader(http.StatusAccepted)
		v, _ := a.repairView(job)
		writeAPI(w, v)
		return true
	}
	http.NotFound(w, r)
	return true
}

const repairPermissionText = "手动修复需确认；自主修复须在已开启的 root 预授权范围内"

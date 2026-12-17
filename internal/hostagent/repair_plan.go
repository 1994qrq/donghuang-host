package hostagent

import (
	"encoding/json"
	"slices"
	"strings"
)

// A host file recovery may have no business command: root validates the known
// original content checker and postimages. Only an existing root receipt can
// grant this exception, never fields in a newly model-authored plan.
func (a *Agent) validRepairPreviewShape(p RepairPlan) bool {
	if validRepairPlanShape(p) {
		return true
	}
	if p.Title == "" || p.RollbackBoundary == "" || !repairID(p.RestoreBackupID) || p.Workspace != "/" || len(p.Changes) != 0 || len(p.Commands) != 0 || p.PackageAction != nil || p.ContainerAction != nil {
		return false
	}
	r, receipt, e := a.readRepair(p.RestoreBackupID)
	if e != nil || r.Mode != hostAllIn || receipt["backup_id"] != p.RestoreBackupID || receipt["backup_verified"] != true || receipt["recovery_workspace"] != "/" || !fullSHA(fieldString(receipt, "bound_plan_sha256")) {
		return false
	}
	if receipt["state"] != "succeeded" && receipt["state"] != "failed" || repairRecoveryConflicted(receipt) || receipt["automatically_restored"] == true {
		return false
	}
	var original RepairPlan
	if json.Unmarshal([]byte(r.PlanJSON), &original) != nil || !fileRecoveryEligible(original) || !slices.Equal(original.RestartUnits, p.RestartUnits) {
		return false
	}
	b, _ := json.Marshal(receipt["recovery_verify"])
	var checks []RepairCommand
	if json.Unmarshal(b, &checks) != nil {
		return false
	}
	return autonomyDigest(checks) == autonomyDigest(p.Verify)
}

func repairIsExecution(operation string) bool {
	return operation == "execute" || operation == "autonomous"
}

func validRepairPlanShape(p RepairPlan) bool {
	if p.PackageAction != nil {
		return false
	} // typed packages require verified host authorization, never a model-supplied mode
	if p.Title == "" || p.RollbackBoundary == "" {
		return false
	}
	if p.ContainerAction != nil {
		return (p.ContainerAction.Operation == "stop" || p.ContainerAction.Operation == "restore") && fullSHA(p.ContainerAction.ID)
	}
	return p.Workspace != "" && len(p.Verify) > 0
}

// Convert only the exact legacy local Docker stop idiom. The normalized plan
// is returned to the UI and hashed before confirmation, never after approval.
func normalizeRepairPlan(p RepairPlan) RepairPlan {
	if p.ContainerAction != nil || len(p.Commands) != 1 || len(p.Changes) != 0 || len(p.BackupPaths) != 0 || len(p.RestartUnits) != 0 || p.RestoreBackupID != "" {
		return p
	}
	argv := p.Commands[0].Argv
	if len(argv) != 3 || argv[0] != "/usr/bin/docker" || argv[1] != "stop" || !fullSHA(argv[2]) {
		return p
	}
	for _, v := range p.Verify {
		if len(v.Argv) < 3 || v.Argv[0] != "/usr/bin/docker" || v.Argv[1] != "inspect" || v.Argv[len(v.Argv)-1] != argv[2] {
			return p
		}
		for _, flag := range v.Argv[2 : len(v.Argv)-1] {
			if flag != "-f" && flag != "--format" && flag != "{{.State.Running}}" && flag != "--format={{.State.Running}}" {
				return p
			}
		}
	}
	p.ContainerAction = &RepairContainerAction{Operation: "stop", ID: argv[2]}
	p.Workspace = "/var/lib/docker"
	p.Commands, p.Verify = nil, nil
	p.RollbackBoundary = "记录本地容器身份、镜像及运行状态后停止；确认 Running=false 并复查。只能在同一容器状态未变化时恢复运行，不恢复内存或连接，不表示漏洞已永久修复。"
	return p
}

func fullSHA(s string) bool {
	if len(s) != 64 {
		return false
	}
	return strings.Trim(s, "0123456789abcdef") == ""
}

package hostagent

import (
	"encoding/json"
	"slices"
	"strings"
	"time"

	packagerules "donghuang/deploy/linux"
)

func packageAdmissionIssue(action *RepairPackageAction) string {
	if len(action.Packages) < 1 || len(action.Packages) > packagerules.MaxPackages() {
		return "一个升级计划须指定 1～" + itoa(packagerules.MaxPackages()) + " 个包；不会截断或拆分计划"
	}
	seen := map[string]bool{}
	for _, item := range action.Packages {
		if reason := packagerules.NameIssue(item.Name); reason != "" {
			return reason
		}
		if seen[item.Name] {
			return "计划重复指定软件包：" + item.Name
		}
		seen[item.Name] = true
		if !packagerules.ValidVersion(item.InstalledVersion) || item.TargetVersion != "" && !packagerules.ValidVersion(item.TargetVersion) {
			return "包版本格式无效：" + item.Name
		}
	}
	return ""
}

func packageExecutorManager(policy autonomyPolicy) string {
	var published struct {
		Capabilities []struct {
			ID        string `json:"id"`
			Available bool   `json:"available"`
			Manager   string `json:"manager"`
			Rules     string `json:"package_rules_sha256"`
		} `json:"capabilities"`
	}
	if json.Unmarshal(policy.Management, &published) == nil {
		for _, cap := range published.Capabilities {
			if cap.ID == "package_upgrade" && cap.Available && cap.Rules == packagerules.Digest() && (cap.Manager == "apt" || cap.Manager == "dnf") {
				return cap.Manager
			}
		}
	}
	return ""
}

func packagePlanKey(manager string, action *RepairPackageAction) string {
	rows := make([]string, 0, len(action.Packages))
	for _, item := range action.Packages {
		before, after := item.InstalledVersion, item.TargetVersion
		if manager == "dnf" {
			before = strings.TrimPrefix(before, "0:")
			after = strings.TrimPrefix(after, "0:")
		}
		rows = append(rows, item.Name+"\x00"+before+"\x00"+after)
	}
	slices.Sort(rows)
	return autonomyDigest([]any{packagerules.Digest(), manager, rows})
}

func knownNoWrite(receipt map[string]any) bool {
	return receipt["state"] == "failed" && receipt["result_known"] == true && receipt["mutation_started"] == false && receipt["effect"] == "not_started"
}

func packageHistoryGuidance(plan RepairPlan, receipt map[string]any) string {
	if plan.PackageAction == nil || !knownNoWrite(receipt) {
		return ""
	}
	if receipt["phase"] == "preflight" && receipt["error"] == "包名重复/无效或属于管理核心包" {
		return packageAdmissionIssue(plan.PackageAction)
	}
	return ""
}

type packageHold struct {
	Key     string    `json:"key"`
	Manager string    `json:"manager"`
	Rules   string    `json:"rules_sha256"`
	JobID   string    `json:"job_id"`
	Code    string    `json:"code"`
	Detail  string    `json:"detail"`
	Until   time.Time `json:"until"`
}

func packagePreflightHold(x *autonomyCase, receipt map[string]any, now time.Time) bool {
	if x.PackageKey == "" || !knownNoWrite(receipt) || receipt["package_rules_sha256"] != packagerules.Digest() {
		return false
	}
	code := fieldString(receipt, "preflight_code")
	switch code {
	case "dnf_source_identity", "package_version_changed", "package_version_format", "package_policy_changed", "package_protected", "package_name", "package_duplicate", "package_count", "package_no_candidate", "package_transaction_scope":
		x.PackageHold = &packageHold{Key: x.PackageKey, Manager: x.PackageManager, Rules: packagerules.Digest(), JobID: x.JobID, Code: code, Detail: clipRunes(x.Detail, 350), Until: now.Add(packagerules.Cooldown())}
		return true
	}
	return false
}

func previousPackageHold(cases []autonomyCase, x *autonomyCase, now time.Time) *packageHold {
	for index := range cases {
		prior := &cases[index]
		hold := prior.PackageHold
		if hold == nil || hold.JobID == "" || hold.Rules != packagerules.Digest() || hold.Manager != x.PackageManager || prior.ControlRevision != x.ControlRevision || prior.PolicySHA != x.PolicySHA || prior.Generation != x.Generation || !hold.Until.After(now) {
			continue
		}
		if hold.Key == x.PackageKey || hold.Code == "dnf_source_identity" && x.PackageManager == "dnf" {
			return hold
		}
	}
	return nil
}

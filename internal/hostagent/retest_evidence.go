package hostagent

import (
	"donghuang/internal/vuln"
	"fmt"
	"os"
	"slices"
	"sort"
	"strings"
	"time"
)

type RetestSubject struct {
	Key          string   `json:"key"`
	Component    string   `json:"component"`
	Ecosystem    string   `json:"ecosystem"`
	Path         string   `json:"path"`
	HadRuntime   bool     `json:"had_runtime"`
	ScopeUnknown bool     `json:"scope_unknown,omitempty"`
	TargetKeys   []string `json:"target_keys,omitempty"`
}
type RetestMember struct {
	Key       string `json:"key"`
	Component string `json:"component"`
	Outcome   string `json:"outcome"`
	Detail    string `json:"detail"`
}
type RetestOriginal struct {
	Outcome  string    `json:"outcome"`
	Detail   string    `json:"detail"`
	Finished time.Time `json:"finished"`
}
type retestVerdict struct {
	Outcome, Detail, ReasonCode string
	Members                     []RetestMember
	ProofIDs                    []string
	Proofs                      []vuln.Coverage
	Sources                     []vuln.Source
}

func (a *Agent) migrateRetests(original []byte) {
	changed := false
	diskPolicy := false
	scopePolicy := false
	for i := range a.retests {
		r := &a.retests[i]
		diskOnly := false
		legacyScope := r.ProofVersion > 0 && r.ProofVersion < 3 && (r.Outcome == "fixed" || r.Outcome == "pending")
		if r.Outcome == "fixed" {
			for _, proof := range r.Proofs {
				if (vuln.DistroPath(proof.Path) || proof.Path == "alinux_kernel") && len(proof.TargetKeys) == 0 {
					diskOnly = true
				}
			}
		}
		if !legacyScope && !diskOnly && ((r.ProofVersion != 0 && (r.Outcome != "fixed" || len(r.Proofs) > 0)) || r.Outcome != "fixed" && r.Outcome != "pending") {
			continue
		}
		if r.Original == nil {
			r.Original = &RetestOriginal{r.Outcome, r.Detail, r.Finished}
		}
		r.Outcome, r.ReasonCode, r.Detail = "unsure", "legacy_unverified", "旧版本记录缺少目标级修复证明，原结论已保留；请重新申请复测"
		if diskOnly {
			diskPolicy = true
			r.ReasonCode, r.Detail = "legacy_disk_only_proof", "旧复测只证明磁盘包版本，没有完整的运行覆盖；原结论与证据已保留，需要重新核验"
		} else if legacyScope {
			scopePolicy = true
			r.ReasonCode, r.Detail = "legacy_scope_unverified", "旧复测没有执行范围与全进程运行证据，不能追认为新标准下已修复；原结论与证据已保留"
		}
		changed = true
	}
	if !changed {
		return
	}
	backup := a.retestFile() + ".before-proof-v1-" + sensorID(string(original))
	if diskPolicy {
		backup = a.retestFile() + ".before-proof-v2-" + sensorID(string(original))
	}
	if scopePolicy {
		backup = a.retestFile() + ".before-proof-v3-" + sensorID(string(original))
	}
	if info, err := os.Lstat(backup); os.IsNotExist(err) {
		if a.writeConfigBytes(backup, original) != nil {
			for i := range a.retests {
				a.retests[i].Detail += "；原始记录备份失败，未迁移磁盘文件"
				a.retests[i].ReasonCode = "history_unavailable"
			}
			return
		}
	} else if err != nil {
		for i := range a.retests {
			a.retests[i].ReasonCode = "history_unavailable"
			a.retests[i].Detail += "；无法核验原始备份"
		}
		return
	} else if !info.Mode().IsRegular() {
		for i := range a.retests {
			a.retests[i].ReasonCode = "history_unavailable"
			a.retests[i].Detail += "；原始备份路径不是普通文件，未迁移"
		}
		return
	} else if saved, readErr := os.ReadFile(backup); readErr != nil || string(saved) != string(original) {
		for i := range a.retests {
			a.retests[i].ReasonCode = "history_unavailable"
			a.retests[i].Detail += "；原始备份未通过内容核验，未迁移"
		}
		return
	}
	if err := a.persistRetestsLocked(); err != nil {
		for i := range a.retests {
			if a.retests[i].ReasonCode == "legacy_unverified" || a.retests[i].ReasonCode == "legacy_disk_only_proof" || a.retests[i].ReasonCode == "legacy_scope_unverified" {
				a.retests[i].Detail += "；迁移未写入，原文件仍保留"
			}
		}
	}
}

func (a *Agent) retestBaselineLocked(group vuln.Finding) []RetestSubject {
	selected := map[string]bool{}
	if group.RuntimeSubjectKey == "" {
		for _, id := range group.MemberIDs {
			selected[id] = true
		}
	}
	selected[group.ID] = true
	out := map[string]RetestSubject{}
	for _, f := range a.vulnState.Findings {
		if !selected[f.ID] {
			continue
		}
		// Bind historical identity only against the exact original asset evidence.
		bound := vuln.BindPreviousTargets(vuln.Snapshot{Findings: []vuln.Finding{f}, AssetEvidence: a.vulnState.AssetEvidence}, a.inventory)
		f = bound.Findings[0]
		members := []vuln.Finding{}
		for _, member := range a.vulnState.Findings {
			if selected[member.ID] {
				members = append(members, member)
			}
		}
		if vuln.DistroCoversMember(f, members) {
			continue
		}
		key := vuln.MemberKey(f)
		entry := out[key]
		entry.Key, entry.Component, entry.Ecosystem, entry.Path = key, f.Component, f.Ecosystem, f.Path
		entry.HadRuntime = entry.HadRuntime || len(f.AssetIDs) > 0 || len(f.RuntimeComponentIDs) > 0 || f.Path == "alinux_kernel"
		entry.ScopeUnknown = entry.ScopeUnknown || f.RuntimeScopeUnknown
		keys := f.RuntimeTargetKeys
		for _, k := range keys {
			if !stringIn(entry.TargetKeys, k) {
				entry.TargetKeys = append(entry.TargetKeys, k)
			}
		}
		out[key] = entry
	}
	// A group can contain inventory gaps without fabricated CVE findings. Keep
	// those original targets in the baseline rather than certifying only its
	// already assessed members. Known installations can recover with fresh proof.
	for _, id := range group.UnassessedRuntimeIDs {
		entry := RetestSubject{Key: sensorID("runtime-gap", id), Component: group.Component, Ecosystem: group.Ecosystem, Path: group.Path, HadRuntime: true, ScopeUnknown: true}
		for _, component := range a.inventory.RuntimeComponents {
			if component.ID == id && component.Persistent && component.SubjectKey != "" {
				f := vuln.Finding{Path: group.Path, Ecosystem: group.Ecosystem, Component: group.Component, Vulnerability: group.Vulnerability, RuntimeSubjectKey: component.SubjectKey}
				entry.Key, entry.TargetKeys, entry.ScopeUnknown = vuln.MemberKey(f), []string{component.SubjectKey}, false
				break
			}
		}
		if _, exists := out[entry.Key]; !exists {
			out[entry.Key] = entry
		}
	}
	values := []RetestSubject{}
	for _, v := range out {
		values = append(values, v)
	}
	sort.Slice(values, func(i, j int) bool { return values[i].Key < values[j].Key })
	return values
}

// settledMatches lists the package lines that report one advisory as fixed for
// an installed package.
func settledMatches(settled *vuln.SettledPackages, id, component string) []vuln.SettledPackage {
	items, _ := settled.Find(id)
	return slices.DeleteFunc(items, func(item vuln.SettledPackage) bool {
		return item.Kind != vuln.SettledFixed || !slices.ContainsFunc(item.Packages, func(name string) bool {
			name, _, _ = strings.Cut(name, ":")
			return name == component
		})
	})
}

func evaluateRetest(r Retest, scan vuln.Snapshot) retestVerdict {
	v := retestVerdict{Outcome: "unsure", ReasonCode: "evidence_incomplete", Detail: "缺少可比较的复测证据", Members: []RetestMember{}, ProofIDs: []string{}}
	if scan.State == "interrupted" || scan.State == "stale" {
		v.Outcome, v.ReasonCode, v.Detail = "failed", "scan_interrupted", "本轮复测扫描已中断或配置已变化；未确认修复，可在资源恢复后重试"
		if scan.State == "stale" {
			v.ReasonCode, v.Detail = "config_changed", "复测期间配置已变化；请按当前配置重新申请复测"
		}
		return v
	}
	if scan.State == "error" {
		v.Outcome, v.ReasonCode, v.Detail = "failed", "scan_failed", "这次扫描没有完成，尚不能确认修复"
		return v
	}
	if r.ProofVersion == 0 || len(r.Baseline) == 0 {
		v.ReasonCode, v.Detail = "legacy_no_baseline", "缺少原问题基线，请重新申请复测"
		return v
	}
	if scan.InventoryTime.IsZero() || scan.InventoryTime.Before(r.Requested) || scan.Completed.Before(r.Requested) {
		v.Outcome, v.ReasonCode, v.Detail = "pending", "waiting_fresh_evidence", "本轮使用申请前的资产证据，正在等待新一轮采集"
		return v
	}
	receipts := map[string]vuln.Coverage{}
	for _, c := range scan.Coverage {
		if c.ID != "" {
			receipts[c.ID] = c
		}
	}
	sources := map[string]bool{}
	for _, s := range scan.Sources {
		if s.State == "ready" || s.State == "imported" {
			sources[s.SHA256] = s.SHA256 != ""
		}
	}
	subjects := append([]RetestSubject{}, r.Baseline...)
	seen := map[string]bool{}
	for _, s := range subjects {
		seen[s.Key] = true
	}
	for _, f := range scan.Findings {
		// Installation-scoped runtime requests keep the exact original subjects.
		// Version changes already share MemberKey; another installation never does.
		if f.Path == "upstream_runtime" {
			continue
		}
		if f.Vulnerability != r.Vulnerability || f.Component != r.Component && f.SourcePackage != r.Component {
			continue
		}
		for _, base := range r.Baseline {
			if f.Ecosystem == base.Ecosystem && f.Path == base.Path && !seen[vuln.MemberKey(f)] {
				if len(subjects) >= 256 {
					v.ReasonCode, v.Detail = "proof_budget", "复测成员超过256项，未确认修复；请按组件拆分后复测"
					return v
				}
				key := vuln.MemberKey(f)
				seen[key] = true
				subjects = append(subjects, RetestSubject{Key: key, Component: f.Component, Ecosystem: f.Ecosystem, Path: f.Path, HadRuntime: len(f.AssetIDs) > 0 || len(f.RuntimeComponentIDs) > 0, ScopeUnknown: f.RuntimeScopeUnknown, TargetKeys: append([]string{}, f.RuntimeTargetKeys...)})
			}
		}
	}
	fixed, still, restart := 0, false, false
	for _, subject := range subjects {
		m := RetestMember{Key: subject.Key, Component: subject.Component, Outcome: "unsure", Detail: "原成员本轮未观测；缺失不能证明修复"}
		matches := []vuln.Finding{}
		for _, f := range scan.Findings {
			if vuln.MemberKey(f) == subject.Key && f.Vulnerability == r.Vulnerability {
				matches = append(matches, f)
			}
		}
		if len(matches) == 0 && vuln.DistroPath(subject.Path) {
			for _, item := range settledMatches(scan.Settled, r.Vulnerability, subject.Component) {
				m.Detail = "发行版情报显示安装的 " + item.Source + " " + item.Version + " 已包含该修复，记录已并入软件包核对结果；这一项不单独出具修复证明"
			}
		}
		memberFixed := len(matches) > 0
		targets := []string{}
		proofs := map[string]vuln.Coverage{}
		memberStill, memberRestart := false, false
		for _, f := range matches {
			switch {
			case f.Status == "affected" || f.Status == "suspected":
				memberStill = true
				memberFixed = false
				m.Detail = "仍然检测到 " + f.Component + " " + f.Installed
				if f.Fixed != "" {
					m.Detail += "，需要升级到 " + f.Fixed + " 或更高"
				}
			case f.RuntimeStale:
				memberRestart = true
				memberFixed = false
				m.Detail = "安装文件或运行文件已变化，旧运行态尚未排除；重启关联服务后再复测"
			case f.Status != "not_affected":
				memberFixed = false
				m.Detail = f.Reason
			default:
				valid := len(f.CoverageIDs) > 0
				for _, id := range f.CoverageIDs {
					c, ok := receipts[id]
					bound := ok && c.State == "checked" && c.Path == f.Path && c.Component == f.Component && c.Ecosystem == f.Ecosystem && c.Version == f.Installed && c.CollectedAt.Equal(scan.InventoryTime) && !c.CollectedAt.Before(r.Requested) && len(c.SourceHashes) > 0 && len(c.EvidenceIDs) > 0
					bound = bound && c.Architecture == f.Architecture
					if f.RuntimeSubjectKey != "" {
						bound = bound && vuln.RuntimeProofBinds(f, c) && f.RuntimeHostKey == scan.RuntimeHostKey
					}
					if (vuln.DistroPath(f.Path) || f.Path == "alinux_kernel") && len(c.TargetKeys) == 0 {
						bound = false
					}
					for _, sha := range c.SourceHashes {
						bound = bound && sources[sha]
					}
					valid = valid && bound
					if bound {
						c.CollectionID, c.FindingID, c.Vulnerability = c.ID, f.ID, f.Vulnerability
						c.Conclusion, c.FixedVersion = f.Status, f.Fixed
						c.References = append([]vuln.Reference{}, f.References...)
						c.ID = sensorID("retest-proof-v1", c.CollectionID, c.FindingID, c.Vulnerability, c.Conclusion, c.FixedVersion)
						proofs[c.ID] = c
						targets = append(targets, c.TargetKeys...)
					}
				}
				memberFixed = memberFixed && valid
				if valid {
					m.Detail = "本轮安装版本 " + f.Installed + " 已有不受影响结论及目标覆盖证明"
				} else {
					m.Detail = "版本匹配未附足够的新鲜目标、来源或运行态证明"
				}
			}
		}
		if subject.ScopeUnknown || subject.HadRuntime && len(subject.TargetKeys) == 0 {
			memberFixed = false
			m.Detail = "原运行目标身份缺少可比较的历史证据，自动复测无法确认原问题；请保留记录并人工核对原服务，重启或再扫不能补回历史身份"
		}
		for _, key := range subject.TargetKeys {
			if !stringIn(targets, key) {
				memberFixed = false
				if !memberStill && !memberRestart {
					m.Detail += "；原运行目标尚未取得可比较的当前证据，停止服务或身份消失不能证明修复"
				}
			}
		}
		switch {
		case memberStill:
			m.Outcome = "still"
			still = true
		case memberRestart:
			m.Outcome = "restart"
			restart = true
		case memberFixed:
			m.Outcome = "fixed"
			fixed++
			ids := []string{}
			for id := range proofs {
				ids = append(ids, id)
			}
			sort.Strings(ids)
			for _, id := range ids {
				v.ProofIDs = append(v.ProofIDs, id)
				v.Proofs = append(v.Proofs, proofs[id])
			}
		}
		v.Members = append(v.Members, m)
	}
	switch {
	case fixed == len(subjects):
		v.Outcome, v.ReasonCode = "fixed", "positive_proof"
	case still:
		v.Outcome, v.ReasonCode = "still", "still_present"
	case restart:
		v.Outcome, v.ReasonCode = "restart", "runtime_stale"
	}
	details := []string{}
	for _, m := range v.Members {
		details = append(details, m.Component+"："+m.Detail)
	}
	v.Detail = fmt.Sprintf("%d/%d 个成员已有修复证明。", fixed, len(subjects)) + strings.Join(details, "；")
	if v.Outcome == "fixed" {
		v.Detail += "。该漏洞适用条件已核验，业务可用性需另行验证。"
	}
	used := map[string]bool{}
	for _, proof := range v.Proofs {
		for _, hash := range proof.SourceHashes {
			used[hash] = true
		}
	}
	for _, source := range scan.Sources {
		if used[source.SHA256] {
			v.Sources = append(v.Sources, source)
			delete(used, source.SHA256)
		}
	}
	return v
}

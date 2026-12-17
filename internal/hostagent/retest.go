package hostagent

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"donghuang/internal/vuln"
)

// A fix is not done until the host says so. After following a fix plan the
// owner asks for a retest; the next scan then answers, for that one
// vulnerability, whether it is gone, still there, or waiting for a service
// restart. The answer is kept so it can be read later.

type Retest struct {
	FindingID     string    `json:"finding_id"`
	Vulnerability string    `json:"vulnerability"`
	Component     string    `json:"component"`
	Before        string    `json:"installed_before"`
	Requested     time.Time `json:"requested"`
	// Outcome is pending, fixed, restart, still, unsure or failed.
	Outcome      string          `json:"outcome"`
	Detail       string          `json:"detail"`
	Finished     time.Time       `json:"finished,omitempty"`
	ProofVersion int             `json:"proof_version,omitempty"`
	Baseline     []RetestSubject `json:"baseline,omitempty"`
	Members      []RetestMember  `json:"members,omitempty"`
	ProofIDs     []string        `json:"proof_ids,omitempty"`
	Proofs       []vuln.Coverage `json:"proofs,omitempty"`
	Sources      []vuln.Source   `json:"sources,omitempty"`
	ReasonCode   string          `json:"reason_code,omitempty"`
	Original     *RetestOriginal `json:"original,omitempty"`
}

const (
	maxRetests           = 50
	maxRetestRecordBytes = 32 << 10
	retestRetention      = 7 * 24 * time.Hour
)

func (a *Agent) retestFile() string { return filepath.Join(filepath.Dir(a.path), "retests.json") }

func (a *Agent) loadRetests() {
	a.retests = []Retest{}
	b, err := readLimited(a.retestFile(), 8<<20)
	if err != nil {
		if !os.IsNotExist(err) {
			a.retests = []Retest{{FindingID: "history-unavailable", Component: "历史复测记录", Outcome: "failed", ReasonCode: "history_unavailable", Detail: "历史复测记录读取失败，不能确认旧结论；未覆盖原文件", Finished: time.Now().UTC()}}
		}
		return
	}
	var stored []Retest
	if json.Unmarshal(b, &stored) == nil && len(stored) <= 4*maxRetests {
		a.retests = stored
		a.migrateRetests(b)
	} else {
		a.retests = []Retest{{FindingID: "history-unavailable", Component: "历史复测记录", Outcome: "failed", ReasonCode: "history_unavailable", Detail: "历史复测记录损坏或超过读取预算，不能将其解释为已修复；未覆盖原文件", Finished: time.Now().UTC()}}
	}
}

// Caller holds a.mu.
func (a *Agent) persistRetestsLocked() error {
	for _, r := range a.retests {
		if r.ReasonCode == "history_unavailable" {
			return errors.New("历史记录或备份尚未核验，拒绝覆盖原文件")
		}
	}
	now := time.Now()
	kept := []Retest{}
	for _, r := range a.retests {
		if protectedRetest(r) || now.Sub(r.Requested) < retestRetention {
			kept = append(kept, r)
		}
	}
	sort.SliceStable(kept, func(i, j int) bool { return kept[i].Requested.After(kept[j].Requested) })
	retained := []Retest{}
	ordinary := 0
	for _, r := range kept {
		if !protectedRetest(r) {
			ordinary++
			if ordinary > maxRetests {
				continue
			}
		}
		retained = append(retained, r)
	}
	if len(retained) > 4*maxRetests {
		return errors.New("待复核记录达到200项，请先完成现有复测；未清除任何未决记录")
	}
	b, err := json.Marshal(retained)
	if err != nil {
		return err
	}
	if len(b) > 8<<20 {
		return errors.New("复测证据达到存储预算，请归档历史后重试")
	}
	if err = a.writeConfigBytes(a.retestFile(), b); err != nil {
		return configOperation("复测记录保存失败", err, false)
	}
	_ = os.Chmod(a.retestFile(), 0600)
	a.retests = retained
	a.touchReadModelLocked()
	return nil
}

func protectedRetest(r Retest) bool {
	return r.Outcome == "pending" || r.Original != nil || r.ReasonCode == "history_unavailable" || strings.HasPrefix(r.ReasonCode, "legacy_")
}

func (a *Agent) retestPendingLocked() bool {
	for _, r := range a.retests {
		if r.Outcome == "pending" {
			return true
		}
	}
	return false
}

// retestForLocked returns the latest retest of one finding.
func (a *Agent) retestForLocked(id string) *Retest {
	for i := range a.retests {
		if a.retests[i].FindingID == id {
			r := a.retests[i]
			return &r
		}
	}
	return nil
}

// RequestRetest records the owner's claim that a vulnerability is fixed and
// queues the scan that will check it.
func (a *Agent) RequestRetest(id string, expected uint64) (Retest, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.status.Replay {
		return Retest{}, errors.New("离线回放不能复测")
	}
	for _, r := range a.retests {
		if r.ReasonCode == "history_unavailable" {
			return Retest{}, errors.New("历史复测记录不可核验，请先恢复该记录文件或其备份，避免覆盖原始证据")
		}
	}
	if expected == 0 || expected != a.revision {
		return Retest{}, ErrHostConfigConflict
	}
	if !a.config.Vulnerabilities.Enabled && a.config.Vulnerabilities != (vuln.Options{}) {
		return Retest{}, errors.New("漏洞扫描已关闭，请先在扫描设置里打开")
	}
	f, evidenceState := a.lookupFindingLocked(id)
	if evidenceState == "unbuilt" || evidenceState == "stale" {
		a.requestGroupReadRefresh()
		return Retest{}, errEvidencePreparing
	}
	if evidenceState != "current" {
		return Retest{}, errors.New("这个漏洞已不在最近一次扫描结果里")
	}
	if f.Status == "removed" {
		return Retest{}, errors.New("该对象已有独立移除回执，移除不等于修复；请用常规复扫重新核验本地状态")
	}
	r := Retest{FindingID: f.ID, Vulnerability: f.Vulnerability, Component: f.Component, Before: f.Installed, Requested: time.Now().UTC(), Outcome: "pending", Detail: "正在重新检查这台服务器上安装和运行的版本。整次扫描通常要几分钟，可以先去做别的，结果会留在漏洞页顶部"}
	r.ProofVersion = 3
	r.Baseline = a.retestBaselineLocked(f)
	if len(r.Baseline) == 0 || len(r.Baseline) > 256 {
		return Retest{}, errors.New("缺少可比较的复测基线，或成员超过256项，请先重新扫描")
	}
	if b, err := json.Marshal(r); err != nil || len(b) > maxRetestRecordBytes/2 {
		return Retest{}, errors.New("复测基线超过证据预算，请按组件拆分后复测；原记录未变更")
	}
	previous := append([]Retest{}, a.retests...)
	kept := []Retest{r}
	for _, old := range a.retests {
		if old.FindingID != f.ID {
			kept = append(kept, old)
		} else if old.Original != nil {
			kept[0].Original = old.Original
		}
	}
	a.retests = kept
	if err := a.persistRetestsLocked(); err != nil {
		a.retests = previous
		return Retest{}, err
	}
	a.assetRevision++
	a.touchReadModelLocked()
	a.queueVulnerabilityScan(true) // A queued scan can answer multiple retests.
	return r, nil
}

// restartHint names the services still running the old code.
func (a *Agent) restartHintLocked(f vuln.Finding) string {
	units := []string{}
	for _, asset := range a.inventory.Assets {
		if !stringIn(f.AssetIDs, asset.ID) {
			continue
		}
		if unit := stoppableUnit(asset); unit != "" && !stringIn(units, unit) {
			units = append(units, unit)
		}
	}
	if len(units) == 0 {
		return "重启使用它的服务"
	}
	return "运行 sudo systemctl restart " + strings.Join(units, " ")
}

// judgeRetest reads one finding out of a finished scan.
func (a *Agent) judgeRetestLocked(r Retest, scan vuln.Snapshot) (outcome, detail string) {
	v := evaluateRetest(r, scan)
	return v.Outcome, v.Detail
}

// resolveRetests answers every pending retest from the scan that just ended.
func (a *Agent) resolveRetests(scan vuln.Snapshot) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, r := range a.retests {
		if r.ReasonCode == "history_unavailable" {
			return
		}
	}
	changed := false
	previous := append([]Retest{}, a.retests...)
	now := time.Now().UTC()
	for i := range a.retests {
		r := &a.retests[i]
		if r.Outcome != "pending" {
			continue
		}
		v := evaluateRetest(*r, scan)
		r.Outcome, r.Detail, r.ReasonCode = v.Outcome, v.Detail, v.ReasonCode
		r.Members, r.ProofIDs = v.Members, v.ProofIDs
		r.Proofs, r.Sources = v.Proofs, v.Sources
		if r.Outcome != "pending" {
			r.Finished = now
		}
		if encoded, err := json.Marshal(r); err != nil || len(encoded) > maxRetestRecordBytes {
			r.Outcome, r.ReasonCode, r.Detail = "unsure", "proof_budget", "该项复测证据超过存储预算，未确认修复；其他复测仍继续，当前扫描证据可在漏洞详情核对"
			r.Members, r.ProofIDs, r.Proofs, r.Sources = nil, nil, nil, nil
			r.Finished = now
		}
		changed = true
	}
	if changed {
		if err := a.persistRetestsLocked(); err != nil {
			a.retests = previous
			for i := range a.retests {
				if a.retests[i].Outcome == "pending" {
					a.retests[i].Outcome, a.retests[i].ReasonCode, a.retests[i].Detail = "failed", "storage_failed", "复测结果保存失败，未确认已修复："+err.Error()
					a.retests[i].Finished = now
				}
			}
		}
		a.assetRevision++
		a.touchReadModelLocked()
	}
}

// recentRetestsLocked lists retests worth showing: every pending one, and
// answers from the last day.
func (a *Agent) recentRetestsLocked(now time.Time) []Retest {
	out := []Retest{}
	for _, r := range a.retests {
		if r.Outcome == "pending" || strings.HasPrefix(r.ReasonCode, "legacy_") || now.Sub(r.Finished) < 24*time.Hour {
			r.Baseline, r.Proofs, r.Sources = nil, nil, nil
			out = append(out, r)
		}
	}
	return out
}

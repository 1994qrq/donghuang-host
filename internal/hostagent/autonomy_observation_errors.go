package hostagent

import (
	"strings"
	"time"
)

// One bounded record per existing observer. Store no paths, raw errors or
// receipt contents; an unrelated successful batch cannot clear another job.
type autonomyObservationError struct {
	Read  bool      `json:"read,omitempty"`
	Write bool      `json:"write,omitempty"`
	Since time.Time `json:"since"`
}

func (a *Agent) recordUnknownWatchErrorLocked(jobID string, write bool) {
	if _, watching := a.autonomy.UnknownWatches[jobID]; !watching {
		return
	}
	issue, exists := a.autonomy.UnknownWatchErrors[jobID]
	if !exists && len(a.autonomy.UnknownWatchErrors) >= 4096 {
		a.blockAutonomyCapacity("未知观察错误索引达到4096条保留上限；原观察与证据保留，暂停新任务")
		return
	}
	if a.autonomy.UnknownWatchErrors == nil {
		a.autonomy.UnknownWatchErrors = map[string]autonomyObservationError{}
	}
	if issue.Since.IsZero() {
		issue.Since = time.Now().UTC()
	}
	if write {
		issue.Write = true
	} else {
		issue.Read = true
	}
	a.autonomy.UnknownWatchErrors[jobID] = issue
	a.refreshUnknownWatchDetailLocked()
}

func (a *Agent) clearUnknownWatchErrorLocked(jobID string, write bool) {
	issue, exists := a.autonomy.UnknownWatchErrors[jobID]
	if !exists {
		return
	}
	if write {
		issue.Write = false
	} else {
		issue.Read = false
	}
	if !issue.Read && !issue.Write {
		delete(a.autonomy.UnknownWatchErrors, jobID)
	} else {
		a.autonomy.UnknownWatchErrors[jobID] = issue
	}
}

func (a *Agent) refreshUnknownWatchDetailLocked() {
	reads, writes, invalid := 0, 0, 0
	for _, issue := range a.autonomy.UnknownWatchErrors {
		if issue.Read {
			reads++
		}
		if issue.Write {
			writes++
		}
	}
	for _, x := range a.autonomy.Cases {
		if !repairID(x.ID) || autonomyUnknownObservationOpen(x) && !a.unknownArchiveBindingValid(x) {
			invalid++
		}
	}
	details := []string{}
	if writes > 0 {
		details = append(details, itoa(writes)+"条历史作业归档写入未确认")
	}
	if reads > 0 {
		details = append(details, itoa(reads)+"条历史作业归档不可读或绑定不一致")
	}
	if invalid > 0 {
		details = append(details, itoa(invalid)+"条活跃历史记录归档绑定无效，保留原记录并跳过归档")
	}
	if reads+writes > 0 {
		details = append(details, "错误按作业持续保留至对应检查或写入恢复；原观察引用与root证据保留，后台继续核对")
	} else if len(a.autonomy.UnknownWatches) > 0 {
		details = append(details, "未知结案保留在历史中；后台每轮最多核对4条迟到回执，不重放，不占用活跃案件位")
	}
	a.autonomy.UnknownWatchDetail = strings.Join(details, "；")
}

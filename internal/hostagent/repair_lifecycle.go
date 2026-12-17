package hostagent

import (
	"encoding/json"
	"errors"
	"os"
	"sort"
	"time"
)

type repairExecution struct {
	id, conversationID, suggestionID, recipe string
	created                                  time.Time
	state                                    string
	notStarted                               bool
}

func repairRecipe(p RepairPlan) string {
	// Explanatory text is not a new operation. The full, unmodified plan hash
	// still binds approval; this digest is only for duplicate detection.
	p.ConversationID, p.SuggestionID, p.Title, p.RollbackBoundary = "", "", "", ""
	b, _ := json.Marshal(p)
	return sensorID(string(b))
}
func (a *Agent) repairExecutions() ([]repairExecution, error) {
	return a.repairExecutionsIn(true)
}
func (a *Agent) repairExecutionsIn(history bool) ([]repairExecution, error) {
	return a.repairExecutionsExcept(history, nil)
}
func (a *Agent) repairExecutionsExcept(history bool, closedUnknown map[string]string) ([]repairExecution, error) {
	entries, err := os.ReadDir(a.repairSpool())
	if os.IsNotExist(err) {
		err = nil
	}
	if err != nil {
		return nil, err
	}
	if history {
		archived, e := os.ReadDir(a.repairArchive())
		if e != nil && !os.IsNotExist(e) {
			return nil, e
		}
		entries = append(entries, archived...)
	}
	out := []repairExecution{}
	for _, entry := range entries {
		if !entry.IsDir() || !repairID(entry.Name()) {
			continue
		}
		if _, closed := closedUnknown[entry.Name()]; closed {
			continue
		}
		r, result, err := a.readRepair(entry.Name())
		if err != nil {
			return nil, err
		}
		if !repairIsExecution(r.Operation) {
			continue
		}
		var p RepairPlan
		if json.Unmarshal([]byte(r.PlanJSON), &p) != nil {
			return nil, errors.New("修复计划记录损坏")
		}
		state, _ := result["state"].(string)
		out = append(out, repairExecution{id: r.ID, created: r.Created, conversationID: p.ConversationID, suggestionID: p.SuggestionID, recipe: repairRecipe(p), state: state, notStarted: knownNoWrite(result)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].created.After(out[j].created) })
	return out, nil
}
func repairMatches(p RepairPlan, recipe string, since time.Time, e repairExecution) bool {
	if p.ConversationID != "" && p.ConversationID == e.conversationID && p.SuggestionID == e.suggestionID {
		return true
	}
	if recipe != e.recipe {
		return false
	}
	active := e.state != "succeeded" && e.state != "failed"
	return active || !since.IsZero() && !e.created.Before(since)
}
func (a *Agent) repairOrigin(p RepairPlan) (time.Time, error) {
	if err := a.rejectHistoricalAction(p.ConversationID); err != nil {
		return time.Time{}, err
	}
	if p.ConversationID == "" && p.SuggestionID == "" {
		return time.Time{}, nil
	}
	a.chatMu.Lock()
	defer a.chatMu.Unlock()
	i := a.chatIndexLocked(p.ConversationID)
	if i >= 0 {
		for _, m := range a.chats[i].Messages {
			for _, s := range m.Suggestions {
				if s.ID == p.SuggestionID && s.Repair != nil {
					return m.Time, nil
				}
			}
		}
	}
	return time.Time{}, errors.New("修复建议不存在，请重新打开对话")
}
func (a *Agent) repairAlreadySubmitted(p RepairPlan, since time.Time) error {
	return a.repairAlreadySubmittedExcept(p, since, nil)
}
func (a *Agent) repairAlreadySubmittedExcept(p RepairPlan, since time.Time, closedUnknown map[string]string) error {
	// Execute callers hold processMu through this check and writeRepair. Preview
	// callers may race: they grant no execution and are checked again at submit.
	jobs, err := a.repairExecutionsExcept(true, closedUnknown)
	if err != nil {
		return errors.New("修复回执读取不完整，请先核对已有作业")
	}
	recipe := repairRecipe(p)
	for _, job := range jobs {
		if repairMatches(p, recipe, since, job) {
			return errors.New("本建议或相同操作已提交，请查看原修复回执：" + job.id)
		}
	}
	return nil
}
func (a *Agent) withRepairExecutions(c Conversation) Conversation {
	hasRepair := false
	for _, m := range c.Messages {
		for _, s := range m.Suggestions {
			hasRepair = hasRepair || s.Repair != nil
		}
	}
	if !hasRepair {
		return c
	}
	jobs, err := a.repairExecutions()
	return withRepairExecutionSnapshot(c, jobs, err)
}
func withRepairExecutionSnapshot(c Conversation, jobs []repairExecution, err error) Conversation {
	for mi := range c.Messages {
		for si := range c.Messages[mi].Suggestions {
			s := &c.Messages[mi].Suggestions[si]
			if s.Repair == nil {
				continue
			}
			s.Execution = &SuggestionExecution{State: "ready", Detail: "修复尚未提交，须预检并明确确认"}
			if err != nil {
				s.Execution.State, s.Execution.Detail = "uncertain", "修复回执读取不完整，请先核对已有作业"
				continue
			}
			p := *s.Repair
			p.ConversationID, p.SuggestionID = c.ID, s.ID
			recipe := repairRecipe(p)
			for _, job := range jobs {
				if repairMatches(p, recipe, c.Messages[mi].Time, job) {
					state, detail := "uncertain", "相同修复已提交或结果尚未确认，请查看原作业，勿重复执行。"
					if job.state == "succeeded" {
						state, detail = "completed", "相同修复已执行并返回成功回执；请复核业务效果。升级和命令没有通用撤销。"
					}
					if job.state == "failed" {
						detail = "上次修复失败，可能已产生部分变更。请先查看回执，再制定新的计划，不重复执行旧计划。"
						if job.notStarted {
							state, detail = "not_started", "执行器确认本次没有开始修改，原问题尚未修复。请查看原回执与未执行原因。"
						}
					}
					s.Execution = &SuggestionExecution{State: state, Detail: detail, RepairJobID: job.id}
					break
				}
			}
		}
	}
	return c
}

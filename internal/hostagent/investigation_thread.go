package hostagent

import (
	"encoding/json"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

type investigationOutcome struct {
	State    string          `json:"state"`
	Detail   string          `json:"detail"`
	Job      string          `json:"job_id,omitempty"`
	Kind     string          `json:"operation_kind,omitempty"`
	Verified bool            `json:"verified,omitempty"`
	Gap      string          `json:"evidence_gap,omitempty"`
	Scope    *componentScope `json:"component_scope,omitempty"`
	Next     string          `json:"next"`
}

func settledInvestigation(state string) bool {
	switch state {
	case "investigating", "submitting", "submitted", "uncertain", "":
		return false
	}
	return true
}

// Startup is single threaded; scheduler callers hold autonomyMu then chatMu.
func (a *Agent) bindInvestigationHistoryLocked() {
	idx := map[string]int{}
	for i, c := range a.chats {
		if c.autonomous() {
			idx[c.ID] = i
		}
	}
	for _, x := range a.autonomy.Cases {
		if i, ok := idx[x.ConversationID]; ok {
			a.chats[i].AutonomyCaseID = x.ID
			a.chats[i].AutonomyRetained = settledInvestigation(x.State)
		}
	}
}

func (a *Agent) investigationOutcome(c Conversation) *investigationOutcome {
	unknown := &investigationOutcome{State: "unavailable", Detail: "暂未取得与这条调查匹配的案件回执。", Next: "可查看变更记录，或在此追问。不能据此确认已执行。"}
	if !a.autonomyMu.TryLock() {
		unknown.State = "loading"
		unknown.Detail = "案件正在更新，尚未读取结果。"
		return unknown
	}
	var x autonomyCase
	var task autonomyTask
	for _, row := range a.autonomy.Cases {
		if row.ConversationID == c.ID {
			x = row
			break
		}
	}
	for _, t := range a.autonomy.Tasks {
		if t.ID == c.AutonomyTask {
			task = t
			break
		}
	}
	a.autonomyMu.Unlock()
	if x.ID == "" && repairID(c.AutonomyCaseID) {
		b, err := readLimited(filepath.Join(filepath.Dir(a.path), "autonomy-archive", c.AutonomyCaseID+".json"), maxAutonomyCaseBytes)
		if err != nil || json.Unmarshal(b, &x) != nil || x.ID != c.AutonomyCaseID || x.ConversationID != c.ID {
			return unknown
		}
	}
	if x.ID == "" {
		return unknown
	}
	o := &investigationOutcome{State: x.State, Detail: clipRunes(x.Detail, 1000), Job: x.JobID, Kind: x.OperationKind, Verified: x.Verified, Gap: x.EvidenceGap, Scope: x.Component}
	if o.Scope == nil {
		o.Scope = c.Component
	}
	switch {
	case !settledInvestigation(x.State):
		o.Next = "等待案件或执行器回执；如需了解进展，可在这里追问。"
	case x.JobID != "":
		o.Next = "查看作业回执，再到漏洞详情复测是否修复。"
	case task.LastCaseID == x.ID && task.RetryPending:
		o.Next = "技术故障，已安排有限重试：" + task.NextDue.Format(time.RFC3339)
	case x.Component != nil:
		o.Next = "本次未提交处置。证据不变时不会重复调用模型；证据变化会重新调查，也可在这里追问。"
	default:
		o.Next = "这是历史调查。可继续追问，或打开当前对象核查。"
	}
	return o
}

func (a *Agent) manualChatCountLocked() int {
	n := 0
	for _, c := range a.chats {
		if !c.autonomous() && c.ParentInvestigation == "" {
			n++
		}
	}
	return n
}

func (a *Agent) linkedChatCountLocked() int {
	n := 0
	for _, c := range a.chats {
		if c.ParentInvestigation != "" {
			n++
		}
	}
	return n
}

// Capacity is a local admission condition, not a failed model investigation.
// A later tick rechecks space before allocating either a case or a model call.
func (a *Agent) automaticChatSpaceLocked() bool {
	a.chatMu.Lock()
	defer a.chatMu.Unlock()
	a.bindInvestigationHistoryLocked()
	n := 0
	parents := map[string]bool{}
	for _, c := range a.chats {
		if c.autonomous() {
			n++
		}
		if c.ParentInvestigation != "" {
			parents[c.ParentInvestigation] = true
		}
	}
	if n < maxConversations {
		return true
	}
	for _, c := range a.chats {
		if c.autonomous() && !c.Pending && c.AutonomyRetained && !parents[c.ID] {
			return true
		}
	}
	return false
}

func (a *Agent) rejectHistoricalAction(id string) error {
	if id != "" {
		a.chatMu.Lock()
		defer a.chatMu.Unlock()
		if i := a.chatIndexLocked(id); i >= 0 && (a.chats[i].ReadOnly || a.chats[i].autonomous()) {
			return chatError("历史调查或只读追问不能执行处置。请从当前对象重新核查并确认新方案。")
		}
	}
	return nil
}

// An operator's question lives in a distinct, passive thread. There is no
// route from this conversation to the scheduler. A retry after a lost POST
// response finds its original message under the same lock as creation.
func (a *Agent) serveInvestigationFollowup(w http.ResponseWriter, r *http.Request, parent string) {
	var in struct {
		Text    string `json:"text"`
		Request string `json:"request_id"`
	}
	if err := decodeBody(w, r, &in); err != nil {
		apiError(w, err)
		return
	}
	text := strings.TrimSpace(in.Text)
	if text == "" || utf8.RuneCountInString(text) > maxChatInputRunes || len(in.Request) > 80 {
		apiError(w, errChatInput)
		return
	}
	a.mu.Lock()
	ready := a.chatReadyLocked()
	accounts := a.loginAccountsLocked()
	a.mu.Unlock()
	if ready != nil {
		apiError(w, ready)
		return
	}
	a.chatMu.Lock()
	defer a.chatMu.Unlock()
	i := a.chatIndexLocked(parent)
	if i < 0 || !a.chats[i].autonomous() {
		apiError(w, errChatMissing)
		return
	}
	src := a.chats[i]
	child := slices.IndexFunc(a.chats, func(c Conversation) bool { return c.ParentInvestigation == parent && c.ReadOnly && !c.autonomous() })
	fresh := child < 0
	now := time.Now().UTC()
	before := slices.Clone(a.chats)
	if fresh {
		if a.linkedChatCountLocked() >= maxConversations {
			apiError(w, chatError("调查追问已达保留上限。可继续已有追问，或整理不需要的追问后再开；普通人工对话不占这项额度。"))
			return
		}
		var summary string
		for j := len(src.Messages) - 1; j >= 0; j-- {
			m := src.Messages[j]
			if m.Role == "assistant" {
				summary = clipRunes(m.Text, 900)
				if m.Error != "" {
					summary = "当时调查未完成"
				}
				break
			}
		}
		z := newAliaser(src.Aliases, accounts)
		kid := Conversation{ID: randomOr(parent + now.String()), ParentInvestigation: parent, PriorConclusion: z.text(summary), Title: "追问 · " + clipRunes(strings.TrimPrefix(src.Title, "自主调查 · "), 60), Named: true, ReadOnly: true, Subject: src.Subject, Refs: slices.Clone(src.Refs), Aliases: z.export(), Created: now, Updated: now}
		a.chats = append([]Conversation{kid}, a.chats...)
		child = 0
	}
	c := &a.chats[child]
	z := newAliaser(c.Aliases, accounts)
	masked := z.text(text)
	if in.Request != "" {
		for _, m := range c.Messages {
			if m.RequestID == in.Request {
				if m.Text != masked {
					apiError(w, chatError("此请求标识已用于其他问题"))
					return
				}
				writeAPI(w, map[string]string{"id": c.ID})
				return
			}
		}
	}
	if len(c.Messages) >= maxChatMessages {
		apiError(w, errChatLong)
		return
	}
	id := c.ID
	if err := a.beginReplyLocked(child); err != nil {
		a.chats = before
		apiError(w, err)
		return
	}
	c.Messages = append(slices.Clone(c.Messages), ChatMessage{ID: randomOr(id + text), Role: "user", Time: now, Text: masked, RequestID: in.Request})
	c.Aliases = z.export()
	if err := a.saveChatListLocked(fresh); err != nil {
		a.chatRunning--
		a.finishChatJobLocked(id)
		a.chats = before
		apiError(w, err)
		return
	}
	writeAPI(w, map[string]string{"id": id})
	go a.runReply(id)
}

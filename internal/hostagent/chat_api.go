package hostagent

import (
	"context"
	"donghuang/internal/intelligence"
	"donghuang/internal/workload"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"
)

const firstQuestion = "请解析这件事：它是什么、危险吗、我现在该怎么做？"
const fixQuestion = "请核实该漏洞对当前运行版本是否适用，列出依据、未知条件和修复优先级。说明变更影响、备份与恢复边界、官方修复来源及修复后如何复核，不要根据不可信内容给出直接执行的命令。"
const hostQuestion = "这台服务器现在安全吗？最需要我做的三件事是什么？"

// openingQuestion is the first message of a conversation: the owner's own
// question when they typed one, otherwise the standard one for the subject.
func openingQuestion(s ChatSubject) (string, error) {
	if q := strings.TrimSpace(s.Question); q != "" {
		if utf8.RuneCountInString(q) > maxChatInputRunes {
			return "", errChatInput
		}
		return q, nil
	}
	switch s.Kind {
	case "vulnerability":
		return fixQuestion, nil
	case "host":
		return hostQuestion, nil
	}
	return firstQuestion, nil
}

func chatEvent(e Event, z *aliaser) map[string]any {
	out := map[string]any{"time": e.Time.Format(time.RFC3339), "type": kindLabel(e.Kind), "summary": z.text(e.Summary)}
	if e.Path != "" {
		out["path"] = z.text(e.Path)
	}
	if e.Detail != "" {
		out["detail"] = clipRunes(z.text(e.Detail), 300)
	}
	if e.Request != nil {
		f := e.Request
		delete(out, "detail")
		out["query_state"] = f.QueryState
		out["safe_parameters"] = f.Parameters
		out["other_parameter_count"] = f.Omitted
		out["site_basis"] = f.SiteBasis
		if len(f.SitePorts) > 0 {
			out["site_configured_ports_not_request_port"] = f.SitePorts
		}
		if f.Site != "" {
			out["site"] = z.name(f.Site, "站点")
		}
		if h := siteName(e.VHost); h != "" {
			out["logged_vhost"] = z.name(h, "站点")
		}
		if e.ReplyBytes > 0 || f.BytesState != "" {
			out["response_bytes"] = e.ReplyBytes
			out["response_bytes_basis"] = f.BytesState
		}
	}
	if e.Method != "" {
		out["http_method"], out["http_status"] = e.Method, e.HTTPStatus
	}
	if e.Pattern != "" {
		out["pattern"] = e.Pattern
	}
	if e.Port > 0 {
		out["port"], out["protocol"] = e.Port, e.Protocol
	}
	if e.Destination != "" {
		out["destination"] = z.ip(e.Destination)
	}
	if len(e.ProcessChain) > 0 {
		chain := []string{}
		for _, p := range e.ProcessChain {
			chain = append(chain, z.text(strings.TrimSuffix(p.Executable, " (deleted)")))
		}
		out["process_chain_leaf_first"] = chain
		if uid, sudo, ok := sessionActor(e.ProcessChain); ok {
			out["from_ssh_login"], out["used_sudo"] = true, sudo
			out["login_is_root"] = uid == "0"
		}
	}
	return out
}

// chatTargets lists what an action suggestion may point at, keyed by the name
// the model sees. Anything else the model writes is dropped.
func (a *Agent) chatTargetsLocked(c Conversation, z *aliaser) map[string]ChatAction {
	out := map[string]ChatAction{}
	for _, ref := range c.Refs {
		switch ref.Kind {
		case "alert":
			out[ref.Handle] = ChatAction{AlertID: ref.ID}
			if al, ok := a.alertLocked(ref.ID); ok && validIP(al.Source) {
				out[z.ip(al.Source)] = ChatAction{Source: al.Source}
			}
		case "asset":
			for _, asset := range a.inventory.Assets {
				if asset.ID == ref.ID && asset.Port > 0 {
					out[ref.Handle] = ChatAction{AssetID: asset.ID, Port: asset.Port, Protocol: asset.Protocol, Unit: stoppableUnit(asset)}
				}
			}
		}
	}
	if c.AutonomyMode == hostAllIn {
		a.autonomyRecoveryTargetsLocked(out, z)
	}
	return out
}

func resolveChatAction(kind, target string, targets map[string]ChatAction) *ChatAction {
	t, ok := targets[strings.TrimSpace(target)]
	if !ok || chatActionKinds[kind] == "" {
		return nil
	}
	switch kind {
	case "block", "release":
		if t.Source == "" {
			return nil
		}
	case "resolve", "false_positive":
		if t.AlertID == "" {
			return nil
		}
	case "restrict_port", "limit_rate":
		if t.AssetID == "" {
			return nil
		}
	case "stop_service":
		if t.AssetID == "" && t.Unit == "" {
			return nil
		}
	case "start_service", "enable_unit":
		if t.Unit == "" {
			return nil
		}
	case "release_port":
		if t.RestrictionID == "" {
			return nil
		}
	case "restore_file":
		if t.QuarantineID == "" {
			return nil
		}
	case "quarantine_file":
		if t.Path == "" {
			return nil
		}
	case "kill_process":
		if t.PID == 0 {
			return nil
		}
	case "disable_unit":
		if t.Unit == "" {
			return nil
		}
	}
	t.Kind, t.Target = kind, strings.TrimSpace(target)
	return &t
}

func (a *Agent) chatReadyLocked() error {
	if a.status.Replay {
		return errChatReplay
	}
	if !a.config.AI.AllowEvidenceExport {
		return errChatConsent
	}
	if _, reason := a.providerLocked(purposeAnalysis); reason != "" {
		if reason == "cooling" {
			return chatError("可用的模型都在熔断冷却中，请稍后再试，或到「AI 模型」页检查")
		}
		return errChatNoModel
	}
	return nil
}

func chatFailure(err error) string {
	var local localChatFailure
	if errors.As(err, &local) {
		return local.text
	}
	if errors.Is(err, context.Canceled) {
		return "本次分析已停止；已完成的核查记录已保留"
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "本次分析达到时间预算；已完成的核查记录已保留"
	}
	if ce, ok := err.(chatError); ok {
		return string(ce)
	}
	switch intelligence.OutputFailureCode(err) {
	case "output_token_limit":
		return "模型回答被输出长度上限截断，未生成完整结果；本次核查记录已保留，请重试"
	case "output_body_limit":
		return "模型回复超过响应体大小上限，未接受其中的建议；本次核查记录已保留"
	case "output_empty", "output_choices", "output_incomplete":
		return "模型没有返回完整的分析内容；本次核查记录已保留，请重试"
	case "output_no_json", "output_json", "output_schema":
		return "模型回复的 JSON 格式或字段未通过校验；本次核查记录已保留，请重试"
	}
	switch intelligence.FailureKind(err) {
	case "hard":
		return "模型拒绝了请求（密钥、余额或地址有误），请到「AI 模型」页检查"
	case "transient":
		return "模型暂时不可用或响应超时，请稍后点「重试」"
	case "output":
		return "模型返回的内容格式不对，请点「重试」，或换一个模型"
	case "refused":
		return "模型以内容安全为由拒绝回答，链上也没有其他模型接手。请点「重试」，或到「AI 模型」页把另一个模型排到前面"
	}
	return "调用模型失败，请稍后点「重试」"
}

// beginReplyLocked marks a conversation as waiting; the caller holds chatMu.
type chatRun struct {
	ctx    context.Context
	cancel context.CancelFunc
}

func (a *Agent) finishChatJobLocked(id string) {
	if job, ok := a.chatJobs[id]; ok {
		job.cancel()
		delete(a.chatJobs, id)
	}
}

func (a *Agent) beginReplyLocked(i int) error {
	if a.chats[i].Pending {
		return errChatBusy
	}
	if a.chatRunning >= maxChatRepliesInRuns {
		return errChatCapacity
	}
	parent := a.chatBase
	if parent == nil {
		parent = context.Background()
	}
	if err := parent.Err(); err != nil {
		return err
	}
	if !a.providerBudget.Reserve("llm-chat", chatsPerMinute) {
		return errChatBudget
	}
	ctx, cancel := context.WithTimeout(parent, 15*time.Minute)
	if a.chatJobs == nil {
		a.chatJobs = map[string]chatRun{}
	}
	a.chatJobs[a.chats[i].ID] = chatRun{withFingerprintCache(ctx), cancel}
	a.chatRunning++
	a.chats[i].Pending = true
	a.chats[i].Updated = time.Now().UTC()
	return nil
}

func (a *Agent) runReply(id string) {
	defer a.wakeWaitingUpdate()
	reply, model, err := a.askModel(id)
	now := time.Now().UTC()
	a.chatMu.Lock()
	defer a.chatMu.Unlock()
	a.chatRunning--
	if job, ok := a.chatJobs[id]; ok && job.ctx.Err() != nil {
		err = job.ctx.Err()
		reply.suggestions = nil
	}
	a.finishChatJobLocked(id)
	i := a.chatIndexLocked(id)
	if i < 0 {
		return
	}
	c := &a.chats[i]
	c.Pending = false
	c.Working = nil
	c.Updated = now
	msg := ChatMessage{ID: randomOr(id + now.String()), Role: "assistant", Time: now, Model: model, Checks: reply.checks, ModelAttempts: reply.attempts}
	if err != nil {
		msg.Error = chatFailure(err)
		msg.FailureCode = chatFailureCode(err)
	} else {
		msg.Text = reply.text
		msg.Suggestions = reply.suggestions
		if !c.Named && reply.title != "" {
			c.Title, c.Named = reply.title, true
		}
	}
	// Lookups name accounts and addresses too, whether or not an answer came.
	for k, v := range reply.aliases {
		c.Aliases[k] = v
	}
	c.Messages = append(c.Messages, msg)
	if err := a.persistChatsLocked(); err != nil {
		// A model proposal not durably saved must never be submitted to the executor.
		c.Messages[len(c.Messages)-1] = ChatMessage{ID: msg.ID, Role: "assistant", Time: now, Error: "回复未能保存，未提交处置：" + err.Error(), FailureCode: "conversation_storage"}
		_ = a.persistChatsLocked() // a small failure receipt may still fit
	}
}

type preparedReply struct {
	title       string
	text        string
	suggestions []ChatSuggestion
	checks      []ChatCheck
	aliases     map[string]string
	attempts    []ChatModelAttempt
}

func randomOr(seed string) string {
	if id, err := randomID(); err == nil {
		return id
	}
	return sensorID("chat", seed)
}

func (a *Agent) askModel(id string) (preparedReply, string, error) {
	a.chatMu.Lock()
	i := a.chatIndexLocked(id)
	if i < 0 {
		a.chatMu.Unlock()
		return preparedReply{}, "", errChatMissing
	}
	c := a.chats[i]
	c.Messages = append([]ChatMessage{}, c.Messages...)
	ctx := a.chatJobs[id].ctx
	a.chatMu.Unlock()
	if ctx == nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(context.Background(), 15*time.Minute)
		defer cancel()
		ctx = withFingerprintCache(ctx)
	}
	if c.autonomous() {
		ctx = intelligence.WithRequestCounter(ctx, func() { a.persistence.llmRequests.Add(1) })
		ctx = intelligence.WithRequestGate(ctx, func() error { return a.reserveModelRequest(a.modelEmergencyTask(c.AutonomyTask), time.Now()) })
	}
	if c.AutonomyMode == hostAllIn {
		var finish func()
		ctx, finish = a.budget.Task(ctx, "整机自主调查")
		defer finish()
		if e := workload.Checkpoint(ctx, "准备目标调查"); e != nil {
			return preparedReply{}, "", e
		}
	}

	question := ""
	cut := len(c.Messages)
	for j := len(c.Messages) - 1; j >= 0; j-- {
		if c.Messages[j].Role == "user" {
			question, cut = c.Messages[j].Text, j
			break
		}
	}
	history := []map[string]string{}
	for _, m := range c.Messages[max(0, cut-maxChatHistory):cut] {
		if m.Error != "" {
			continue
		}
		text := m.Text
		// What was looked up then, so a follow-up does not start blind.
		for _, check := range m.Checks {
			if !check.Failed {
				text += "\n当时核查过：" + checkToolLabels[check.Tool] + " " + check.Target + "（" + check.Result + "）"
			}
		}
		for _, s := range m.Suggestions {
			text += "\n建议：" + s.Title + "（" + map[string]string{"adopted": "管理员已记录；是否执行以实际回执为准", "dismissed": "管理员未采纳", "open": "尚未决定"}[s.Status] + "）"
		}
		history = append(history, map[string]string{"role": m.Role, "text": text})
	}

	a.recoverChatRequests(c.Refs)
	a.mu.Lock()
	if err := a.chatReadyLocked(); err != nil {
		a.mu.Unlock()
		return preparedReply{}, "", err
	}
	z := newAliaser(c.Aliases, a.loginAccountsLocked())
	payload := a.chatContextLocked(c, z, time.Now().UTC())
	targets := a.chatTargetsLocked(c, z)
	chain := a.chainLocked(purposeAnalysis)
	looking := !a.config.AI.NoInvestigation && a.sensorRoot != ""
	remedies := !c.ReadOnly && a.services != nil && a.services.Available() && a.services.Can("quarantine") && a.sensorRoot != ""
	if remedies {
		a.evidenceRemediesLocked(c, z, targets)
	}
	a.mu.Unlock()
	payload["history"] = history
	payload["question"] = question
	if c.ReadOnly && c.ParentInvestigation != "" {
		payload["previous_investigation"] = map[string]string{"historical_summary": c.PriorConclusion, "scope": "历史结论仅供理解追问；以当前证据为准，不继承任何自主授权或处置建议。"}
	}
	var authority any
	if c.autonomous() {
		var err error
		authority, err = a.autonomyModelContext(c, z)
		if err != nil {
			var classified localChatFailure
			if !errors.As(err, &classified) {
				err = localChatFailure{"autonomy_context_unavailable", "无法确认本次自主调查的授权或脱敏范围；未调用模型。"}
			}
			return preparedReply{}, "", err
		}
	}
	if !c.ReadOnly && a.repairAvailable() {
		payload["repair_feedback"] = a.repairFeedback(z)
		payload["repair_execution"] = map[string]any{"available": true, "approval_required": true, "schema": RepairPlan{Title: "具体修复目标", Workspace: "已核查的业务或安装目录", BackupPaths: []string{"实际备份目标"}, Changes: []RepairChange{{Path: "完整文件路径", Before: "read_file返回的真实SHA256", Edits: []RepairEdit{{Old: "已读取文件中的唯一原文片段", New: "替换后的内容（保留其他行与敏感值）"}}}}, Commands: []RepairCommand{{Argv: []string{"已核实的真实可执行文件绝对路径", "参数"}, CWD: "授权目录", Timeout: 300, Purpose: "此命令的作用"}}, Verify: []RepairCommand{{Argv: []string{"已核实的验证程序绝对路径"}, CWD: "授权目录", Timeout: 60, Purpose: "验证修复结果"}}, RollbackBoundary: "哪些备份文件可恢复；包管理器、数据库迁移及外部副作用需如何处理"}, "instructions": "用户希望你协助修复时，可在suggestions加入repair_plan结构化草案，不能声称已执行。先自行核查真实目录、版本、可信升级来源和服务单元，不猜测安装器或修复版本。changes（整体替换及edits）必须有对应文件的真实before_sha256；仅commands的计划不要求模型另填当前可执行文件SHA256，root预检会计算命令入口身份，但这不证明下载内容或解释器参数中的脚本可信。完整指纹通过file_info按资源预算计算；只读大日志片段不自动计算整文件哈希。哈希超时、未完成或文件变化应具体说明，不能笼统拒绝所有修复。草案会经过root预检磁盘/权限/目标身份、向管理员展示全部修改和命令并单独确认，之后才备份并执行。命令用argv，只有管理员明确看到并同意的计划才可执行；没有足够证据时继续只读核查。软件升级与复杂代码修复均可给出计划，不能因为不在allowed_actions就声称无法协助修复。普通commands字段仍仅展示。"}
	}
	if offer, ok := payload["repair_execution"].(map[string]any); ok {
		offer["container_schema"] = RepairContainerAction{Operation: "stop", ID: "从本机 Docker 证据取得的完整64位容器ID"}
		offer["container_instructions"] = "停止本地 Docker 容器请使用 container_action；backup_paths/changes/commands/restart_units/verify 留空。执行器原生核验状态并提供有条件的恢复运行；无需伪造工作目录或空文件备份。容器停止只是遏制措施。验证命令可填写 expect_stdout，避免将退出码0误当成预期业务状态。"
		if c.AutonomyScope != "" || c.AutonomyMode == hostAllIn {
			payload["autonomy_authorization"] = authority
			offer["approval_required"] = false
			offer["instructions"] = "这是管理员已开启的自主修复任务。按 autonomy_authorization 中的预授权生成真实可执行计划，root 执行器会独立核验并自动执行；不得再要求逐次确认。先调查、取得真实文件哈希及目标证据，不能声称计划已经执行。不在预授权内的操作仅说明所缺能力，不尝试绕过。"
			if c.AutonomyMode == hostAllIn {
				delete(offer, "schema")
				offer["package_schema"] = RepairPlan{Title: "维护升级已安装组件", PackageAction: &RepairPackageAction{Operation: "upgrade", Manager: "auto", Packages: []RepairPackage{{Name: "package工具确认的已安装包名", InstalledVersion: "package工具确认的版本"}}}, RollbackBoundary: "保留配置与执行记录，不承诺包版本降级"}
				offer["service_restart_schema"] = RepairPlan{Title: "有证据需要重启的业务服务", RestartUnits: []string{"service工具确认存在的业务单元.service"}, RollbackBoundary: "纯服务重启不产生文件备份，不能恢复进程内存"}
				offer["container_instructions"] = "容器仅支持container_action.stop，必须先用container_state获取完整真实容器ID。停止是遏制，不等于漏洞修复；不要填写commands、verify或伪造备份。"
				offer["instructions"] = hostAutonomyInstructions
			}
		}
	}
	// What may be quarantined, ended or disabled grows with what the model
	// looks at, so the offer is rebuilt before every call.
	fixed, _ := payload["allowed_actions"].([]map[string]any)
	offer := func() {
		base := append([]map[string]any{}, fixed...)
		if !c.ReadOnly {
			// Replace the static port offer with the options and targets learned
			// by native tools, even when the service/file executor is unavailable.
			kept := base[:0]
			for _, action := range base {
				if action["kind"] != "restrict_port" {
					kept = append(kept, action)
				}
			}
			base = append(kept, networkActionOffers(targets)...)
		}
		if remedies {
			base = append(base, remedyOffers(targets)...)
		}
		if c.autonomous() {
			granted := make([]map[string]any, 0, 1)
			for _, action := range base {
				if c.AutonomyMode == hostAllIn && action["kind"] == "block" {
					granted = append(granted, action)
				}
			}
			base = granted
		}
		payload["allowed_actions"] = base
	}
	offer()

	var out chatReply
	model := ""
	session := chatOutputSession{hostAutonomy: c.AutonomyMode == hostAllIn}
	ask := func(round int) error {
		workload.Release(ctx, true)
		var err error
		out, model, err = session.askContext(ctx, a, chain, payload, round)
		return err
	}
	// The model looks first and answers after: each round it either asks for
	// lookups, which are carried out here and handed back, or concludes.
	checks, results, spent := []ChatCheck{}, []map[string]any{}, 0
	tools := investigationTools()
	if looking && c.AutonomyMode == hostAllIn && c.Component != nil {
		// The package tool reads the published local package inventory. It is
		// not a repository query nor proof of a fix or a running kernel version.
		for _, name := range c.Component.Packages {
			if err := workload.Checkpoint(ctx, "核对本机已采集的软件包"); err != nil {
				return preparedReply{checks: checks}, "", err
			}
			r := checkRequest{Tool: "package", Name: z.text(name)}
			value, check := a.runCheckContext(ctx, r, z, nil)
			check.Origin = "inventory_prefetch"
			check.ObservedAt = time.Now().UTC()
			check.ResultHash = autonomyDigest(value)
			encoded, _ := json.Marshal(value)
			spent += len(encoded)
			if spent > maxCheckBytes {
				check.Result, check.Failed, check.ExecutionFacts = "软件包清单结果超过本轮证据预算", true, nil
				checks = append(checks, check)
				break
			}
			var masked any
			if err := json.Unmarshal([]byte(z.text(string(encoded))), &masked); err != nil {
				return preparedReply{checks: checks}, "", localChatFailure{"autonomy_redaction_failed", "软件包核查未通过脱敏检查，未调用模型"}
			}
			results = append(results, map[string]any{"request": r.describe(), "result": masked, "source": "本机最近采集的软件包清单，不是可升级版本或运行内核证明"})
			checks = append(checks, check)
		}
	}
	if c.ReadOnly {
		tools = nil
		for _, tool := range checkTools {
			if passiveChatTool(tool["tool"]) {
				tools = append(tools, tool)
			}
		}
	}
	for round := 0; ; round++ {
		if looking {
			payload["investigation"] = map[string]any{"tools": tools, "rounds_left": maxCheckRounds - round, "results": results}
		}
		if err := ask(round); err != nil {
			return preparedReply{checks: checks, aliases: z.export(), attempts: session.attempts}, model, err
		}
		if !looking || len(out.Investigate) == 0 || round >= maxCheckRounds {
			break
		}
		for _, request := range out.Investigate {
			if c.ReadOnly && !passiveChatTool(request.Tool) {
				return preparedReply{checks: checks, aliases: z.export(), attempts: session.attempts}, model, localChatFailure{"read_only_tool", "模型请求了只读调查范围以外的工具，未执行该请求。"}
			}
			if e := workload.Checkpoint(ctx, "核查 "+request.Tool); e != nil {
				return preparedReply{checks: checks, aliases: z.export(), attempts: session.attempts}, model, e
			}
			if err := ctx.Err(); err != nil {
				return preparedReply{checks: checks, aliases: z.export(), attempts: session.attempts}, model, err
			}
			result, check := a.runCheckContext(ctx, request, z, func(current ChatCheck) {
				a.chatMu.Lock()
				if i := a.chatIndexLocked(id); i >= 0 {
					a.chats[i].Working = append(append([]ChatCheck{}, checks...), current)
					a.chats[i].Aliases = z.export()
				}
				a.chatMu.Unlock()
			})
			encoded, _ := json.Marshal(result)
			check.ObservedAt = time.Now().UTC()
			check.ResultHash = autonomyDigest(result)
			if sum, ok := result["sha256"].(string); ok && fullSHA(sum) && !check.Failed {
				check.Fingerprint = sum
			}
			if spent += len(encoded); spent > maxCheckBytes {
				result = map[string]any{"error": "本次回答能核查的内容已经用完，请根据已有结果回答"}
				check.Result, check.Failed = "已执行，结果超过本次保存预算，证据不完整", true
			}
			results = append(results, map[string]any{"request": request.describe(), "result": result})
			checks = append(checks, check)
			if !c.ReadOnly {
				a.lookedNetworkTargets(check, targets)
			}
			if remedies && !check.Failed {
				lookedRemedy(request, result, check, z, targets)
			}
			a.chatMu.Lock()
			if i := a.chatIndexLocked(id); i >= 0 {
				a.chats[i].Working = append([]ChatCheck{}, checks...)
				a.chats[i].Aliases = z.export()
			}
			a.chatMu.Unlock()
		}
		offer()
	}
	if err := ctx.Err(); err != nil {
		return preparedReply{checks: checks, aliases: z.export(), attempts: session.attempts}, model, err
	}
	reply := preparedReply{title: clipRunes(strings.Trim(out.Title, " 「」\"'"), 24), text: clipRunes(out.Analysis, 1500), checks: checks, aliases: z.export(), attempts: session.attempts}
	if reply.text == "" {
		if len(checks) > 0 {
			return preparedReply{checks: checks, aliases: z.export(), attempts: session.attempts}, model, chatError("AI 核查之后没有给出结论，请点「重试」")
		}
		return preparedReply{attempts: session.attempts}, model, chatError("模型没有给出分析内容，请点「重试」")
	}
	if c.ReadOnly {
		return reply, model, nil
	}
	for _, s := range out.Suggestions {
		if len(reply.suggestions) >= maxChatSuggestions || strings.TrimSpace(s.Title) == "" {
			continue
		}
		sg := ChatSuggestion{ID: randomOr(s.Title), Title: clipRunes(s.Title, 40), Detail: clipRunes(s.Detail, 400), Status: "open"}
		for _, command := range s.Commands {
			sg.Commands = append(sg.Commands, clipRunes(command, 400))
		}
		if s.Action != nil {
			var why string
			sg.Action, why = resolveChatProposal(*s.Action, targets)
			if why != "" {
				sg.Detail += "\n未生成可执行方案：" + why + "；没有执行任何操作。"
			}
		}
		if s.Repair != nil && a.repairAvailable() {
			sg.Repair = s.Repair
		}
		reply.suggestions = append(reply.suggestions, sg)
	}
	return reply, model, nil
}

type chatListItem struct {
	InvestigationGroup string    `json:"investigation_group,omitempty"`
	Autonomous         bool      `json:"autonomous,omitempty"`
	ID                 string    `json:"id"`
	Title              string    `json:"title"`
	Updated            time.Time `json:"updated"`
	Created            time.Time `json:"created"`
	ObservedAt         time.Time `json:"observed_at,omitzero"`
	Subject            ChatRef   `json:"subject"`
	Pending            bool      `json:"pending"`
	Messages           int       `json:"messages"`
	Last               string    `json:"last"`
	Open               int       `json:"open_suggestions"`
}

// revealed returns the conversation as the local console shows it, with code
// names mapped back to real addresses and accounts.
func revealed(c Conversation) Conversation {
	z := newAliaser(c.Aliases, nil)
	c.Title = z.reveal(c.Title)
	msgs := make([]ChatMessage, len(c.Messages))
	for i, m := range c.Messages {
		m.Text = z.reveal(m.Text)
		sg := make([]ChatSuggestion, len(m.Suggestions))
		for j, s := range m.Suggestions {
			s.Title, s.Detail = z.reveal(s.Title), z.reveal(s.Detail)
			commands := make([]string, len(s.Commands))
			for k, command := range s.Commands {
				commands[k] = z.reveal(command)
			}
			s.Commands = commands
			if s.Action != nil {
				act := *s.Action
				act.Target = z.reveal(act.Target)
				s.Action = &act
			}
			if s.Repair != nil {
				s.Repair = revealRepair(s.Repair, z)
			}
			sg[j] = s
		}
		m.Suggestions = sg
		m.Checks = revealChecks(m.Checks, z)
		msgs[i] = m
	}
	c.Messages = msgs
	c.Working = revealChecks(c.Working, z)
	c.Aliases = nil
	return c
}

func revealChecks(in []ChatCheck, z *aliaser) []ChatCheck {
	if len(in) == 0 {
		return nil
	}
	out := make([]ChatCheck, len(in))
	for i, check := range in {
		check.TargetIDs = append([]string{}, check.TargetIDs...)
		check.Target, check.Result = z.reveal(check.Target), z.reveal(check.Result)
		out[i] = check
	}
	return out
}

func (a *Agent) serveChat(w http.ResponseWriter, r *http.Request, path string) bool {
	if path != "conversations" && !strings.HasPrefix(path, "conversations/") {
		return false
	}
	parts := strings.Split(strings.TrimPrefix(path, "conversations"), "/")[1:]
	switch {
	case len(parts) == 0 && r.Method == http.MethodGet:
		a.chatMu.Lock()
		views := make([]Conversation, 0, len(a.chats))
		for _, c := range a.chats {
			views = append(views, revealed(c))
		}
		duplicates := len(a.duplicateChatsLocked())
		a.chatMu.Unlock()
		a.mu.Lock()
		taskAliases := componentTaskAliases(a.inventory)
		observed := chatAlertTimes(a.state.Alerts)
		a.mu.Unlock()
		items := []chatListItem{}
		var repairJobs []repairExecution
		var repairErr error
		needsRepairs := false
		for _, c := range views {
			for _, m := range c.Messages {
				for _, s := range m.Suggestions {
					needsRepairs = needsRepairs || s.Repair != nil
				}
			}
		}
		if needsRepairs {
			repairJobs, repairErr = a.repairExecutions()
		}
		for _, c := range views {
			rc := c
			if !c.autonomous() && !c.ReadOnly {
				rc = withRepairExecutionSnapshot(a.withOnlyActionExecutions(c), repairJobs, repairErr)
			}
			item := chatListItem{ID: c.ID, Title: rc.Title, Updated: c.Updated, Created: c.Created, ObservedAt: conversationObservedAt(c, observed), Subject: c.Subject, Pending: c.Pending, Messages: len(c.Messages)}
			item.Autonomous = c.autonomous()
			item.InvestigationGroup = aliasedInvestigationGroup(c.AutonomyTask, taskAliases)
			for j := len(rc.Messages) - 1; j >= 0; j-- {
				if rc.Messages[j].Text != "" {
					item.Last = clipRunes(rc.Messages[j].Text, 60)
					break
				}
			}
			for _, m := range rc.Messages {
				for _, s := range m.Suggestions {
					if !item.Autonomous && !c.ReadOnly && s.Status == "open" && (s.Execution == nil || s.Execution.State == "ready" || s.Execution.State == "failed") {
						item.Open++
					}
				}
			}
			items = append(items, item)
		}
		writeAPI(w, map[string]any{"items": items, "duplicates": duplicates})
	case len(parts) == 1 && parts[0] == "tidy" && r.Method == http.MethodPost:
		// Keep the latest conversation of each matter, drop the repeats.
		a.chatMu.Lock()
		before := append([]Conversation{}, a.chats...)
		drop := map[string]bool{}
		for _, id := range a.duplicateChatsLocked() {
			drop[id] = true
		}
		kept := []Conversation{}
		for _, c := range a.chats {
			if !drop[c.ID] {
				kept = append(kept, c)
			}
		}
		a.chats = kept
		err := a.persistChatsLocked()
		if err != nil {
			a.chats = before
		}
		a.chatMu.Unlock()
		if err != nil {
			apiError(w, err)
			return true
		}
		writeAPI(w, map[string]any{"removed": len(drop)})
	case len(parts) == 1 && parts[0] == "preview" && r.Method == http.MethodPost:
		var s ChatSubject
		if err := decodeBody(w, r, &s); err != nil {
			apiError(w, err)
			return true
		}
		a.mu.Lock()
		subject, refs, err := a.subjectRefsLocked(s)
		if err != nil {
			a.mu.Unlock()
			apiError(w, err)
			return true
		}
		ready := a.chatReadyLocked()
		model := ""
		if p, reason := a.providerLocked(purposeAnalysis); reason == "" {
			model = p.Model
		}
		z := newAliaser(nil, a.loginAccountsLocked())
		payload := a.chatContextLocked(Conversation{Subject: subject, Refs: refs, ReadOnly: s.ReadOnly}, z, time.Now().UTC())
		a.mu.Unlock()
		question, err := openingQuestion(s)
		if err != nil {
			apiError(w, err)
			return true
		}
		payload["question"] = z.text(question)
		existing := []map[string]any{}
		a.chatMu.Lock()
		for _, c := range a.chats {
			if !s.ReadOnly && !c.ReadOnly && !c.autonomous() && (sameMatter(c, subject, refs) || subject.Kind == "host" && c.Subject.Kind == "host") {
				existing = append(existing, map[string]any{"id": c.ID, "title": revealed(c).Title, "updated": c.Updated})
			}
		}
		a.chatMu.Unlock()
		problem := ""
		if ready != nil {
			problem = ready.Error()
		}
		writeAPI(w, map[string]any{"subject": subject, "refs": refs, "payload": payload, "model": model, "ready": ready == nil, "problem": problem, "existing": existing})
	case len(parts) == 0 && r.Method == http.MethodPost:
		var s ChatSubject
		if err := decodeBody(w, r, &s); err != nil {
			apiError(w, err)
			return true
		}
		a.mu.Lock()
		subject, refs, err := a.subjectRefsLocked(s)
		if err == nil {
			err = a.chatReadyLocked()
		}
		accounts := a.loginAccountsLocked()
		a.mu.Unlock()
		question := ""
		if err == nil {
			question, err = openingQuestion(s)
		}
		if err != nil {
			apiError(w, err)
			return true
		}
		now := time.Now().UTC()
		// A matter that already has a conversation goes back to it. If it
		// has grown since, the conversation takes in what is new and the
		// assistant looks again.
		if !s.ReadOnly && strings.TrimSpace(s.Question) == "" {
			a.chatMu.Lock()
			if i := a.matchChatLocked(subject, refs); i >= 0 {
				id, again := a.chats[i].ID, false
				if added := mergeRefs(&a.chats[i], refs); added > 0 && len(a.chats[i].Messages) < maxChatMessages && a.beginReplyLocked(i) == nil {
					a.chats[i].Messages = append(a.chats[i].Messages, ChatMessage{ID: randomOr("more" + now.String()), Role: "user", Time: now, Text: "这件事有了新的情况：又多了 " + itoa(added) + " 条相关的告警。请结合它们重新解析。"})
					again = true
				}
				_ = a.persistChatsLocked()
				view := revealed(a.chats[a.chatIndexLocked(id)])
				a.chatMu.Unlock()
				if again {
					go a.runReply(id)
				}
				writeAPI(w, view)
				return true
			}
			a.chatMu.Unlock()
		}
		// The owner may type a real address; it is stored and sent as a code name.
		z := newAliaser(nil, accounts)
		c := Conversation{ID: randomOr(subject.ID + now.String()), Title: subject.Label, Created: now, Updated: now, Subject: subject, Refs: refs, Messages: []ChatMessage{{ID: randomOr("q" + now.String()), Role: "user", Time: now, Text: z.text(question)}}}
		c.Aliases = z.export()
		c.ReadOnly = s.ReadOnly
		if c.Aliases == nil {
			c.Aliases = map[string]string{}
		}
		a.chatMu.Lock()
		if c.ReadOnly && a.manualChatCountLocked() >= maxConversations {
			a.chatMu.Unlock()
			apiError(w, chatError("对话已达保留上限。请先删除不再需要的对话，再新建只读分析。"))
			return true
		}
		a.chats = append([]Conversation{c}, a.chats...)
		if err = a.beginReplyLocked(0); err == nil {
			if err = a.saveChatListLocked(true); err != nil {
				a.chatRunning--
				a.finishChatJobLocked(c.ID)
			}
		}
		if err != nil {
			a.chats = a.chats[1:]
			a.chatMu.Unlock()
			apiError(w, err)
			return true
		}
		view := revealed(a.chats[0])
		a.chatMu.Unlock()
		go a.runReply(c.ID)
		writeAPI(w, view)
	case len(parts) == 1 && r.Method == http.MethodGet:
		a.chatMu.Lock()
		i := a.chatIndexLocked(parts[0])
		if i < 0 {
			a.chatMu.Unlock()
			apiError(w, errChatMissing)
			return true
		}
		view := revealed(a.chats[i])
		if view.autonomous() {
			for _, child := range a.chats {
				if child.ParentInvestigation == view.ID {
					view.FollowupID = child.ID
					break
				}
			}
		}
		a.chatMu.Unlock()
		if view.autonomous() {
			a.mu.Lock()
			view.ObservedAt = conversationObservedAt(view, chatAlertTimes(a.state.Alerts))
			a.mu.Unlock()
			view.Outcome = a.investigationOutcome(view)
			writeAPI(w, view)
		} else {
			writeAPI(w, a.withActionExecutions(view))
		}
	case len(parts) == 2 && parts[1] == "followup" && r.Method == http.MethodPost:
		a.serveInvestigationFollowup(w, r, parts[0])
	case len(parts) == 1 && r.Method == http.MethodPut:
		var body struct {
			Title string `json:"title"`
		}
		if err := decodeBody(w, r, &body); err != nil {
			apiError(w, err)
			return true
		}
		title := clipRunes(body.Title, 24)
		if title == "" {
			apiError(w, chatError("对话名不能为空"))
			return true
		}
		a.chatEdit(w, parts[0], func(c *Conversation) error {
			c.Title, c.Named = newAliaser(c.Aliases, nil).text(title), true
			return nil
		})
	case len(parts) == 1 && r.Method == http.MethodDelete:
		a.chatMu.Lock()
		i := a.chatIndexLocked(parts[0])
		if i < 0 {
			a.chatMu.Unlock()
			apiError(w, errChatMissing)
			return true
		}
		if job, ok := a.chatJobs[parts[0]]; ok {
			job.cancel()
		}
		a.chats = append(a.chats[:i], a.chats[i+1:]...)
		err := a.persistChatsLocked()
		a.chatMu.Unlock()
		if err != nil {
			apiError(w, err)
			return true
		}
		writeAPI(w, map[string]any{"deleted": true})
	case len(parts) == 2 && parts[1] == "cancel" && r.Method == http.MethodPost:
		a.chatMu.Lock()
		i := a.chatIndexLocked(parts[0])
		if i < 0 {
			a.chatMu.Unlock()
			apiError(w, errChatMissing)
			return true
		}
		if job, ok := a.chatJobs[parts[0]]; ok {
			job.cancel()
		}
		a.chatMu.Unlock()
		writeAPI(w, map[string]any{"cancellation_requested": true})
	case len(parts) == 2 && (parts[1] == "messages" || parts[1] == "retry") && r.Method == http.MethodPost:
		text := ""
		if parts[1] == "messages" {
			var body struct {
				Text string `json:"text"`
			}
			if err := decodeBody(w, r, &body); err != nil {
				apiError(w, err)
				return true
			}
			text = strings.TrimSpace(body.Text)
			if text == "" || utf8.RuneCountInString(text) > maxChatInputRunes {
				apiError(w, errChatInput)
				return true
			}
		}
		a.mu.Lock()
		err := a.chatReadyLocked()
		accounts := a.loginAccountsLocked()
		a.mu.Unlock()
		if err != nil {
			apiError(w, err)
			return true
		}
		a.chatMu.Lock()
		i := a.chatIndexLocked(parts[0])
		switch {
		case i < 0:
			err = errChatMissing
		case a.chats[i].Pending:
			err = errChatBusy
		case a.chats[i].autonomous():
			err = localChatFailure{"autonomy_thread_managed", "自主调查由调度器管理；请从当前对象开始独立的只读分析。"}
		case len(a.chats[i].Messages) >= maxChatMessages:
			err = errChatLong
		case text == "" && (len(a.chats[i].Messages) == 0 || a.chats[i].Messages[len(a.chats[i].Messages)-1].Error == ""):
			err = chatError("没有需要重试的回复")
		}
		began := false
		if err == nil {
			err = a.beginReplyLocked(i)
			began = err == nil
		}
		if err == nil && text != "" {
			// The operator may paste a real address; store it as the code name
			// the model already knows so it never leaves the host.
			z := newAliaser(a.chats[i].Aliases, accounts)
			a.chats[i].Messages = append(a.chats[i].Messages, ChatMessage{ID: randomOr(text), Role: "user", Time: time.Now().UTC(), Text: z.text(text)})
			a.chats[i].Aliases = z.export()
		}
		if err == nil {
			err = a.persistChatsLocked()
		}
		if err != nil {
			if began {
				a.chatRunning--
				a.finishChatJobLocked(parts[0])
				if j := a.chatIndexLocked(parts[0]); j >= 0 {
					a.chats[j].Pending = false
				}
			}
			a.chatMu.Unlock()
			apiError(w, err)
			return true
		}
		view := revealed(a.chats[a.chatIndexLocked(parts[0])])
		a.chatMu.Unlock()
		go a.runReply(parts[0])
		writeAPI(w, view)
	case len(parts) == 3 && parts[1] == "suggestions" && r.Method == http.MethodPost:
		var body struct {
			Status string `json:"status"`
			Note   string `json:"note"`
		}
		if err := decodeBody(w, r, &body); err != nil {
			apiError(w, err)
			return true
		}
		if body.Status != "adopted" && body.Status != "dismissed" && body.Status != "open" {
			apiError(w, chatError("建议状态无效"))
			return true
		}
		a.chatEdit(w, parts[0], func(c *Conversation) error {
			if c.autonomous() || c.ReadOnly {
				return chatError("此处是调查记录，不能把历史建议改成已处理或已执行")
			}
			for mi := range c.Messages {
				for si := range c.Messages[mi].Suggestions {
					s := &c.Messages[mi].Suggestions[si]
					if s.ID == parts[2] {
						if body.Status == "open" && (s.Action != nil || s.Repair != nil) {
							return chatError("修改建议状态不能撤销系统处置；请使用真实回执对应的恢复操作")
						}
						s.Status, s.Note, s.Decided = body.Status, clipRunes(body.Note, 200), time.Now().UTC()
						return nil
					}
				}
			}
			return chatError("建议不存在")
		})
	default:
		http.NotFound(w, r)
	}
	return true
}

func (a *Agent) chatEdit(w http.ResponseWriter, id string, edit func(*Conversation) error) {
	a.mu.Lock()
	replay := a.status.Replay
	a.mu.Unlock()
	if replay {
		apiError(w, errChatReplay)
		return
	}
	a.chatMu.Lock()
	defer a.chatMu.Unlock()
	i := a.chatIndexLocked(id)
	if i < 0 {
		apiError(w, errChatMissing)
		return
	}
	next := a.chats[i]
	next.Messages = append([]ChatMessage{}, next.Messages...)
	for mi := range next.Messages {
		next.Messages[mi].Suggestions = append([]ChatSuggestion{}, next.Messages[mi].Suggestions...)
	}
	if err := edit(&next); err != nil {
		apiError(w, err)
		return
	}
	prev := a.chats[i]
	a.chats[i] = next
	if err := a.persistChatsLocked(); err != nil {
		a.chats[a.chatIndexLocked(id)] = prev
		apiError(w, err)
		return
	}
	writeAPI(w, revealed(a.chats[a.chatIndexLocked(id)]))
}

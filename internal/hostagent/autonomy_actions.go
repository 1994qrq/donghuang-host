package hostagent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

type autonomousServiceController interface {
	AutonomyAvailable() bool
	SubmitAutonomous(context.Context, string, map[string]any) error
	AutonomyReceipt(string) (map[string]any, error)
}
type autonomousServiceQueue interface {
	AutonomyPending(string, string, string, string) bool
}
type autonomousServiceAbsence interface {
	AutonomyMissing(string) bool
}
type autonomousServicePaths struct {
	Version  int    `json:"autonomous_authorization_version"`
	Spool    string `json:"autonomous_spool"`
	Receipts string `json:"durable_receipts_path"`
}

func (c spoolController) autonomyPaths() (autonomousServicePaths, error) {
	var p autonomousServicePaths
	b, e := readLimited(c.marker, 256<<10)
	if e != nil || json.Unmarshal(b, &p) != nil || p.Version != 1 || !filepath.IsAbs(p.Spool) || !filepath.IsAbs(p.Receipts) || filepath.Clean(p.Spool) == filepath.Clean(c.dir) {
		return p, errors.New("执行器未提供独立自主请求目录和持久回执协议")
	}
	return p, nil
}
func (c spoolController) AutonomyAvailable() bool {
	_, e := c.autonomyPaths()
	return e == nil && c.Available()
}
func (c spoolController) SubmitAutonomous(ctx context.Context, id string, request map[string]any) error {
	if !repairID(id) {
		return errors.New("自主服务作业ID无效")
	}
	if e := ctx.Err(); e != nil {
		return e
	}
	p, e := c.autonomyPaths()
	if e != nil {
		return e
	}
	if request["origin"] != "autonomous" || request["authorization"] == nil {
		return errors.New("自主服务请求缺少授权信封")
	}
	fields := map[string]any{}
	for k, v := range request {
		fields[k] = v
	}
	fields["id"] = id
	b, e := json.Marshal(fields)
	if e != nil {
		return e
	}
	if len(b) > 64<<10 {
		return errors.New("自主服务请求过大")
	}
	if e = os.MkdirAll(p.Spool, 0700); e != nil {
		return e
	}
	target := filepath.Join(p.Spool, id+".json")
	if existing, e := readLimited(target, 64<<10); e == nil {
		if bytes.Equal(existing, b) {
			return nil
		}
		return errors.New("同一作业ID的请求内容不一致")
	}
	if _, e := os.Stat(filepath.Join(p.Receipts, id, "receipt.json")); e == nil {
		return errors.New("此作业已有持久回执，不重新提交")
	}
	tmp := filepath.Join(p.Spool, id+".tmp")
	f, e := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return e
	}
	_, e = f.Write(b)
	if e == nil {
		e = f.Sync()
	}
	closeErr := f.Close()
	if e == nil {
		e = closeErr
	}
	if e != nil {
		_ = os.Remove(tmp)
		return e
	}
	if e = os.Rename(tmp, target); e != nil {
		_ = os.Remove(tmp)
		return e
	}
	// Never delete a request on timeout and never fall back to the manual spool.
	return nil
}
func (c spoolController) AutonomyReceipt(id string) (map[string]any, error) {
	if !repairID(id) {
		return nil, errors.New("自主作业ID无效")
	}
	p, e := c.autonomyPaths()
	if e != nil {
		return nil, e
	}
	b, e := readLimited(filepath.Join(p.Receipts, id, "receipt.json"), 256<<10)
	if e != nil {
		return nil, e
	}
	var r map[string]any
	if json.Unmarshal(b, &r) != nil || r["id"] != id || r["origin"] != "autonomous" {
		return nil, errors.New("自主服务持久回执无效")
	}
	return r, nil
}

// Pending=false also covers unreadable or malformed queues. Only this separate
// filesystem check can establish confirmed absence for an unknown closure.
func (c spoolController) AutonomyMissing(id string) bool {
	if !repairID(id) {
		return false
	}
	p, e := c.autonomyPaths()
	if e != nil {
		return false
	}
	for _, dir := range []string{p.Spool, p.Receipts} {
		info, e := os.Stat(dir)
		if e != nil || !info.IsDir() {
			return false
		}
	}
	_, spoolError := os.Lstat(filepath.Join(p.Spool, id+".json"))
	_, receiptError := os.Lstat(filepath.Join(p.Receipts, id, "receipt.json"))
	_, jobError := os.Lstat(filepath.Join(p.Receipts, id))
	return os.IsNotExist(spoolError) && os.IsNotExist(receiptError) && os.IsNotExist(jobError)
}

func (a *Agent) autonomyServiceAvailable() bool {
	a.mu.Lock()
	controller := a.services
	a.mu.Unlock()
	c, ok := controller.(autonomousServiceController)
	return ok && c.AutonomyAvailable()
}
func (c spoolController) AutonomyPending(id, policySHA, revision, caseKey string) bool {
	if !repairID(id) {
		return false
	}
	p, e := c.autonomyPaths()
	if e != nil {
		return false
	}
	b, e := readLimited(filepath.Join(p.Spool, id+".json"), 64<<10)
	if e != nil {
		return false
	}
	var request struct {
		ID            string `json:"id"`
		Origin        string `json:"origin"`
		Authorization struct {
			Version   int    `json:"version"`
			Mode      string `json:"mode"`
			PolicySHA string `json:"policy_sha256"`
			Revision  string `json:"control_revision"`
			CaseKey   string `json:"case_key"`
		} `json:"authorization"`
	}
	if json.Unmarshal(b, &request) != nil {
		return false
	}
	return request.ID == id && request.Origin == "autonomous" && request.Authorization.Version == 1 && request.Authorization.Mode == hostAllIn && request.Authorization.PolicySHA == policySHA && request.Authorization.Revision == revision && request.Authorization.CaseKey == caseKey
}

type autonomyActionBinding struct {
	Service *StoppedService  `json:"service,omitempty"`
	File    *QuarantinedFile `json:"file,omitempty"`
	Unit    *DisabledUnit    `json:"unit,omitempty"`
}

// breachAlertKinds are observations that someone is already acting on this
// host, not that something about it changed. Only these may authorise a
// destructive autonomous action.
//
// A change notification — a new autostart entry, a rewritten file, a timer
// appearing — says a change happened and nothing more. The detector says so
// itself ("需核对是否为授权变更", "未确认写入者时不做归因"). Treating one as an
// intrusion stopped a customer's own game service and then disabled the
// recovery timer they added minutes later, both called attacker work.
var breachAlertKinds = map[string]bool{
	"web_shell":                    true,
	"ssh_success_after_failures":   true,
	"ssh_success_after_spray":      true,
	"service_login_after_failures": true,
}

// autonomousDestructive lists actions that take something away from the host
// while it is in use. Each needs evidence that someone is already active.
func autonomousDestructive(kind string) bool {
	switch kind {
	case "stop_service", "disable_unit", "kill_process", "quarantine_file":
		return true
	}
	return false
}

// autonomousServiceImpact lists the actions that make the host stop serving
// somebody: closing a port to visitors, throttling it, stopping the program
// behind it or taking it out of the boot set. None of them may be taken on the
// system's own judgement, whatever the evidence says.
//
// The reasoning that closes a port is the same reasoning that closed an frp
// reverse-proxy entry point a customer was using every day: "this is exposed"
// is a property of the design, not of an attack. The same judgement stopped a
// customer's own game service. Blocking the source that is doing the probing
// costs one address; closing the port costs every legitimate visitor, and only
// the owner can know which of the two they would rather have.
func autonomousServiceImpact(kind string) bool {
	switch kind {
	case "restrict_port", "limit_rate", "stop_service", "disable_unit":
		return true
	}
	return false
}

// Owner decisions cannot be delegated by a model suggestion, a standing host
// grant, or a freshly read tool result. Emergency containment has its own gate.
func autonomyNeedsOwner(kind string) bool {
	switch kind {
	case "release", "release_port", "restore_file", "start_service", "enable_unit", "quarantine_file", "kill_process", "container_stop", "service_restart":
		return true
	}
	return autonomousServiceImpact(kind)
}

// breachAuthorisedLocked reports whether this case's own alert is evidence
// that someone is already active, at high or critical severity. A case the
// scheduler raised outside an alert (inventory, packages) never qualifies.
func (a *Agent) breachAuthorisedLocked(x *autonomyCase) bool {
	id := strings.TrimPrefix(x.TaskID, "alert:")
	if id == x.TaskID || id == "" {
		return false
	}
	for _, alert := range a.state.Alerts {
		if alert.ID != id {
			continue
		}
		return breachAlertKinds[alert.Kind] && alertSeverity(alert.Severity) >= alertSeverity("high")
	}
	return false
}

// outageOnlyLocked reports that every thing this case is acting on is an
// error burst, and nothing else in the retained record connects the source to
// an attack.
//
// An error burst is 20 responses of 4xx or 5xx from one address in a minute.
// It is a question, not an answer: "需区分扫描与服务故障" — a burst of 500s
// means the host is failing. One client spent a day on /v1/chat/completions
// collecting 984 of our own 503s and was banned eleven times for it, each
// reason naming the outage as the thing to blame it for.
func (a *Agent) outageOnlyLocked(x *autonomyCase) bool {
	id := strings.TrimPrefix(x.TaskID, "alert:")
	if id == x.TaskID || id == "" {
		return false
	}
	for _, alert := range a.state.Alerts {
		if alert.ID != id {
			continue
		}
		if alert.Kind != "web_error_burst" {
			return false
		}
		// The burst is the trigger; another retained record against the same
		// address is independent evidence and stands on its own.
		for _, other := range a.state.Alerts {
			if other.ID != alert.ID && other.Source == alert.Source && attackShaped(other.Kind) {
				return false
			}
		}
		return true
	}
	return false
}

// attackShaped lists the kinds that describe an attempt rather than a symptom
// on the host. A 503 is never on this list.
func attackShaped(kind string) bool {
	switch kind {
	case "web_probe", "web_recon", "web_honeypot",
		"web_login_failure", "ssh_bruteforce", "ssh_spray", "port_scan",
		"service_auth_attack":
		return true
	}
	return false
}

func (a *Agent) observationOnlyCaseLocked(task string) bool {
	id, ok := strings.CutPrefix(task, "alert:")
	if !ok {
		return false
	}
	for _, v := range a.state.Alerts {
		if v.ID == id || stringIn(v.MemberIDs, id) {
			return v.Kind == "web_exposure_local" || v.Kind == "web_exposure_read" || v.Kind == "web_upload_script" || v.Kind == "service_connect" || v.Kind == "web_blind_probe" || v.Kind == "web_response_pattern" || v.Pattern == "recon_upload"
		}
	}
	// A retired alert cannot authorize a new change either.
	return true
}

func autonomyActionEvidence(action ChatAction, checks []ChatCheck, now time.Time) bool {
	for _, c := range checks {
		if c.Failed || c.Running || c.ObservedAt.IsZero() || c.ObservedAt.After(now) || now.Sub(c.ObservedAt) > 2*time.Minute {
			continue
		}
		f := c.ExecutionFacts
		if f == nil {
			continue
		}
		switch action.Kind {
		case "release":
			if (c.Tool == "events" || c.Tool == "logins") && action.Source != "" && slices.Contains(f.Sources, canonicalIP(action.Source)) {
				return true
			}
		case "restrict_port", "limit_rate", "release_port":
			if (c.Tool == "listeners" || c.Tool == "port_probe") && action.Port > 0 && slices.Contains(f.Ports, action.Port) {
				return true
			}
		case "stop_service", "start_service", "disable_unit", "enable_unit":
			if c.Tool == "service" && action.Unit != "" && f.Unit == action.Unit && f.Exists != nil && *f.Exists && f.Running != nil {
				return true
			}
		case "quarantine_file":
			if (c.Tool == "read_file" || c.Tool == "file_info") && action.Path != "" && c.Target == action.Path && fullSHA(c.Fingerprint) {
				return true
			}
		case "restore_file":
			if c.Tool == "file_info" && action.Path != "" && c.Target == action.Path && f.Exists != nil {
				return true
			}
		case "kill_process":
			if c.Tool == "process" && action.PID > 1 && f.PID == action.PID && f.Running != nil && *f.Running && f.StartTicks != "" && f.Executable != "" {
				return true
			}
		}
	}
	return false
}

func (a *Agent) consumeAutonomyActionLocked(x *autonomyCase, c autonomyControl, p autonomyPolicy, conversation Conversation, s ChatSuggestion, checks []ChatCheck, now time.Time) {
	action := *s.Action
	if autonomyNeedsOwner(action.Kind) {
		x.State, x.Detail = "needs_owner", "影响业务或撤销防护的操作须由管理员逐次确认；模型建议与整机授权不能代替此次确认"
		return
	}
	if !a.hostCapabilityAvailable(p, action.Kind) {
		x.State, x.Detail = "unsupported", "执行器当前未发布可用的此项自主能力"
		return
	}
	if !slices.Contains([]string{"block", "release", "restrict_port", "release_port", "limit_rate", "stop_service", "start_service", "quarantine_file", "restore_file", "kill_process", "enable_unit"}, action.Kind) {
		x.State, x.Detail = "unsupported", "此建议不属于已接入的自主执行动作"
		return
	}
	// A burst of server errors is the host failing, not the visitor attacking.
	// Banning for it punishes whoever was calling while the backend was down.
	a.mu.Lock()
	outageOnly := action.Kind == "block" && a.outageOnlyLocked(x)
	breachRequired := autonomousDestructive(action.Kind) && !a.breachAuthorisedLocked(x)
	a.mu.Unlock()
	if outageOnly {
		x.State, x.Detail = "needs_owner", "触发记录只有同一来源遇到大量错误响应，而错误来自本机后端；这是服务故障，不是对方在攻击，封禁只会挡住正常调用"
		return
	}
	// The automatic path has always refused to ban a private source, because
	// in a web log such an address is a reverse proxy or a container bridge
	// standing in front of the real visitors. The autonomous path had no such
	// guard and could ban the local proxy itself.
	if action.Kind == "block" {
		if ip, err := netip.ParseAddr(action.Source); err == nil && privateSource(ip) {
			x.State, x.Detail = "needs_owner", "来源是内网地址，多半是反向代理、容器网络或本机自身；自动封禁会连带挡住正常访客，须由管理员确认"
			return
		}
	}
	// Anything that would stop the host serving other people, or take a
	// service away from its owner, stays the owner's decision — even when the
	// evidence is convincing. Autonomous work protects by removing the source
	// that is attacking (block, release) and by recording what changed; it
	// never narrows a port or parks a service on its own.
	if autonomousServiceImpact(action.Kind) {
		x.State, x.Detail = "needs_owner", "限制端口或停止服务会连带影响所有正常访客和业务，只能由管理员确认；自主处置只封触发来源的地址"
		return
	}
	// Removing something the host is using needs proof that someone already
	// got in. A newly created file, timer or cron entry is a change to review,
	// not a breach, and must never be enough on its own.
	if breachRequired {
		x.State, x.Detail = "needs_owner", "触发记录只说明发生了变化，没有证据表明已经有人进入或正在执行；"+action.Kind+" 须由管理员确认"
		return
	}
	// Resolve missing service identity from the same real asset referenced by
	// the suggestion; never accept a unit invented by a model.
	if action.Kind == "stop_service" && action.Unit == "" {
		a.mu.Lock()
		action.Unit = a.assetUnitLocked(action.AssetID)
		a.mu.Unlock()
	}
	var sourceEvidence []string
	if action.Kind == "block" {
		var err error
		sourceEvidence, err = a.autonomySourceEvidence(action.Source, checks, now)
		if err != nil {
			x.State, x.Detail = "no_action", err.Error()
			return
		}
		for _, prior := range a.autonomy.Cases {
			if prior.ID != x.ID && prior.Action != nil && prior.Action.Kind == "block" && canonicalIP(prior.Action.Source) == canonicalIP(action.Source) && (prior.State == "submitting" || prior.State == "submitted" || prior.State == "uncertain") {
				x.State, x.Detail = "no_action", "同一来源已有提交中或待核对的处置，复用原案件，不并发重复执行"
				return
			}
		}
	} else if !autonomyActionEvidence(action, checks, now) {
		x.State, x.Detail = "incomplete", "动作目标缺少最近2分钟的匹配工具证据，未执行"
		return
	}
	r := requestForChatAction(action)
	r.ConversationID, r.SuggestionID = conversation.ID, s.ID
	r.Reason = "整机自主授权：" + clipRunes(s.Detail, 350)
	if !r.Permanent && r.TTL == 0 {
		r.TTL = 600
	}
	r.LinkRelated = true
	if r.Kind == "limit_rate" && r.RatePerSecond == 0 {
		r.RatePerSecond = 50
	}
	if isRemedyAction(r.Kind) {
		r.LinkRelated = false
	}
	x.EvidenceSHA = autonomyDigest(checks)
	identity := []any{hostAllIn, p.SHA, r.Kind, r.Source, r.AssetID, r.Path, r.PID, r.Unit, r.RestrictionID, r.QuarantineID}
	if r.Kind == "block" {
		identity = append(identity, sourceEvidence)
	} else {
		for _, check := range checks {
			identity = append(identity, check.Tool, check.Target, check.ResultHash)
		}
	}
	x.CaseKey = autonomyDigest(identity)
	if a.autonomyCaseWasClosedUnknown(x.CaseKey) {
		x.State, x.Detail = "blocked", "相同操作已有未知结案记录，禁止自动重放"
		return
	}
	for _, prior := range a.autonomy.Cases {
		if prior.ID != x.ID && prior.CaseKey == x.CaseKey && prior.JobID != "" {
			x.State, x.Detail = "blocked", "相同证据与动作已有持久作业，不重复执行"
			return
		}
	}
	if e := a.reserveAutonomyCaseLocked(x, p, now); e != nil {
		x.State, x.Detail = "blocked", e.Error()
		return
	}
	x.OperationKind, x.JobID, x.State, x.Action = "action", randomOr(x.ID+"action"), "submitting", &r
	x.Detail = "已持久记录动作意图，后台核对当前授权、目标与影响"
	if a.saveAutonomyLocked() != nil {
		x.State, x.JobID = "not_submitted", ""
		return
	}
	copy := *x
	a.autonomyActionsRunning.Store(x.JobID, true)
	go a.runAutonomyAction(copy, checks)
}

func (a *Agent) finishAutonomyAction(id string, state, detail string, receipt *ActionReceipt, native map[string]any) {
	a.autonomyMu.Lock()
	defer a.autonomyMu.Unlock()
	for i := range a.autonomy.Cases {
		x := &a.autonomy.Cases[i]
		if x.ID != id {
			continue
		}
		if x.State == "closed_unknown" {
			a.finishClosedAutonomyActionLocked(x, state, detail, receipt, native)
			return
		}
		x.State, x.Detail, x.Updated = state, detail, time.Now().UTC()
		if receipt == nil && native == nil && (state == "stopped" || state == "blocked" || state == "incomplete" || state == "unsupported" || state == "not_submitted") {
			x.JobID = ""
		}
		x.ActionReceipt, x.NativeReceipt = receipt, compactAutonomyReceipt(native)
		if native != nil {
			x.Verified = native["verified"] == true
		}
		_ = a.saveAutonomyLocked()
		return
	}
	for jobID, caseID := range a.autonomy.UnknownWatches {
		if caseID != id {
			continue
		}
		x, e := a.readArchivedUnknownLocked(caseID, jobID)
		if e == nil {
			a.clearUnknownWatchErrorLocked(jobID, false)
			a.finishClosedAutonomyActionLocked(&x, state, detail, receipt, native)
		} else {
			a.recordUnknownWatchErrorLocked(jobID, false)
			_ = a.saveAutonomyLocked()
		}
		return
	}
}

func (a *Agent) finishClosedAutonomyActionLocked(x *autonomyCase, state, detail string, receipt *ActionReceipt, native map[string]any) {
	x.ActionReceipt, x.NativeReceipt = receipt, compactAutonomyReceipt(native)
	x.LateReceiptState, x.Updated = state, time.Now().UTC()
	if state == "succeeded" || state == "failed" {
		x.LateReceiptAt = x.Updated
	}
	if state == "failed" && native["effect"] == "unknown" && native["result_known"] == false {
		x.ObservationEndedAt = x.Updated
		x.ObservationEndReason = "root服务作业已终止，执行失败且实际影响未知；继续保留原证据，不重复执行"
	}
	x.Detail = "按未知结案记录保留；之后收到执行回执（不代表原风险已消除）：" + clipRunes(detail, 600)
	x.Verified = false
	_ = a.saveClosedAutonomyCaseLocked(x)
}

func (a *Agent) runAutonomyAction(x autonomyCase, checks []ChatCheck) {
	defer a.autonomyActionsRunning.Delete(x.JobID)
	if e := a.beginUpdateWork(); e != nil {
		a.finishAutonomyAction(x.ID, "not_submitted", "升级进行中，动作未开始；不会向执行器提交", nil, nil)
		return
	}
	defer a.endUpdateWork()
	a.autonomyGate.RLock()
	locked := true
	defer func() {
		if locked {
			a.autonomyGate.RUnlock()
		}
	}()
	p, c, e := a.liveHostAuthorization(x, time.Now())
	if e != nil {
		a.autonomyGate.RUnlock()
		locked = false
		a.finishAutonomyAction(x.ID, "stopped", e.Error(), nil, nil)
		return
	}
	r := *x.Action
	if !a.hostCapabilityAvailable(p, r.Kind) {
		a.autonomyGate.RUnlock()
		locked = false
		a.finishAutonomyAction(x.ID, "unsupported", "执行器能力已不可用，动作未开始", nil, nil)
		return
	}
	r.autonomous, r.autonomousJobID = true, x.JobID
	validEvidence := true
	if r.Kind == "block" {
		r.autonomousEventIDs, e = a.autonomySourceEvidence(r.Source, checks, time.Now())
		validEvidence = e == nil
	} else {
		validEvidence = autonomyActionEvidence(ChatAction{Kind: r.Kind, Source: r.Source, AssetID: r.AssetID, Port: r.Port, Unit: r.Unit, Path: r.Path, PID: r.PID}, checks, time.Now())
	}
	if !validEvidence {
		a.autonomyGate.RUnlock()
		locked = false
		a.finishAutonomyAction(x.ID, "incomplete", "执行前实时证据已过期，未执行", nil, nil)
		return
	}
	preview := a.PreviewAction(r)
	if !preview.Allowed {
		a.autonomyGate.RUnlock()
		locked = false
		a.finishAutonomyAction(x.ID, "blocked", preview.Reason, nil, nil)
		return
	}
	r.PreviewToken = preview.PreviewToken
	if !isServiceAction(r.Kind) && !isRemedyAction(r.Kind) {
		// Authorization is checked again immediately before the trusted Go nft
		// executor. Its existing management-source, identity and rollback guards
		// remain authoritative; no new raw firewall shell is introduced.
		if _, _, e = a.liveHostAuthorization(x, time.Now()); e != nil {
			a.autonomyGate.RUnlock()
			locked = false
			a.finishAutonomyAction(x.ID, "stopped", e.Error(), nil, nil)
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		a.mu.Lock()
		var runner CommandRunner
		if a.firewall != nil {
			runner = a.firewall.Runner
		}
		a.mu.Unlock()
		receipt, err := a.PerformAction(ctx, r, preview.Revision, runner)
		cancel()
		a.autonomyGate.RUnlock()
		locked = false
		state := "succeeded"
		if receipt.Status == "pending" || receipt.Status == "uncertain" {
			state = "uncertain"
		} else if err != nil && receipt.Status == "applied" {
			state = "uncertain"
		} else if err != nil || receipt.Status != "applied" {
			state = "failed"
		}
		detail := receipt.Detail
		if detail == "" && err != nil {
			detail = err.Error()
		}
		a.finishAutonomyAction(x.ID, state, detail, &receipt, nil)
		return
	}
	a.processMu.Lock()
	var fields map[string]any
	binding := &autonomyActionBinding{}
	if isServiceAction(r.Kind) {
		a.mu.Lock()
		current, target := a.previewServiceLocked(r)
		a.mu.Unlock()
		if !current.Allowed || current.Revision != preview.Revision {
			a.processMu.Unlock()
			a.autonomyGate.RUnlock()
			locked = false
			a.finishAutonomyAction(x.ID, "blocked", "服务目标在预览后变化", nil, nil)
			return
		}
		binding.Service = &target
		fields = map[string]any{"action": "stop", "unit": target.Unit}
		if r.Kind == "start_service" {
			fields["action"] = "start"
		}
	}
	if isRemedyAction(r.Kind) {
		current, plan := a.previewRemedy(r)
		if !current.Allowed || current.Revision != preview.Revision || current.PreviewToken != r.PreviewToken || !autonomyRemedyMatchesEvidence(r, plan.fields, checks) {
			a.processMu.Unlock()
			a.autonomyGate.RUnlock()
			locked = false
			a.finishAutonomyAction(x.ID, "blocked", "处置目标在取证或预览后变化", nil, nil)
			return
		}
		fields = plan.fields
		binding.File = &plan.file
		binding.Unit = &plan.unit
	}
	a.mu.Lock()
	controller, ok := a.services.(autonomousServiceController)
	a.mu.Unlock()
	if !ok || !controller.AutonomyAvailable() {
		a.processMu.Unlock()
		a.autonomyGate.RUnlock()
		locked = false
		a.finishAutonomyAction(x.ID, "unsupported", "服务助手未提供独立自主请求与持久回执，未执行", nil, nil)
		return
	}
	if _, _, e = a.liveHostAuthorization(x, time.Now()); e != nil {
		a.processMu.Unlock()
		a.autonomyGate.RUnlock()
		locked = false
		a.finishAutonomyAction(x.ID, "stopped", e.Error(), nil, nil)
		return
	}
	fields["id"], fields["time"], fields["origin"] = x.JobID, x.Created.Format(time.RFC3339), "autonomous"
	fields["authorization"] = map[string]any{"version": 1, "mode": hostAllIn, "host_id": p.Policy.HostID, "policy_sha256": p.SHA, "authority_generation": p.Policy.Generation, "control_revision": c.Revision, "case_key": x.CaseKey, "evidence_sha256": x.EvidenceSHA, "evidence_at": oldestAutonomyEvidence(checks).Unix()}
	a.processMu.Unlock()
	a.autonomyMu.Lock()
	saved := false
	for i := range a.autonomy.Cases {
		record := &a.autonomy.Cases[i]
		if record.ID == x.ID {
			record.ActionFields, record.ActionBinding, record.ActionPreview = fields, binding, &preview
			saved = a.saveAutonomyLocked() == nil
			break
		}
	}
	a.autonomyMu.Unlock()
	if !saved {
		a.autonomyGate.RUnlock()
		locked = false
		a.finishAutonomyAction(x.ID, "not_submitted", "具体目标绑定未能保存，未提交服务动作", nil, nil)
		return
	}
	e = controller.SubmitAutonomous(context.Background(), x.JobID, fields)
	a.autonomyGate.RUnlock()
	locked = false
	if e != nil {
		a.finishAutonomyAction(x.ID, "uncertain", "服务动作提交未确认，不删除请求或重放："+e.Error(), nil, nil)
		return
	}
	a.finishAutonomyAction(x.ID, "submitted", "已提交独立自主服务队列，等待root的持久执行回执", nil, nil)
}

func oldestAutonomyEvidence(checks []ChatCheck) time.Time {
	var at time.Time
	for _, c := range checks {
		if at.IsZero() || c.ObservedAt.Before(at) {
			at = c.ObservedAt
		}
	}
	return at
}
func autonomyRemedyMatchesEvidence(r ActionRequest, fields map[string]any, checks []ChatCheck) bool {
	for _, c := range checks {
		if r.Kind == "quarantine_file" && c.Target == r.Path && c.Fingerprint != "" && fields["sha256"] == c.Fingerprint {
			return true
		}
		f := c.ExecutionFacts
		if (r.Kind == "disable_unit" || r.Kind == "enable_unit") && f != nil && f.Exists != nil && *f.Exists && f.Unit == r.Unit && fields["unit"] == f.Unit {
			return true
		}
		if r.Kind == "restore_file" && r.QuarantineID != "" && fields["quarantine_id"] == r.QuarantineID && c.Target == r.Path && f != nil && f.Exists != nil && !*f.Exists {
			return true
		}
		if r.Kind == "kill_process" && f != nil && f.PID == r.PID && fields["start_ticks"] == f.StartTicks && strings.TrimSuffix(f.Executable, " (deleted)") == strings.TrimSuffix(fieldString(fields, "exe"), " (deleted)") {
			return true
		}
	}
	return false
}
func fieldString(fields map[string]any, key string) string { v, _ := fields[key].(string); return v }

func (a *Agent) autonomyRecoveryTargetsLocked(targets map[string]ChatAction, z *aliaser) {
	for source, expires := range a.state.ManualBlocks {
		if len(targets) >= 60 {
			break
		}
		if expires.IsZero() || expires.After(time.Now()) {
			targets[z.ip(source)] = ChatAction{Source: source}
		}
	}
	for id, r := range a.state.PortRestrictions {
		if len(targets) >= 60 {
			break
		}
		if portRestrictionActive(r, time.Now()) {
			targets["restriction:"+id] = ChatAction{RestrictionID: id, AssetID: r.AssetID, Port: r.Port, Protocol: r.Protocol}
		}
	}
	for unit, r := range a.state.Sensors.Stopped {
		if len(targets) >= 60 {
			break
		}
		targets[z.text("stopped:"+unit)] = ChatAction{Unit: unit, AssetID: r.AssetID}
	}
	for id, r := range a.state.Sensors.Quarantine {
		if len(targets) >= 60 {
			break
		}
		targets["quarantine:"+id] = ChatAction{QuarantineID: id, Path: r.Path}
	}
	for unit := range a.state.Sensors.Disabled {
		if len(targets) >= 60 {
			break
		}
		targets[z.text("disabled:"+unit)] = ChatAction{Unit: unit}
	}
}

// Returns true for an unresolved action. It never resubmits, even if a request
// disappeared between a crash and receipt publication.
func (a *Agent) reconcileAutonomyActionLocked(x *autonomyCase, now time.Time) bool {
	if _, busy := a.autonomyActionsRunning.Load(x.JobID); busy {
		return true
	}
	if x.Action == nil {
		x.State, x.Detail = "uncertain", "自主动作请求缺失，不能重放"
		return true
	}
	if !isServiceAction(x.Action.Kind) && !isRemedyAction(x.Action.Kind) {
		a.mu.Lock()
		var found *ActionReceipt
		for _, r := range a.state.Actions {
			if r.ID == x.JobID {
				copy := r
				found = &copy
				break
			}
		}
		a.mu.Unlock()
		if found == nil || found.Status == "pending" || found.Status == "uncertain" {
			x.State, x.Detail = "uncertain", "网络动作回执尚未确认，不自动重复执行"
			return true
		}
		x.ActionReceipt, x.Updated = found, now
		x.State = "failed"
		if found.Status == "applied" {
			x.State = "succeeded"
		}
		x.Detail = found.Detail
		_ = a.saveAutonomyLocked()
		return false
	}
	a.mu.Lock()
	controller, ok := a.services.(autonomousServiceController)
	a.mu.Unlock()
	if !ok {
		x.Detail = "等待支持持久回执的服务助手恢复"
		return true
	}
	receipt, e := controller.AutonomyReceipt(x.JobID)
	if e != nil {
		if pending, ok := controller.(autonomousServiceQueue); ok && pending.AutonomyPending(x.JobID, x.PolicySHA, x.ControlRevision, x.CaseKey) {
			if x.State != "submitted" || x.Detail != "自主服务请求已落盘，等待root执行器接收；尚未执行确认" {
				x.State, x.Detail, x.Updated = "submitted", "自主服务请求已落盘，等待root执行器接收；尚未执行确认", now
				_ = a.saveAutonomyLocked()
			}
			return true
		}
		x.State, x.Detail = "uncertain", "服务执行回执尚不可读；保留作业，不重放"
		return true
	}
	state, _ := receipt["state"].(string)
	if state != "succeeded" && state != "failed" && state != "unknown" {
		x.NativeReceipt = compactAutonomyReceipt(receipt)
		x.State = "submitted"
		x.Detail = "等待服务执行器完成已接受的有限步骤"
		return true
	}
	if receipt["policy_sha256"] != x.PolicySHA || receipt["control_revision"] != x.ControlRevision || receipt["case_key"] != x.CaseKey {
		x.State, x.Detail = "uncertain", "服务回执的授权绑定不一致"
		return true
	}
	if state == "unknown" {
		x.NativeReceipt = compactAutonomyReceipt(receipt)
		x.State, x.Detail = "uncertain", "服务执行器报告结果未知；保留证据，不自动重放"
		return true
	}
	copy := *x
	a.autonomyActionsRunning.Store(x.JobID, true)
	go func() {
		defer a.autonomyActionsRunning.Delete(copy.JobID)
		r, err := a.applyAutonomyServiceReceipt(copy, receipt)
		if err != nil {
			a.finishAutonomyAction(copy.ID, "uncertain", "执行回执记录未确认："+err.Error(), &r, receipt)
			return
		}
		a.finishAutonomyAction(copy.ID, state, r.Detail, &r, receipt)
	}()
	return true
}

func (a *Agent) applyAutonomyServiceReceipt(x autonomyCase, receipt map[string]any) (ActionReceipt, error) {
	a.processMu.Lock()
	defer a.processMu.Unlock()
	if x.Action == nil || x.ActionBinding == nil {
		return ActionReceipt{}, errors.New("具体服务目标绑定记录缺失")
	}
	a.mu.Lock()
	for _, entry := range a.state.Actions {
		if entry.ID == x.JobID && entry.Status != "pending" {
			a.mu.Unlock()
			return entry, nil
		}
	}
	state := a.stateCopyLocked(a.effectiveCursorLocked())
	a.revision++
	a.touchReadModelLocked()
	state.ConfigRevision = a.revision
	a.mu.Unlock()
	r := *x.Action
	now := time.Now().UTC()
	effectTime := now
	late := x.State == "closed_unknown"
	if late {
		effectTime = x.Created
	}
	entry := ActionReceipt{ID: x.JobID, Kind: r.Kind, Status: "failed", Origin: "autonomous", Reason: r.Reason, Time: effectTime}
	bindActionReceipt(&entry, r)
	entry.Detail, _ = receipt["detail"].(string)
	if receipt["state"] == "failed" && receipt["effect"] == "unknown" && receipt["result_known"] == false {
		entry.Detail += "；执行失败且实际影响未知，不自动重放，不能认定原风险已消除"
	}
	if receipt["state"] == "succeeded" {
		entry.Status = "applied"
		newer := false
		if late {
			for _, prior := range state.Actions {
				if prior.ID == x.JobID || !prior.Time.After(x.Created) || prior.Status == "failed" {
					continue
				}
				if r.Unit != "" && (prior.Unit == r.Unit || prior.Source == r.Unit) || r.Path != "" && (prior.Path == r.Path || prior.Source == r.Path) || prior.RecoveryOf == x.JobID {
					newer = true
				}
			}
		}
		if newer {
			entry.Detail += "；这是迟到回执，已有针对同一对象的更新处置，只补充原回执，不覆盖当前状态"
		} else {
			stopped := map[string]StoppedService{}
			for k, v := range state.Sensors.Stopped {
				stopped[k] = v
			}
			state.Sensors.Stopped = stopped
			quarantined := map[string]QuarantinedFile{}
			for k, v := range state.Sensors.Quarantine {
				quarantined[k] = v
			}
			state.Sensors.Quarantine = quarantined
			disabled := map[string]DisabledUnit{}
			for k, v := range state.Sensors.Disabled {
				disabled[k] = v
			}
			state.Sensors.Disabled = disabled
			switch r.Kind {
			case "stop_service":
				if target := x.ActionBinding.Service; target != nil {
					v := *target
					v.Time, v.Origin, v.Reason, v.ActionID = effectTime, "autonomous", r.Reason, x.JobID
					state.Sensors.Stopped[v.Unit] = v
					entry.Source, entry.Unit = v.Unit, v.Unit
				}
			case "start_service":
				if target := x.ActionBinding.Service; target != nil {
					delete(state.Sensors.Stopped, target.Unit)
					entry.Source, entry.Unit = target.Unit, target.Unit
				}
			case "quarantine_file":
				if target := x.ActionBinding.File; target != nil {
					v := *target
					v.ID, v.Time, v.Reason, v.AlertID, v.ActionID = x.JobID, effectTime, r.Reason, r.AlertID, x.JobID
					state.Sensors.Quarantine[v.ID] = v
					entry.Source = v.Path
				}
			case "restore_file":
				if target := x.ActionBinding.File; target != nil {
					delete(state.Sensors.Quarantine, target.ID)
					entry.Source = target.Path
				}
			case "disable_unit":
				if target := x.ActionBinding.Unit; target != nil {
					v := *target
					v.Time, v.Reason, v.AlertID, v.ActionID = effectTime, r.Reason, r.AlertID, x.JobID
					state.Sensors.Disabled[v.Unit] = v
					entry.Source, entry.Unit = v.Unit, v.Unit
				}
			case "enable_unit":
				if target := x.ActionBinding.Unit; target != nil {
					delete(state.Sensors.Disabled, target.Unit)
					entry.Source, entry.Unit = target.Unit, target.Unit
				}
			case "kill_process":
				entry.Source = "PID " + itoa(r.PID)
			}
			if x.ActionPreview != nil && !late {
				settleRelated(&state, &entry, x.ActionPreview.RelatedAlerts)
			}
		}
	}
	state.Actions = append(state.Actions, entry)
	if len(state.Actions) > 500 {
		state.Actions = state.Actions[len(state.Actions)-500:]
	}
	return entry, a.commitEvidenceFor(saveAutonomyReceipt, state, now)
}

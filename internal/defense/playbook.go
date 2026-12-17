package defense

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const flowPrefix = decoyPrefix + "flow/"
const playbookVersion = "synthetic-export-v1"

type PlayStep struct {
	InputTicketRef  string    `json:"input_ticket_ref,omitempty"`
	OutputTicketRef string    `json:"output_ticket_ref,omitempty"`
	Sequence        int       `json:"sequence"`
	Name            string    `json:"name"`
	Status          string    `json:"status"`
	RequestID       string    `json:"request_id"`
	Time            time.Time `json:"time"`
	Strategies      []int     `json:"strategies"`
	SourceRef       string    `json:"source_ref"`
	SessionRef      string    `json:"session_ref,omitempty"`
	Detail          string    `json:"detail"`
}
type Scenario struct {
	ID                    string     `json:"id"`
	Version               string     `json:"version"`
	ConfigHash            string     `json:"config_hash"`
	Status                string     `json:"status"`
	Next                  string     `json:"next"`
	TicketHash            string     `json:"ticket_hash,omitempty"`
	TicketIssuedRequestID string     `json:"ticket_issued_request_id"`
	Created               time.Time  `json:"created"`
	Expires               time.Time  `json:"expires"`
	MaxRequests           int        `json:"max_requests"`
	MaxBytes              int        `json:"max_bytes"`
	Requests              int        `json:"requests"`
	ResponseBytes         int        `json:"response_bytes"`
	Template              string     `json:"template"`
	Steps                 []PlayStep `json:"steps"`
}

func (s Scenario) clone() Scenario {
	s.Steps = append([]PlayStep{}, s.Steps...)
	for i := range s.Steps {
		s.Steps[i].Strategies = append([]int{}, s.Steps[i].Strategies...)
	}
	return s
}
func configDigest(c Config) string {
	b, _ := json.Marshal(c)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}
func playbookReady(c Config) bool {
	for _, id := range []int{2, 10, 25, 33, 35} {
		if !c.On(id) {
			return false
		}
	}
	return true
}
func newStep(s Scenario, ev Event, name, status, detail string, ids ...int) PlayStep {
	return PlayStep{Sequence: len(s.Steps) + 1, Name: name, Status: status, RequestID: ev.RequestID, Time: time.Now().UTC(), Strategies: ids, SourceRef: ev.SourceRef, SessionRef: ev.SessionRef, Detail: detail}
}
func fakeRecords(id string) []map[string]any {
	return []map[string]any{{"id": "record-" + id[:8] + "-1", "email": "archive-" + id[:8] + "@example.invalid", "role": "viewer", "tenant": "tenant-" + id[:8]}}
}
func (e *Engine) initScenarios(dir string) error {
	e.scenarios = map[string]Scenario{}
	if dir == "" {
		return nil
	}
	e.scenarioPath = filepath.Join(dir, "scenarios.json")
	b, err := os.ReadFile(e.scenarioPath)
	if os.IsNotExist(err) {
		return e.saveScenariosLocked()
	}
	if err != nil {
		return err
	}
	if len(b) > 8<<20 {
		return errors.New("scenario store exceeds limit")
	}
	var saved []Scenario
	if err = json.Unmarshal(b, &saved); err != nil {
		return fmt.Errorf("scenario store invalid: %w", err)
	}
	if len(saved) > 128 {
		return errors.New("scenario count exceeds limit")
	}
	for _, s := range saved {
		if len(s.ID) != 48 || len(s.Steps) > 128 {
			return errors.New("scenario state invalid")
		}
		if s.Status == "active" && (s.ConfigHash != configDigest(e.cfg) || s.Version != playbookVersion) {
			s.Status = "revoked"
			s.TicketHash = ""
			s.Next = ""
			s.Steps = append(s.Steps, newStep(s, Event{}, "revoke", "revoked", "重启后配置或剧本版本不匹配", 35))
		}
		e.scenarios[s.ID] = s
	}
	e.expireScenariosLocked()
	return e.saveScenariosLocked()
}
func (e *Engine) saveScenariosLocked() (err error) {
	e.scenarioSaving.Store(time.Now().UnixNano())
	defer func() {
		if err != nil {
			e.scenarioErr = true
			e.auditError()
		}
		e.scenarioHealthy.Store(e.scenarioPath != "" && !e.scenarioErr)
		e.scenarioSaving.Store(0)
	}()
	if e.scenarioPath == "" {
		return nil
	}
	list := make([]Scenario, 0, len(e.scenarios))
	for _, s := range e.scenarios {
		list = append(list, s)
	}
	b, err := json.Marshal(list)
	if err != nil {
		return err
	}
	tmp := e.scenarioPath + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer os.Remove(tmp)
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp, e.scenarioPath)
}
func (e *Engine) expireScenariosLocked() {
	for id, s := range e.scenarios {
		if s.Status == "active" && !s.Expires.After(time.Now()) {
			s.Status = "expired"
			s.Next = ""
			s.TicketHash = ""
			ids := []int{35}
			// Only credit the configurable budget strategy if this scenario used it.
			if len(s.Steps) > 0 {
				for _, id := range s.Steps[0].Strategies {
					if id == 16 {
						ids = append(ids, 16)
						break
					}
				}
			}
			s.Steps = append(s.Steps, newStep(s, Event{}, "expire", "expired", "诱捕存活时间到期", ids...))
			e.scenarios[id] = s
		}
	}
}
func (e *Engine) revokeScenariosLocked(reason string) error {
	for id, s := range e.scenarios {
		if s.Status == "active" {
			s.Status = "revoked"
			s.Next = ""
			s.TicketHash = ""
			s.Steps = append(s.Steps, newStep(s, Event{}, "revoke", "revoked", reason, 35))
			e.scenarios[id] = s
		}
	}
	if err := e.saveScenariosLocked(); err != nil {
		return err
	}
	return nil
}
func (e *Engine) PlaybookSnapshot() map[string]any {
	e.scenarioMu.Lock()
	defer e.scenarioMu.Unlock()
	e.expireScenariosLocked()
	list := make([]Scenario, 0, len(e.scenarios))
	for _, s := range e.scenarios {
		s = s.clone()
		s.TicketHash = ""
		list = append(list, s)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Created.After(list[j].Created) })
	ss := StrategyStatus(e.cfg)
	implemented, ready := 0, 0
	for _, s := range ss {
		if s.Implemented {
			implemented++
		}
		if s.Ready {
			ready++
		}
	}
	return map[string]any{"scenarios": list, "strategies": ss, "version": playbookVersion, "ready": playbookReady(e.cfg) && !e.cfg.On(32) && !e.scenarioErr, "store_error": e.scenarioErr, "progress": map[string]any{"catalog": 36, "basic": implemented, "ready": ready, "production_validated": 0}, "limits": "固定剧本验证版；未实现 AI 自由编排。投放/请求/响应记录不代表攻击者已被说服。"}
}
func (e *Engine) CancelScenario(id string) error {
	e.scenarioMu.Lock()
	defer e.scenarioMu.Unlock()
	s, ok := e.scenarios[id]
	if !ok {
		return errors.New("scenario not found")
	}
	if s.Status != "active" {
		return nil
	}
	s.Status = "revoked"
	s.Next = ""
	s.TicketHash = ""
	s.Steps = append(s.Steps, newStep(s, Event{}, "revoke", "revoked", "管理员结束诱捕", 35))
	e.scenarios[id] = s
	if err := e.saveScenariosLocked(); err != nil {
		return err
	}
	return nil
}

func (e *Engine) startScenario(w http.ResponseWriter, r *http.Request, c Config, ev *Event) bool {
	if !c.On(35) {
		return false
	}
	if c.On(32) {
		ev.Action = "block"
		ev.Strategy = 32
		ev.Detail = "空城计优先于连续诱捕"
		http.NotFound(w, r)
		return true
	}
	if !playbookReady(c) {
		ev.Detail = "连环计依赖未开启；当前攻击保持基础诱饵保护"
		return false
	}
	e.scenarioMu.Lock()
	defer e.scenarioMu.Unlock()
	if e.scenarioErr || e.revision != ev.Revision {
		ev.Action = "block"
		ev.Detail = "剧本状态存储故障或配置已改变"
		http.Error(w, "Scenario unavailable", 503)
		return true
	}
	e.expireScenariosLocked()
	if len(e.scenarios) >= 128 {
		oldest := ""
		var when time.Time
		for id, s := range e.scenarios {
			if s.Status != "active" && (oldest == "" || s.Created.Before(when)) {
				oldest = id
				when = s.Created
			}
		}
		if oldest != "" {
			delete(e.scenarios, oldest)
		}
	}
	if len(e.scenarios) >= 128 {
		ev.Detail = "诱捕场景预算已满，保持基础诱饵保护"
		return false
	}
	id := randomID()
	ticket := randomID()
	ttl, maxRequests, maxBytes := 300, 12, 131072
	if c.On(16) {
		ttl = c.DecoyTTLSeconds
		maxRequests = c.DecoyMaxRequests
		maxBytes = c.DecoyMaxBytes
	}
	s := Scenario{ID: id, Version: playbookVersion, ConfigHash: configDigest(c), Status: "active", Next: "login", TicketHash: e.reference("flow-ticket", ticket), TicketIssuedRequestID: ev.RequestID, Created: time.Now().UTC(), Expires: time.Now().Add(time.Duration(ttl) * time.Second), MaxRequests: maxRequests, MaxBytes: maxBytes, Template: "archive-api", Steps: []PlayStep{}}
	next := flowPrefix + id + "/login?ticket=" + ticket
	result := map[string]any{"success": true, "service": "Archive Console", "tenant": "tenant-" + id[:8], "next": next, "next_method": "POST"}
	contentType := "application/json; charset=utf-8"
	body, _ := json.Marshal(result)
	ids := []int{2, 33, 35}
	if c.On(34) && strings.HasSuffix(strings.ToLower(r.URL.Path), "/.env") {
		s.Template = "configuration-fragment"
		contentType = "text/plain; charset=utf-8"
		body = []byte("APP_NAME=ArchiveConsole\nARCHIVE_TENANT=tenant-" + id[:8] + "\nARCHIVE_LOGIN=" + next + "\nARCHIVE_METHOD=POST\n")
		ids = append(ids, 34)
	}
	if c.On(16) {
		ids = append(ids, 16)
	}
	s.ResponseBytes = len(body)
	step := newStep(s, *ev, "entry", "issued", "已准备合成入口与下一步一次性票据；无源站调用", ids...)
	step.OutputTicketRef = s.TicketHash
	s.Steps = append(s.Steps, step)
	e.scenarios[id] = s
	if err := e.saveScenariosLocked(); err != nil {
		ev.Action = "block"
		http.Error(w, "Scenario unavailable", 503)
		return true
	}
	ev.ScenarioID = id
	ev.PlayStep = "entry"
	ev.ExecutedStrategies = ids
	ev.TokenRef = s.TicketHash
	ev.IssuedTokenRef = s.TicketHash
	ev.TokenEvent = "issued"
	ev.IssuedRequestID = ev.RequestID
	ev.Detail = "固定诱捕剧本已创建；尚未发生后续交互"
	w.Header().Set("Content-Type", contentType)
	_, err := w.Write(body)
	ev.ResponseWriteFailed = err != nil
	return true
}

func (e *Engine) scenarioRequest(w http.ResponseWriter, r *http.Request, c Config, ev *Event) bool {
	if !strings.HasPrefix(r.URL.Path, flowPrefix) {
		return false
	}
	ev.Action = "block"
	ev.Strategy = 35
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, flowPrefix), "/")
	if len(parts) != 2 || len(parts[0]) != 48 {
		http.NotFound(w, r)
		return true
	}
	id, stage := parts[0], parts[1]
	ev.ScenarioID = id
	ev.PlayStep = stage
	e.scenarioMu.Lock()
	defer e.scenarioMu.Unlock()
	e.expireScenariosLocked()
	s, ok := e.scenarios[id]
	if !ok {
		http.NotFound(w, r)
		return true
	}
	if e.scenarioErr {
		http.Error(w, "Scenario unavailable", 503)
		return true
	}
	if s.Status != "active" {
		ev.Detail = "剧本已结束：" + s.Status
		http.Error(w, "Scenario closed", 410)
		return true
	}
	if !playbookReady(c) || c.On(32) || e.revision != ev.Revision || s.ConfigHash != configDigest(e.cfg) {
		s.Status = "revoked"
		s.Next = ""
		s.TicketHash = ""
		s.Steps = append(s.Steps, newStep(s, *ev, "revoke", "revoked", "策略依赖或配置已改变", 35))
		e.scenarios[id] = s
		if err := e.saveScenariosLocked(); err != nil {
		}
		ev.Detail = "剧本策略已撤销"
		http.Error(w, "Scenario closed", 410)
		return true
	}
	s.Requests++
	reject := func(status int, detail string, terminal bool) {
		if terminal {
			s.Status = "budget_exhausted"
			s.Next = ""
			s.TicketHash = ""
		}
		s.Steps = append(s.Steps, newStep(s, *ev, stage, "rejected", detail, 35))
		e.scenarios[id] = s
		if err := e.saveScenariosLocked(); err != nil {
			status = 503
		}
		ev.Detail = detail
		ev.ExecutedStrategies = []int{35}
		http.Error(w, http.StatusText(status), status)
	}
	if s.Requests > s.MaxRequests {
		reject(429, "诱捕请求预算已耗尽", true)
		return true
	}
	if stage != s.Next {
		reject(409, "顺序不符，未进入后续阶段", false)
		return true
	}
	method := "GET"
	if stage == "login" {
		method = "POST"
	}
	if r.Method != method {
		reject(405, "请求方法不符；不消费当前票据", false)
		return true
	}
	v := r.URL.Query()["ticket"]
	if len(v) != 1 || len(v[0]) != 48 || e.reference("flow-ticket", v[0]) != s.TicketHash {
		reject(403, "票据不匹配；未执行模拟操作", false)
		return true
	}
	if stage == "login" && ev.BodyBytes > 1024 {
		reject(413, "假登录不接收大请求体", false)
		return true
	}
	consumed := s.TicketHash
	issued := s.TicketIssuedRequestID
	result := map[string]any{"success": true, "tenant": "tenant-" + id[:8], "snapshot": "snapshot-" + id[:12]}
	ids := []int{33, 35}
	next := ""
	switch stage {
	case "login":
		result["account"] = map[string]any{"id": "archive-" + id[:8], "role": "viewer", "authenticated": true}
		next = "records"
		ids = append(ids, 10)
	case "records":
		result["records"] = fakeRecords(id)
		next = "export"
		ids = append(ids, 25)
	case "export":
		result["records"] = fakeRecords(id)
		result["complete"] = true
		ids = append(ids, 25)
	default:
		reject(404, "未知剧本阶段", false)
		return true
	}
	if c.On(16) {
		ids = append(ids, 16)
	}
	if next != "" {
		ticket := randomID()
		s.TicketHash = e.reference("flow-ticket", ticket)
		s.TicketIssuedRequestID = ev.RequestID
		s.Next = next
		result["next"] = flowPrefix + id + "/" + next + "?ticket=" + ticket
		result["next_method"] = "GET"
	} else {
		s.TicketHash = ""
		s.Next = ""
		s.Status = "completed"
	}
	body, _ := json.Marshal(result)
	if s.ResponseBytes+len(body) > s.MaxBytes {
		reject(429, "诱捕响应字节预算已耗尽", true)
		return true
	}
	s.ResponseBytes += len(body)
	step := newStep(s, *ev, stage, "executed", "模拟操作已准备，当前请求未调用源站", ids...)
	step.InputTicketRef = consumed
	step.OutputTicketRef = s.TicketHash
	s.Steps = append(s.Steps, step)
	e.scenarios[id] = s
	if err := e.saveScenariosLocked(); err != nil {
		ev.Detail = "剧本持久化失败，已停止交互"
		http.Error(w, "Scenario unavailable", 503)
		return true
	}
	ev.Action = "decoy"
	ev.TokenRef = consumed
	ev.TokenEvent = "used"
	ev.IssuedTokenRef = s.TicketHash
	ev.IssuedRequestID = issued
	ev.ExecutedStrategies = ids
	ev.Detail = "固定剧本阶段完成：" + stage
	ev.Signals = append(ev.Signals, "issued-flow-ticket-used")
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_, err := w.Write(body)
	ev.ResponseWriteFailed = err != nil
	return true
}

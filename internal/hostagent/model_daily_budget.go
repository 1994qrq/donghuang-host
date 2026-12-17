package hostagent

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"time"
)

type modelDailyBudget struct {
	Version int `json:"version"`
	Day string `json:"day_utc"`
	Limit int `json:"daily_limit"`
	EmergencyLimit int `json:"emergency_limit"`
	Used int `json:"used"`
	EmergencyUsed int `json:"emergency_used"`
}

func (a *Agent) readModelBudgetLocked(now time.Time) (modelDailyBudget,error) {
	b := modelDailyBudget{Version:1,Day:now.UTC().Format("2006-01-02"),Limit:300,EmergencyLimit:30}
	raw,err := readLimited(a.autonomyFile("model-budget"),8192)
	if os.IsNotExist(err) { return b,nil }
	if err != nil { return b,err }
	if err=json.Unmarshal(raw,&b);err!=nil { return b,err }
	if b.Version!=1 || b.Limit<1 || b.Limit>10000 || b.EmergencyLimit<0 || b.EmergencyLimit>1000 || b.Used<0 || b.EmergencyUsed<0 { return b,errors.New("AI 日额度记录无效，暂停模型请求") }
	d,err:=time.Parse("2006-01-02",b.Day)
	if err!=nil || d.After(now.UTC()) { return b,errors.New("AI 日额度日期异常，暂停模型请求") }
	day:=now.UTC().Format("2006-01-02")
	if b.Day!=day { b.Day,b.Used,b.EmergencyUsed=day,0,0 }
	return b,nil
}

func modelBudgetAvailable(b modelDailyBudget,emergency bool) bool {
	return b.Used<b.Limit || emergency && b.EmergencyUsed<b.EmergencyLimit
}

func (a *Agent) reserveModelRequest(emergency bool,now time.Time) error {
	a.modelBudgetMu.Lock();defer a.modelBudgetMu.Unlock()
	b,err:=a.readModelBudgetLocked(now);if err!=nil{return err}
	if b.Used<b.Limit { b.Used++ } else if emergency && b.EmergencyUsed<b.EmergencyLimit { b.EmergencyUsed++ } else {return errors.New("AI 调查日请求额度已用完；基础检测与确定性自动防护继续，等待下一 UTC 日或管理员调整额度")}
	raw,err:=json.Marshal(b);if err!=nil{return err}
	return a.writeConfigBytes(a.autonomyFile("model-budget"),raw)
}

func (a *Agent) modelBudgetAllows(emergency bool,now time.Time) bool {
	a.modelBudgetMu.Lock();defer a.modelBudgetMu.Unlock()
	b,err:=a.readModelBudgetLocked(now);return err==nil && modelBudgetAvailable(b,emergency)
}

// Emergency credit is derived from retained native intrusion evidence, never a
// model's severity, prompt text or caller-supplied emergency flag.
func (a *Agent) modelEmergencyTask(task string) bool {
	a.mu.Lock();defer a.mu.Unlock()
	return a.breachAuthorisedLocked(&autonomyCase{TaskID:task})
}

func (a *Agent) modelBudgetStatus(now time.Time) map[string]any {
	a.modelBudgetMu.Lock();defer a.modelBudgetMu.Unlock()
	b,err:=a.readModelBudgetLocked(now)
	state,detail:="available","AI 调查请求在发送前持久预留；失败、重试及备用模型请求同样计数。基础检测不受额度影响。"
	if b.Used>=b.Limit {state,detail="exhausted","普通 AI 调查日额度已用完；高危入侵证据保留紧急额度，基础检测与自动防护继续"}
	if err!=nil {state,detail="unavailable","AI 日额度记录不可读，请核查存储；基础检测与自动防护继续"}
	return map[string]any{"state":state,"detail":detail,"budget":b,"reset_at":time.Date(now.UTC().Year(),now.UTC().Month(),now.UTC().Day()+1,0,0,0,0,time.UTC),"scope":"AI investigations and autonomy connectivity probes; provider settings tests and vulnerability classification are separate"}
}

func (a *Agent) serveModelBudget(w http.ResponseWriter,r *http.Request,route string) bool {
	if route!="autonomy/model-budget" {return false}
	if r.Method==http.MethodGet {writeAPI(w,a.modelBudgetStatus(time.Now()));return true}
	if r.Method!=http.MethodPost {apiError(w,errors.New("不支持的请求方法"));return true}
	var input struct {Limit int `json:"daily_limit"`; EmergencyLimit int `json:"emergency_limit"`}
	if err:=decodeBody(w,r,&input);err!=nil {apiError(w,err);return true}
	if input.Limit<1 || input.Limit>10000 || input.EmergencyLimit<0 || input.EmergencyLimit>1000 {apiError(w,errors.New("日调查额度须为 1～10000，紧急额度为 0～1000"));return true}
	a.modelBudgetMu.Lock()
	b,err:=a.readModelBudgetLocked(time.Now())
	if err==nil {b.Limit,b.EmergencyLimit=input.Limit,input.EmergencyLimit;raw,_:=json.Marshal(b);err=a.writeConfigBytes(a.autonomyFile("model-budget"),raw)}
	a.modelBudgetMu.Unlock()
	if err!=nil {apiError(w,err)} else {writeAPI(w,a.modelBudgetStatus(time.Now()))}
	return true
}

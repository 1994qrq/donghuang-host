package hostagent

import (
	"context"
	"strings"
	"time"

	"donghuang/internal/intelligence"
)

func modelRetryStatus(next time.Time) string {
	msg := "AI 模型暂不可用（冷却重试中），基础检测与自动防护继续"
	if !next.IsZero() {
		msg += "；预计下次重试：" + next.Local().Format(time.RFC3339)
	}
	return msg
}

// Called under autonomyMu only after a task is eligible. Network I/O runs
// outside all agent locks; the updater drains this work before stopping.
func (a *Agent) autonomousModelReady() bool {
	a.mu.Lock()
	p, reason := a.providerLocked(purposeAnalysis)
	a.mu.Unlock()
	if reason != "" {
		a.autonomy.Status = modelRetryStatus(time.Time{})
		return false
	}
	health := a.meter.Health(p.Profile)
	if health.State != "half_open" {
		return true
	}
	if !a.modelBudgetAllows(false,time.Now()) {
		a.autonomy.Status="AI 调查日额度已用完，暂停后台连通性探测；基础检测与自动防护继续"
		return false
	}
	a.autonomy.Status = "AI 模型连通性复核中，基础检测与自动防护继续"
	if a.autonomyProbeRunning || !a.providerBudget.Reserve(p.BudgetName(), max(1, p.PerMinute)) {
		return false
	}
	if err := a.beginUpdateWork(); err != nil {
		return false
	}
	a.chatMu.Lock()
	parent := a.chatBase
	a.chatMu.Unlock()
	if parent == nil {
		parent = context.Background()
	}
	a.autonomyProbeRunning = true
	p.Fallback = nil
	p.Compatibility = p.Meter
	p.Meter = nil
	p.Retry = &intelligence.RetryBudget{Reserve: func() bool { return false }}
	go func() {
		defer a.endUpdateWork()
		ctx, cancel := context.WithTimeout(parent, 30*time.Second)
		defer cancel()
		ctx = intelligence.WithRequestCounter(ctx, func() { a.persistence.probeRequests.Add(1); a.persistence.llmRequests.Add(1) })
		ctx = intelligence.WithRequestGate(ctx,func() error{return a.reserveModelRequest(false,time.Now())})
		client := intelligence.NewHTTPClient()
		defer client.CloseIdleConnections()
		var out struct {
			Reply string `json:"reply"`
		}
		err := intelligence.ChatJSON(ctx, client, p, connectivityPrompt, map[string]string{"check": "connectivity"}, &out, 1024)
		ok := err == nil && strings.TrimSpace(out.Reply) != ""
		a.autonomyMu.Lock()
		defer a.autonomyMu.Unlock()
		a.autonomyProbeRunning = false
		if parent.Err() != nil {
			return
		}
		a.meter.FinishProbe(p.Profile, health, ok)
		if ok {
			a.persistence.probeSuccesses.Add(1)
		} else {
			a.persistence.probeFailures.Add(1)
		}
	}()
	return false
}

package hostagent

import (
	"context"
	"errors"
	"time"

	"donghuang/internal/intelligence"
)

type ChatModelAttempt struct {
	Round       int    `json:"round"`
	Model       string `json:"model"`
	MaxTokens   int    `json:"max_tokens"`
	Recovery    bool   `json:"recovery,omitempty"`
	FailureCode string `json:"failure_code,omitempty"`
	LatencyMS   int64  `json:"latency_ms"`
}

// One session is one answer, including all investigation rounds. A recovery
// adds at most one HTTP call, not another traversal of the provider chain.
type chatOutputSession struct {
	hostAutonomy bool // set from validated server-side conversation authorization only
	recoveryUsed bool
	attempts     []ChatModelAttempt
}

func chatFailureCode(err error) string {
	if err == nil {
		return ""
	}
	var local localChatFailure
	if errors.As(err, &local) {
		return local.code
	}
	if errors.Is(err, context.Canceled) {
		return "cancelled"
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "timeout"
	}
	if code := intelligence.OutputFailureCode(err); code != "" {
		return code
	}
	if errors.Is(err, errChatBudget) {
		return "request_budget"
	}
	if _, local := err.(chatError); local {
		return "chat_unavailable"
	}
	return "model_" + intelligence.FailureKind(err)
}

func recoverableChatOutput(err error) bool {
	switch intelligence.OutputFailureCode(err) {
	case "output_token_limit", "output_empty", "output_choices", "output_no_json", "output_json", "output_schema", "output_incomplete":
		return true
	}
	return false
}

const chatOutputRecoveryPrompt = `
系统输出校验反馈：上一条回复未通过格式或完整性检查，本次只有一次纠正机会。
沿用输入中已完成的核查结果，不重新索取相同核查；rounds_left 不会增加。
只输出一个完整合法的 JSON 对象；说明保持简短，建议最多三条，最多一份完整 repair_plan。
repair_plan 仍须遵守原来的证据、备份、验证与确认要求；不能填假哈希或猜测命令来凑齐字段。
已有证据不足时明确缺什么及当前工具无法取得什么，不能声称修复已执行。
`

func (s *chatOutputSession) askContext(ctx context.Context, a *Agent, chain []intelligence.Provider, payload any, round int) (chatReply, string, error) {
	var reply chatReply
	model := ""
	call := func(p intelligence.Provider, tokens int, recovery bool) error {
		// This caller owns the ordered chain and reserves every real attempt.
		p.Fallback = nil
		p.Budget = &a.providerBudget
		model = p.Model
		prompt := chatPrompt
		if recovery {
			prompt += chatOutputRecoveryPrompt
		}
		started := time.Now()
		err := intelligence.ChatLenient(ctx, intelligence.NewHTTPClient(), p, prompt, payload, tokens, func(content string) error {
			var parseErr error
			reply, parseErr = parseChatReplyMode(content, s.hostAutonomy)
			return parseErr
		})
		s.attempts = append(s.attempts, ChatModelAttempt{Round: round + 1, Model: p.Model, MaxTokens: tokens, Recovery: recovery, FailureCode: chatFailureCode(err), LatencyMS: time.Since(started).Milliseconds()})
		return err
	}
	var err error = errChatNoModel
	var retry *intelligence.Provider
	var retryError error
	allRecoverable := true
	for _, p := range chain {
		if ctx.Err() != nil {
			return chatReply{}, model, ctx.Err()
		}
		if !p.HasKey() || !a.meter.Available(p.Profile) {
			continue
		}
		if !a.providerBudget.Reserve(p.BudgetName(), max(1, p.PerMinute)) {
			// Conservatively stop adding work when a routed candidate is out of
			// quota. This is the stop reason; prior actual failures remain in
			// attempts, and a skipped candidate is never counted as an HTTP call.
			err, allRecoverable = errChatBudget, false
			continue
		}
		err = call(p, 4000, false)
		if ctx.Err() != nil {
			return chatReply{}, model, ctx.Err()
		}
		if err == nil {
			return reply, model, nil
		}
		if !recoverableChatOutput(err) {
			allRecoverable = false
		} else if retry == nil {
			candidate := p
			retry, retryError = &candidate, err
		}
	}
	if ctx.Err() != nil {
		return chatReply{}, model, ctx.Err()
	}
	if !allRecoverable || s.recoveryUsed || retry == nil || !a.meter.Available(retry.Profile) {
		return chatReply{}, model, err
	}
	if !a.providerBudget.Reserve(retry.BudgetName(), max(1, retry.PerMinute)) {
		return chatReply{}, model, errChatBudget
	}
	s.recoveryUsed = true
	tokens := 4000
	if errors.Is(retryError, intelligence.ErrOutputTokenLimit) {
		tokens = intelligence.MaxJSONOutputTokens
	}
	err = call(*retry, tokens, true)
	if ctx.Err() != nil {
		return chatReply{}, model, ctx.Err()
	}
	return reply, model, err
}

package intelligence

import (
	"context"
	"errors"
	"net/http"
	"regexp"
)

// ReasoningSettings are requested controls, never a claim about model behavior.
// The zero value leaves the original provider request untouched.
type ReasoningSettings struct {
	Effort   string `json:"effort,omitempty"`
	Adaptive bool   `json:"adaptive,omitempty"`
}

var effortID = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_-]{0,31}$`)

func (s ReasoningSettings) validate(protocol string) error {
	if s.Effort != "" && !effortID.MatchString(s.Effort) {
		return errors.New("推理等级须以英文字母开头，限 1–32 个字母、数字、下划线或连字符")
	}
	if s.Adaptive && protocol != ProtocolAnthropic {
		return errors.New("自适应思考仅适用于 Anthropic Messages 协议")
	}
	return nil
}

func (s ReasoningSettings) apply(protocol string, payload map[string]any) {
	if s.Effort != "" {
		switch protocol {
		case ProtocolAnthropic:
			payload["output_config"] = map[string]string{"effort": s.Effort}
		case ProtocolResponses:
			payload["reasoning"] = map[string]string{"effort": s.Effort}
		default:
			payload["reasoning_effort"] = s.Effort
		}
	}
	if s.Adaptive {
		payload["thinking"] = map[string]string{"type": "adaptive"}
	}
}

type ReasoningProbe struct {
	State           string `json:"state"`
	Detail          string `json:"detail"`
	Requests        int    `json:"requests"`
	ReasoningTokens *int   `json:"reasoning_tokens,omitempty"`
}

// ProbeReasoning tests only the selected model. Compatibility retries use the
// caller's request budget and keep the requested settings on every attempt.
func ProbeReasoning(ctx context.Context, client *http.Client, p Provider) ReasoningProbe {
	result := ReasoningProbe{State: "unknown"}
	if p.Reasoning == (ReasoningSettings{}) {
		result.Detail = "请先选择或填写要探测的推理等级，或启用自适应思考。"
		return result
	}
	// Seed an isolated cache with the request shape used by this profile. Do
	// not teach the production cache from a probe (including an unsaved key).
	if endpoint, err := ModelEndpoint(p.Endpoint, p.Protocol); err == nil {
		canonical := p
		canonical.Endpoint = endpoint
		key := compatibilityKey(canonical)
		known := p.compatibilityMeter().chatOptions(key, p.Reasoning.Effort != "")
		p.Compatibility = NewMeter()
		p.Compatibility.rememberChatOptions(key, known)
	}
	p.Meter, p.Budget, p.Fallback = nil, nil, nil
	var answer struct {
		OK bool `json:"ok"`
	}
	usage, err := chatJSON(ctx, client, p, `Connection check. Return exactly {"ok":true}.`, struct{}{}, &answer, 2048)
	result.Requests, result.ReasoningTokens = usage.Attempts, usage.ReasoningTokens
	if err == nil && answer.OK {
		result.State, result.Detail = "accepted", "接口接受了带此设置的请求；这不能证明模型实际按该档运行。"
		return result
	}
	result.Detail = "未取得完整的测试回复，无法判断此设置是否可用。"
	var upstream *providerHTTPError
	if errors.As(err, &upstream) {
		switch {
		case rejectedReasoningField(p, upstream.unsupported):
			result.State, result.Detail = "rejected", "接口明确拒绝了参数 "+upstream.unsupported+"，请更换设置或使用服务商默认。"
		case upstream.status == http.StatusTooManyRequests:
			result.Detail = "服务商限流，请稍后重试；未判定此等级不受支持。"
		case errors.Is(err, errCompatibilityBudget):
			result.Detail = "服务商要求调整其他兼容参数，但本分钟请求额度已用完；请稍后再探测。"
		default:
			result.Detail = upstream.Error() + "；未获得针对推理设置的明确结论。"
		}
	} else if errors.Is(err, ErrOutputTokenLimit) {
		result.Detail = "测试的输出额度已用完，未取得最终回复；不能据此判定该等级不受支持。"
	} else if err != nil && (ctx.Err() != nil || FailureKind(err) == "transient") {
		result.Detail = "请求未完成（连接失败、超时或已取消）；请检查接口与超时设置后再试。"
	}
	return result
}

func rejectedReasoningField(p Provider, field string) bool {
	switch field {
	case "reasoning_effort":
		return (p.Protocol == "" || p.Protocol == ProtocolChat) && p.Reasoning.Effort != ""
	case "reasoning", "reasoning.effort":
		return p.Protocol == ProtocolResponses && p.Reasoning.Effort != ""
	case "output_config", "output_config.effort":
		return p.Protocol == ProtocolAnthropic && p.Reasoning.Effort != ""
	case "thinking", "thinking.type":
		return p.Protocol == ProtocolAnthropic && p.Reasoning.Adaptive
	}
	return false
}

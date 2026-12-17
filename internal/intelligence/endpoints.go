package intelligence

import (
	"errors"
	"net/url"
	"strings"
)

const (
	ProtocolChat      = "openai_chat"
	ProtocolAnthropic = "anthropic"
	ProtocolResponses = "openai_responses"
)

func EffectiveProtocol(protocol string) (string, error) {
	switch protocol {
	case "", ProtocolChat:
		return ProtocolChat, nil
	case ProtocolAnthropic, ProtocolResponses:
		return protocol, nil
	default:
		return "", errors.New("请选择 Anthropic、OpenAI Chat 或 OpenAI Responses 协议")
	}
}

func protocolSuffix(protocol string) string {
	switch protocol {
	case ProtocolAnthropic:
		return "/messages"
	case ProtocolResponses:
		return "/responses"
	default:
		return "/chat/completions"
	}
}

func modelURL(endpoint string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(endpoint))
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || strings.Contains(endpoint, "#") || (u.Scheme != "https" && u.Scheme != "http") {
		return nil, errors.New("接口地址须以 https:// 或 http:// 开头，且不能包含账号、查询串或片段")
	}
	if len(strings.TrimSpace(endpoint)) > 2048 {
		return nil, errors.New("模型接口地址过长")
	}
	return u, nil
}

func modelPath(u *url.URL, escaped string) string {
	// Preserve percent-encoded proxy prefixes rather than decoding encoded '/'
	// into a different route. No path-cleaning operation is performed.
	u.Path, _ = url.PathUnescape(escaped)
	u.RawPath = escaped
	return u.String()
}

// ModelEndpoint leaves legacy full URLs alone. Explicit protocols accept SDK
// base URLs and their complete method URLs, without deleting proxy prefixes.
func ModelEndpoint(endpoint, protocol string) (string, error) {
	kind, err := EffectiveProtocol(protocol)
	if err != nil {
		return "", err
	}
	if protocol == "" {
		// The legacy contract is a full URL passed verbatim to http.NewRequest,
		// including empty query/fragment delimiters accepted by old validation.
		return endpoint, nil
	}
	u, err := modelURL(endpoint)
	if err != nil {
		return "", err
	}
	for _, segment := range strings.Split(u.Path, "/") {
		if segment == "." || segment == ".." || strings.Contains(segment, "\\") {
			return "", errors.New("接口路径不能包含点目录或反斜杠，请填写服务商给出的基础地址")
		}
	}
	path := strings.TrimRight(u.EscapedPath(), "/")
	suffix := protocolSuffix(kind)
	for _, method := range []string{"/chat/completions", "/responses", "/messages", "/models", "/completions"} {
		if strings.HasSuffix(path, method) {
			if method != suffix {
				return "", errors.New("完整接口地址与所选协议不一致，请选择对应协议或填写基础地址")
			}
			return modelPath(u, path), nil
		}
	}
	if kind == ProtocolAnthropic {
		if !strings.HasSuffix(path, "/v1") {
			path += "/v1"
		}
	} else if path == "" {
		path = "/v1"
	}
	resolved := modelPath(u, path+suffix)
	if len(resolved) > 2048 {
		return "", errors.New("补全后的模型接口地址过长")
	}
	return resolved, nil
}

func ModelListEndpoint(endpoint, protocol string) (string, error) {
	if protocol == "" {
		trimmed := strings.TrimRight(endpoint, "/")
		if !strings.HasSuffix(trimmed, "/chat/completions") {
			return "", errors.New("自定义完整地址无法推导模型列表；可以直接填写模型名")
		}
		return strings.TrimSuffix(trimmed, "/chat/completions") + "/models", nil
	}
	kind, err := EffectiveProtocol(protocol)
	if err != nil {
		return "", err
	}
	resolved, err := ModelEndpoint(endpoint, protocol)
	if err != nil {
		return "", err
	}
	u, _ := url.Parse(resolved)
	path := strings.TrimRight(u.EscapedPath(), "/")
	suffix := protocolSuffix(kind)
	if !strings.HasSuffix(path, suffix) {
		return "", errors.New("自定义完整地址无法推导模型列表；可以直接填写模型名")
	}
	return modelPath(u, strings.TrimSuffix(path, suffix)+"/models"), nil
}

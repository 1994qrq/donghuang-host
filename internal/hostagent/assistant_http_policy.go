package hostagent

import (
	"encoding/json"
	"io"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"unicode"
)

type assistantHTTPTarget struct {
	Address  string `json:"address"`
	Port     int    `json:"port"`
	Scheme   string `json:"scheme"`
	Host     string `json:"host"`
	Method   string `json:"method"`
	Path     string `json:"path"`
	MaxCount int    `json:"max_count"`
}

func assistantHTTPPolicy() ([]assistantHTTPTarget, string) {
	text := strings.TrimSpace(os.Getenv("DONGHUANG_ASSISTANT_HTTP_TARGETS"))
	if text == "" {
		return nil, "disabled"
	}
	if len(text) > 16384 {
		return nil, "invalid"
	}
	decoder := json.NewDecoder(strings.NewReader(text))
	decoder.DisallowUnknownFields()
	var targets []assistantHTTPTarget
	if decoder.Decode(&targets) != nil || decoder.Decode(new(any)) != io.EOF || len(targets) == 0 || len(targets) > 32 {
		return nil, "invalid"
	}
	for index := range targets {
		target := &targets[index]
		address, err := netip.ParseAddr(target.Address)
		if err != nil || !address.IsLoopback() || address.Zone() != "" || target.Port < 1 || target.Port > 65535 {
			return nil, "invalid"
		}
		if target.Scheme != "http" && target.Scheme != "https" || target.Method != "GET" && target.Method != "HEAD" {
			return nil, "invalid"
		}
		if target.Host != "" && !httpHost.MatchString(target.Host) {
			return nil, "invalid"
		}
		parsed, err := url.ParseRequestURI(target.Path)
		if err != nil || parsed.IsAbs() || len(target.Path) > 600 || !strings.HasPrefix(target.Path, "/") || strings.HasPrefix(target.Path, "//") || strings.ContainsAny(target.Path, "#\\") || strings.IndexFunc(parsed.Path, unicode.IsControl) >= 0 {
			return nil, "invalid"
		}
		if target.MaxCount == 0 {
			target.MaxCount = 1
		}
		if target.MaxCount < 1 || target.MaxCount > maxHTTPRepeat {
			return nil, "invalid"
		}
	}
	return targets, "configured"
}

func investigationTools() []map[string]string {
	if _, state := assistantHTTPPolicy(); state == "configured" {
		return checkTools
	}
	tools := make([]map[string]string, 0, len(checkTools))
	for _, tool := range checkTools {
		if tool["tool"] != "http_get" {
			tools = append(tools, tool)
		}
	}
	return tools
}

func approvedHTTPScheme(address string, port int, host, method, path string, count int) (string, error) {
	targets, state := assistantHTTPPolicy()
	if state == "invalid" {
		return "", chatError("主机上的主动 HTTP 核查清单无效，未发送请求")
	}
	for _, target := range targets {
		if target.Address == address && target.Port == port && target.Host == host && target.Method == method && target.Path == path && count <= target.MaxCount {
			return target.Scheme, nil
		}
	}
	return "", chatError("未获准向此站点发送该请求。请使用站点配置与访问日志核查；未实测 HTTP 响应。")
}

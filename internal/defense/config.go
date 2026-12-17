package defense

import (
	"bytes"
	"donghuang/internal/intelligence"
	"encoding/json"
	"fmt"
	"net"
	"net/mail"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

type Provider = intelligence.Provider
type MailConfig = intelligence.MailConfig
type Config struct {
	SiteName               string       `json:"site_name"`
	Shadow                 ShadowConfig `json:"shadow"`
	DecoyMaxRequests       int          `json:"decoy_max_requests"`
	DecoyTTLSeconds        int          `json:"decoy_ttl_seconds"`
	DecoyMaxBytes          int          `json:"decoy_max_bytes"`
	Version                int          `json:"version"`
	WAFEnabled             bool         `json:"waf_enabled"`
	SessionTracking        bool         `json:"session_tracking"`
	TrustedProxies         []string     `json:"trusted_proxies"`
	Upstream               string       `json:"upstream"`
	Strategies             map[int]bool `json:"strategies"`
	HitThreshold           int          `json:"hit_threshold"`
	WindowSeconds          int          `json:"window_seconds"`
	TTLSeconds             int          `json:"ttl_seconds"`
	RatePerMinute          int          `json:"rate_per_minute"`
	SampleEvery            int          `json:"sample_every"`
	AnalyzeIntervalSeconds int          `json:"analyze_interval_seconds"`
	JevThreshold           float64      `json:"jev_threshold"`
	Jev                    Provider     `json:"jev"`
	LLM                    Provider     `json:"llm"`
	Mail                   MailConfig   `json:"mail"`
}

func DefaultConfig() Config {
	c := Config{Version: 2, WAFEnabled: true, SessionTracking: true, TrustedProxies: []string{}, Upstream: "http://127.0.0.1:18081", Strategies: map[int]bool{}, HitThreshold: 3, WindowSeconds: 60, TTLSeconds: 120, RatePerMinute: 120, SampleEvery: 50, AnalyzeIntervalSeconds: 60, JevThreshold: .9,
		Jev: Provider{Endpoint: "https://api.typesafe.ai/v1/systemone", Model: "jev-latest", KeyEnv: "TYPESAFE_API_KEY", TimeoutMS: 1200, PerMinute: 60},
		LLM: Provider{Endpoint: "", Model: "", KeyEnv: "DONGHUANG_LLM_KEY", TimeoutMS: 15000, PerMinute: 6}, Mail: MailConfig{PasswordEnv: "DONGHUANG_SMTP_PASSWORD"}}
	for _, s := range Catalog() {
		c.Strategies[s.ID] = s.Default
	}
	c.DecoyMaxRequests = 12
	c.DecoyTTLSeconds = 300
	c.DecoyMaxBytes = 131072
	c.SiteName = "我的站点"
	c.Shadow = ShadowConfig{WindowSeconds: 120, DistinctPaths: 6, CandidateSeconds: 60}
	return c
}
func (c Config) Clone() Config {
	out := c
	out.TrustedProxies = append([]string{}, c.TrustedProxies...)
	out.Strategies = map[int]bool{}
	for k, v := range c.Strategies {
		out.Strategies[k] = v
	}
	return out
}
func (c Config) On(id int) bool { return c.Strategies[id] }
func validEndpoint(raw string, remoteTLS bool) error {
	u, err := url.Parse(raw)
	if err != nil || u == nil || u.Hostname() == "" || u.User != nil || u.Fragment != "" || (u.Scheme != "http" && u.Scheme != "https") {
		return fmt.Errorf("无效的 HTTP(S) URL")
	}
	ip := net.ParseIP(u.Hostname())
	local := u.Hostname() == "localhost" || (ip != nil && ip.IsLoopback())
	if remoteTLS && !local && u.Scheme != "https" {
		return fmt.Errorf("远程模型必须使用 HTTPS")
	}
	return nil
}
func (c Config) Validate() error {
	if c.Jev.Protocol != "" {
		return fmt.Errorf("Jev 使用专用分类协议，不能设置大模型 protocol")
	}
	if _, err := intelligence.EffectiveProtocol(c.LLM.Protocol); err != nil {
		return fmt.Errorf("llm: %w", err)
	}
	if c.LLM.Enabled && c.LLM.Protocol != "" {
		if _, err := intelligence.ModelEndpoint(c.LLM.Endpoint, c.LLM.Protocol); err != nil {
			return fmt.Errorf("llm: %w", err)
		}
	}
	if c.Strategies == nil {
		return fmt.Errorf("strategies 必须是开关对象，不能为 null 或缺失")
	}
	if len([]rune(c.SiteName)) > 60 || strings.ContainsAny(c.SiteName, "\r\n\x00") {
		return fmt.Errorf("站点名称限 60 字，不能包含换行或控制字符")
	}
	if c.Shadow.WindowSeconds < 10 || c.Shadow.WindowSeconds > 1800 || c.Shadow.DistinctPaths < 3 || c.Shadow.DistinctPaths > 32 || c.Shadow.CandidateSeconds < 5 || c.Shadow.CandidateSeconds > 600 {
		return fmt.Errorf("影子观察窗口或阈值超出范围")
	}
	if c.DecoyMaxRequests < 3 || c.DecoyMaxRequests > 60 || c.DecoyTTLSeconds < 5 || c.DecoyTTLSeconds > 1800 || c.DecoyMaxBytes < 1024 || c.DecoyMaxBytes > 1048576 {
		return fmt.Errorf("诱捕预算超出范围")
	}
	if c.Version != 2 {
		return fmt.Errorf("不支持的配置版本")
	}
	if len(c.TrustedProxies) > 32 {
		return fmt.Errorf("可信代理网段过多")
	}
	for _, cidr := range c.TrustedProxies {
		p, err := netip.ParsePrefix(cidr)
		if err != nil || p.Bits() == 0 {
			return fmt.Errorf("可信代理必须是明确 CIDR，不能信任所有地址: %s", cidr)
		}
	}
	if err := validEndpoint(c.Upstream, false); err != nil {
		return fmt.Errorf("upstream: %w", err)
	}
	if c.HitThreshold < 1 || c.HitThreshold > 20 || c.WindowSeconds < 5 || c.WindowSeconds > 3600 || c.TTLSeconds < 5 || c.TTLSeconds > 3600 || c.RatePerMinute < 1 || c.RatePerMinute > 100000 || c.SampleEvery < 0 || c.SampleEvery > 10000 || c.AnalyzeIntervalSeconds < 0 || c.AnalyzeIntervalSeconds > 3600 || c.JevThreshold < .5 || c.JevThreshold > 1 {
		return fmt.Errorf("阈值、窗口或预算超出允许范围")
	}
	catalog := Catalog()
	for id, on := range c.Strategies {
		if id < 1 || id > 36 || (on && !catalog[id-1].Implemented) {
			return fmt.Errorf("策略 %d 尚不可执行", id)
		}
	}
	for name, p := range map[string]Provider{"jev": c.Jev, "llm": c.LLM} {
		if p.TimeoutMS < 50 || p.TimeoutMS > 30000 || p.PerMinute < 1 || p.PerMinute > 600 {
			return fmt.Errorf("%s 超时或预算无效", name)
		}
		if p.Enabled {
			if err := validEndpoint(p.Endpoint, true); err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
			if strings.TrimSpace(p.Model) == "" {
				return fmt.Errorf("%s model 不能为空", name)
			}
			if p.KeyEnv != "" && os.Getenv(p.KeyEnv) == "" {
				return fmt.Errorf("%s 所需密钥环境变量尚未设置", name)
			}
		}
	}
	if c.Mail.Enabled {
		if _, _, err := net.SplitHostPort(c.Mail.Address); err != nil {
			return fmt.Errorf("SMTP 地址需包含端口")
		}
		for _, s := range []string{c.Mail.From, c.Mail.To} {
			a, err := mail.ParseAddress(s)
			if err != nil || a.Address != s || strings.ContainsAny(s, "\r\n") {
				return fmt.Errorf("邮件地址无效")
			}
		}
		if c.Mail.Username != "" && os.Getenv(c.Mail.PasswordEnv) == "" {
			return fmt.Errorf("SMTP 密钥环境变量尚未设置")
		}
	}
	return nil
}
func LoadConfig(path string) (Config, error) {
	c := DefaultConfig()
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return c, nil
	}
	if err != nil {
		return c, err
	}
	var metadata map[string]json.RawMessage
	if err = json.Unmarshal(b, &metadata); err != nil {
		return c, err
	}
	if metadata == nil {
		return c, fmt.Errorf("配置必须是 JSON 对象，不能为 null")
	}
	if err = validateSwitchJSON(metadata); err != nil {
		return c, err
	}
	if raw, exists := metadata["version"]; exists && bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return c, fmt.Errorf("version 不能为 null")
	}
	if err = json.Unmarshal(b, &c); err != nil {
		return c, err
	}
	_, hasVersion := metadata["version"]
	if !hasVersion || c.Version == 1 {
		// Preserve the old WAF setting; never silently enable or disable it.
		c.WAFEnabled = true
		var oldSwitches map[int]bool
		if b, exists := metadata["strategies"]; exists {
			if err = json.Unmarshal(b, &oldSwitches); err != nil {
				return c, err
			}
			if old, exists := oldSwitches[3]; exists {
				c.WAFEnabled = old
			}
		}
		c.Strategies[3] = false
		c.Strategies[35] = false
		c.Version = 2
	}
	return c, c.Validate()
}

// JSON null must not silently become false or erase the prefilled defaults.
func validateSwitchJSON(fields map[string]json.RawMessage) error {
	if raw, exists := fields["strategies"]; exists {
		var switches map[string]json.RawMessage
		if err := json.Unmarshal(raw, &switches); err != nil || switches == nil {
			return fmt.Errorf("strategies 必须是开关对象，不能为 null")
		}
		for id, value := range switches {
			v := string(bytes.TrimSpace(value))
			if v != "true" && v != "false" {
				return fmt.Errorf("策略 %s 必须明确设为 true 或 false", id)
			}
		}
	}
	return nil
}
func SaveConfig(path string, c Config) error {
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	if err = os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err = os.WriteFile(tmp, b, 0600); err != nil {
		return err
	}
	// Keep the last known-good configuration outside the web asset tree. The
	// backup is written before the atomic replacement and never contains secrets
	// beyond what the operator already chose to store in the config file.
	if previous, readErr := os.ReadFile(path); readErr == nil {
		if err = os.WriteFile(path+".bak", previous, 0600); err != nil {
			_ = os.Remove(tmp)
			return err
		}
	} else if !os.IsNotExist(readErr) {
		_ = os.Remove(tmp)
		return readErr
	}
	return os.Rename(tmp, path)
}

package hostagent

import (
	"donghuang/internal/intelligence"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// ModelProfile is one configured model. Its key is never part of the config:
// it comes from a root-only key file written through the API, or from the
// named environment variable injected by systemd.
type ModelProfile struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Enabled  bool   `json:"enabled"`
	Protocol string `json:"protocol,omitempty"`
	Endpoint string `json:"endpoint"`
	Model    string `json:"model"`
	// nil is omitted by older consoles; {} explicitly restores provider defaults.
	Reasoning *intelligence.ReasoningSettings `json:"reasoning,omitempty"`
	KeyEnv    string                          `json:"key_env,omitempty"`
	TimeoutMS int                             `json:"timeout_ms"`
	PerMinute int                             `json:"per_minute"`
	AllowHTTP bool                            `json:"allow_http,omitempty"`
}

// AIRoutes lists, per purpose, the profiles to use in order: the first healthy
// one with a key serves the purpose, the rest are fallbacks.
type AIRoutes struct {
	Assets          []string `json:"assets"`
	Vulnerabilities []string `json:"vulnerabilities"`
	// Analysis serves AI conversations; empty means it follows Vulnerabilities.
	Analysis []string `json:"analysis,omitempty"`
}

const (
	purposeAssets          = "assets"
	purposeVulnerabilities = "vulnerabilities"
	legacyProfileID        = "primary"
	maxModelProfiles       = 8
	maxStoredKeyBytes      = 512
)

var purposeNames = map[string]string{purposeAssets: "资产画像", purposeVulnerabilities: "漏洞分析", purposeAnalysis: "AI 解析"}

var allPurposes = []string{purposeAssets, purposeVulnerabilities, purposeAnalysis}
var profileID = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

func (m ModelProfile) reasoning() intelligence.ReasoningSettings {
	if m.Reasoning != nil {
		return *m.Reasoning
	}
	return intelligence.ReasoningSettings{}
}

func (m ModelProfile) provider() intelligence.Provider {
	return intelligence.Provider{Enabled: m.Enabled, Protocol: m.Protocol, Endpoint: m.Endpoint, Model: m.Model, Reasoning: m.reasoning(), KeyEnv: m.KeyEnv, TimeoutMS: m.TimeoutMS, PerMinute: m.PerMinute, AllowHTTP: m.AllowHTTP, Profile: m.ID}
}

func (m ModelProfile) validate() error {
	if !profileID.MatchString(m.ID) {
		return fmt.Errorf("模型标识 %q 只能用小写字母、数字和连字符", m.ID)
	}
	if name := strings.TrimSpace(m.Name); name == "" || len(name) > 64 {
		return fmt.Errorf("模型 %s 需要 1-64 字节的名称", m.ID)
	}
	p := m.provider()
	if p.KeyEnv == "" {
		// Stored keys need no variable name; validate the rest with a placeholder.
		p.KeyEnv = "DONGHUANG_LLM_KEY"
	}
	if err := p.Validate(); err != nil {
		return fmt.Errorf("模型「%s」：%w", m.Name, err)
	}
	return nil
}

// validateEndpoint checks only what a connection test needs, so its errors
// name the problem without a profile prefix.
func (m ModelProfile) validateEndpoint() error {
	p := m.provider()
	if p.KeyEnv == "" {
		p.KeyEnv = "DONGHUANG_LLM_KEY"
	}
	return p.Validate()
}

func (r AIRoutes) chain(purpose string) []string {
	if purpose == purposeAssets {
		return r.Assets
	}
	if purpose == purposeAnalysis && len(r.Analysis) > 0 {
		return r.Analysis
	}
	return r.Vulnerabilities
}

// effectiveModels presents a legacy single-model config as one profile serving
// both purposes, without rewriting the file. Saving from the console writes
// the explicit form.
func (c AIConfig) effectiveModels() ([]ModelProfile, AIRoutes, bool) {
	if len(c.Models) > 0 || (c.LLM.Endpoint == "" && c.LLM.Model == "") {
		return c.Models, c.Routes, false
	}
	m := ModelProfile{ID: legacyProfileID, Name: "主模型", Enabled: c.LLM.Enabled, Protocol: c.LLM.Protocol, Endpoint: c.LLM.Endpoint, Model: c.LLM.Model, KeyEnv: c.LLM.KeyEnv, TimeoutMS: c.LLM.TimeoutMS, PerMinute: c.LLM.PerMinute, AllowHTTP: c.LLM.AllowHTTP}
	if c.LLM.Reasoning != (intelligence.ReasoningSettings{}) {
		m.Reasoning = &c.LLM.Reasoning
	}
	// Disabled profiles are skipped at call time, so routing it either way keeps
	// a change to the legacy model visible to the asset profile digest.
	return []ModelProfile{m}, AIRoutes{Assets: []string{legacyProfileID}, Vulnerabilities: []string{legacyProfileID}}, true
}

var ErrModelProtocolRequired = errors.New("已配置的模型协议不能省略；页面可能是旧版本，请刷新后重新选择协议并保存")
var ErrReasoningOmitted = errors.New("旧页面未保留已有推理设置；请刷新页面。如需清除，请明确选择服务商默认")

// Older console tabs rebuild model objects without protocol. Do not let them
// silently turn an explicitly configured provider back into legacy Chat.
func validateModelProtocolUpdate(old, next AIConfig) error {
	previous, _, _ := old.effectiveModels()
	current, _, _ := next.effectiveModels()
	byID := map[string]ModelProfile{}
	for _, m := range previous {
		byID[m.ID] = m
	}
	for _, m := range current {
		old := byID[m.ID]
		if old.Protocol != "" && m.Protocol == "" {
			return ErrModelProtocolRequired
		}
		if old.reasoning() != (intelligence.ReasoningSettings{}) && m.Reasoning == nil {
			return ErrReasoningOmitted
		}
	}
	return nil
}

func (c AIConfig) validateModels() error {
	if len(c.Models) == 0 {
		if len(c.Routes.Assets)+len(c.Routes.Vulnerabilities)+len(c.Routes.Analysis) > 0 {
			return errors.New("尚未配置模型，不能指定用途链")
		}
		return nil
	}
	if c.LLM.Endpoint != "" || c.LLM.Model != "" || c.LLM.Enabled {
		return errors.New("已使用模型列表，请清空旧版 llm 单模型配置")
	}
	if len(c.Models) > maxModelProfiles {
		return fmt.Errorf("最多配置 %d 个模型", maxModelProfiles)
	}
	ids := map[string]bool{}
	for _, m := range c.Models {
		if err := m.validate(); err != nil {
			return err
		}
		if ids[m.ID] {
			return fmt.Errorf("模型标识 %s 重复", m.ID)
		}
		ids[m.ID] = true
	}
	for _, purpose := range allPurposes {
		seen := map[string]bool{}
		chain := c.Routes.chain(purpose)
		if len(chain) > maxModelProfiles {
			return fmt.Errorf("%s 的模型链过长", purposeNames[purpose])
		}
		for _, id := range chain {
			if !ids[id] {
				return fmt.Errorf("%s 引用了不存在的模型 %s", purposeNames[purpose], id)
			}
			if seen[id] {
				return fmt.Errorf("%s 的模型链重复引用 %s", purposeNames[purpose], id)
			}
			seen[id] = true
		}
	}
	return nil
}

func (c AIConfig) anyRouted() bool {
	models, routes, _ := c.effectiveModels()
	enabled := map[string]bool{}
	for _, m := range models {
		enabled[m.ID] = m.Enabled
	}
	for _, id := range append(append(append([]string{}, routes.Assets...), routes.Vulnerabilities...), routes.Analysis...) {
		if enabled[id] {
			return true
		}
	}
	return false
}

// chainLocked resolves a purpose to runtime providers in route order, skipping
// disabled profiles. Keys and the shared meter are attached here only.
func (a *Agent) chainLocked(purpose string) []intelligence.Provider {
	models, routes, _ := a.config.AI.effectiveModels()
	byID := map[string]ModelProfile{}
	for _, m := range models {
		byID[m.ID] = m
	}
	out := []intelligence.Provider{}
	for _, id := range routes.chain(purpose) {
		m, ok := byID[id]
		if !ok || !m.Enabled {
			continue
		}
		p := m.provider()
		p.Secret = a.modelKeys[id]
		p.Purpose = purpose
		p.Note = a.answerNote()
		p.Meter = a.meter
		p.Budget = &a.providerBudget
		out = append(out, p)
	}
	return out
}

// providerLocked picks the model serving a purpose now. The returned reason is
// operator-facing when no model can serve.
func (a *Agent) providerLocked(purpose string) (intelligence.Provider, string) {
	chain := a.chainLocked(purpose)
	if len(chain) == 0 {
		return intelligence.Provider{}, "not_configured"
	}
	p, err := intelligence.First(chain)
	if err != nil {
		for _, candidate := range chain {
			if candidate.HasKey() {
				return intelligence.Provider{}, "cooling"
			}
		}
		return intelligence.Provider{}, "key_missing"
	}
	// The rest of the chain stands by for this call: a reply the first model
	// gets wrong or declines is offered to the next one.
	var next *intelligence.Provider
	for i := len(chain) - 1; i >= 0 && chain[i].Profile != p.Profile; i-- {
		fallback := chain[i]
		fallback.Fallback, fallback.Budget = next, &a.providerBudget
		next = &fallback
	}
	p.Fallback = next
	return p, ""
}

func (a *Agent) keyFile() string { return filepath.Join(filepath.Dir(a.path), "llm-keys.json") }

func (a *Agent) loadModelKeys() error {
	a.modelKeys = map[string]string{}
	b, err := readLimited(a.keyFile(), 16384)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	keys := map[string]string{}
	if err = json.Unmarshal(b, &keys); err != nil {
		return errors.New("模型密钥文件格式无效")
	}
	for id, key := range keys {
		if profileID.MatchString(id) && key != "" && len(key) <= maxStoredKeyBytes {
			a.modelKeys[id] = key
		}
	}
	return nil
}

// SetModelKey stores or clears (empty key) a profile's key. The file is
// written atomically with owner-only permissions next to the host state.
func (a *Agent) SetModelKey(id, key string) error {
	key = strings.TrimSpace(key)
	if !profileID.MatchString(id) {
		return errors.New("模型标识无效")
	}
	if len(key) > maxStoredKeyBytes || strings.ContainsAny(key, "\r\n\t ") {
		return errors.New("密钥格式无效")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.status.Replay {
		return errors.New("离线回放不允许修改模型密钥")
	}
	models, _, _ := a.config.AI.effectiveModels()
	known := false
	for _, m := range models {
		known = known || m.ID == id
	}
	if !known && key != "" {
		return errors.New("请先保存该模型，再设置密钥")
	}
	next := map[string]string{}
	for k, v := range a.modelKeys {
		next[k] = v
	}
	if key == "" {
		delete(next, id)
	} else {
		next[id] = key
	}
	b, err := json.Marshal(next)
	if err != nil {
		return err
	}
	if err = a.writeConfigBytes(a.keyFile(), b); err != nil {
		return configOperation("模型密钥保存失败", err, false)
	}
	_ = os.Chmod(a.keyFile(), 0600)
	a.modelKeys = next
	a.meter.Reset(id)
	a.assetRevision++
	a.touchReadModelLocked()
	return nil
}

func keyHint(key string) string {
	if len(key) < 8 {
		return "已设置"
	}
	return "…" + key[len(key)-4:]
}

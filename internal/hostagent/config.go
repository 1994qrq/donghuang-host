package hostagent

import (
	"bytes"
	"crypto/sha256"
	"donghuang/internal/intelligence"
	"donghuang/internal/storage"
	"donghuang/internal/vuln"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
)

type Config struct {
	Sensors             SensorOptions `json:"sensors"`
	Vulnerabilities     vuln.Options  `json:"vulnerabilities"`
	AI                  AIConfig      `json:"ai"`
	Mode                string        `json:"mode"`
	NetworkMonitor      bool          `json:"network_monitor"`
	ForwardMonitor      bool          `json:"forward_monitor"`
	ManagementAllowlist []string      `json:"management_allowlist"`
	FailureThreshold    int           `json:"failure_threshold"`
	ScanPorts           int           `json:"scan_ports"`
	WindowSeconds       int           `json:"window_seconds"`
	BlockSeconds        int           `json:"block_seconds"`
	// EmergencyStop lets the AI stop a service that shows a break-in and is at
	// severe risk, without waiting for a person. Off unless the owner opts in.
	EmergencyStop bool `json:"emergency_stop,omitempty"`
	// AutoBlockWeb extends enforce mode from SSH password guessing to sources
	// that keep probing a website. A config saved before this existed stays
	// SSH-only: an upgrade must not widen what is blocked.
	AutoBlockWeb bool `json:"auto_block_web,omitempty"`
}

type AIConfig struct {
	AllowEvidenceExport bool `json:"allow_evidence_export"`
	// NoInvestigation stops the assistant from looking things up on the host
	// itself (files, processes, records). It is on unless switched off here,
	// because an assistant that cannot look hands the looking to the owner.
	NoInvestigation bool `json:"no_investigation,omitempty"`
	// LLM is the legacy single-model form, still read and still honored; the
	// console saves models and routes instead.
	LLM    intelligence.Provider `json:"llm"`
	Models []ModelProfile        `json:"models,omitempty"`
	Routes AIRoutes              `json:"routes"`
}

func DefaultConfig() Config {
	return Config{Sensors: defaultSensorOptions(), Vulnerabilities: vuln.DefaultOptions(), Mode: "observe", NetworkMonitor: true, ForwardMonitor: true, ManagementAllowlist: []string{}, FailureThreshold: 8, ScanPorts: 16, WindowSeconds: 120, BlockSeconds: 600, AI: AIConfig{LLM: intelligence.Provider{KeyEnv: "DONGHUANG_LLM_KEY", TimeoutMS: 60000, PerMinute: 6}}}
}

func LoadConfig(path string) (Config, error) {
	c := DefaultConfig()
	b, err := readLimited(path, 32768)
	if err != nil {
		return c, err
	}
	if len(b) > 32768 || len(bytes.TrimSpace(b)) == 0 || bytes.TrimSpace(b)[0] != '{' {
		return c, errors.New("配置必须是有界 JSON 对象")
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err = d.Decode(&c); err != nil {
		return c, err
	}
	// Older releases only installed INPUT. Do not expand saved enforcement
	// to forwarded traffic as a side effect of installing a newer binary.
	var fields map[string]json.RawMessage
	if err = json.Unmarshal(b, &fields); err != nil {
		return c, err
	}
	if _, ok := fields["forward_monitor"]; !ok {
		c.ForwardMonitor = false
	}
	var extra any
	if err = d.Decode(&extra); err != io.EOF {
		return c, errors.New("配置只能包含一个 JSON 对象")
	}
	return c, c.Validate()
}

func (c Config) Validate() error {
	if err := c.Sensors.validate(); err != nil {
		return err
	}
	if c.Vulnerabilities != (vuln.Options{}) {
		if err := c.Vulnerabilities.Validate(); err != nil {
			return err
		}
	}
	if c.AI.LLM != (intelligence.Provider{}) {
		if err := c.AI.LLM.Validate(); err != nil {
			return err
		}
	}
	if err := c.AI.validateModels(); err != nil {
		return err
	}
	if c.AI.anyRouted() && !c.AI.AllowEvidenceExport {
		return errors.New("启用 AI 前需要确认允许发送脱敏资产证据")
	}
	if c.Mode != "observe" && c.Mode != "enforce" {
		return errors.New("mode 必须为 observe 或 enforce")
	}
	if c.ForwardMonitor && !c.NetworkMonitor {
		return errors.New("FORWARD 监测需要同时启用网络监测")
	}
	if c.FailureThreshold < 5 || c.FailureThreshold > 100 || c.ScanPorts < 8 || c.ScanPorts > 100 || c.WindowSeconds < 30 || c.WindowSeconds > 3600 || c.BlockSeconds < 30 || c.BlockSeconds > 3600 {
		return errors.New("检测阈值或临时封禁时长超出允许范围")
	}
	management := false
	if len(c.ManagementAllowlist) > 64 {
		return errors.New("管理白名单最多 64 项")
	}
	for _, raw := range c.ManagementAllowlist {
		prefix, err := netip.ParsePrefix(raw)
		if err != nil || prefix != prefix.Masked() || prefix.Addr().Is4In6() {
			return fmt.Errorf("白名单必须是规范 CIDR: %s", raw)
		}
		if prefix.Bits() == 0 {
			return errors.New("管理白名单不能包含整个互联网")
		}
		if prefix.Addr().IsGlobalUnicast() && !prefix.Addr().IsLoopback() && !prefix.Addr().IsLinkLocalUnicast() {
			management = true
		}
	}
	if c.Mode == "enforce" && (!c.NetworkMonitor || !management) {
		return errors.New("自动封禁需要启用网络监测并配置实际管理来源 CIDR 白名单")
	}
	return nil
}

func (c Config) Protected(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || ip.Zone() != "" || !ip.IsGlobalUnicast() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return true
	}
	return c.managementSource(ip)
}

// An explicit management entry is distinct from the local/reserved safety net.
func (c Config) managementSource(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.Zone() != "" {
		return false
	}
	for _, raw := range c.ManagementAllowlist {
		p, err := netip.ParsePrefix(raw)
		if err == nil && p.Contains(ip) {
			return true
		}
	}
	return false
}

func (c Config) Clone() Config {
	c.Sensors.ManualLogs = append([]LogSource{}, c.Sensors.ManualLogs...)
	c.Sensors.WebRoots = append([]string{}, c.Sensors.WebRoots...)
	c.Sensors.ExpectedEgress = append([]EgressAllowance{}, c.Sensors.ExpectedEgress...)
	c.ManagementAllowlist = append([]string{}, c.ManagementAllowlist...)
	c.AI.Models = append([]ModelProfile(nil), c.AI.Models...)
	for i, m := range c.AI.Models {
		if m.Reasoning != nil {
			r := *m.Reasoning
			c.AI.Models[i].Reasoning = &r
		}
	}
	c.AI.Routes.Assets = append([]string(nil), c.AI.Routes.Assets...)
	c.AI.Routes.Vulnerabilities = append([]string(nil), c.AI.Routes.Vulnerabilities...)
	c.AI.Routes.Analysis = append([]string(nil), c.AI.Routes.Analysis...)
	return c
}

func hostConfigDigest(c Config) string {
	c = c.Clone()
	b, _ := json.Marshal(c)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func SaveConfig(path string, c Config) error {
	if path == "" {
		return errors.New("配置文件路径为空")
	}
	if err := c.Validate(); err != nil {
		return err
	}
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	if len(b) > 32768 {
		return errors.New("配置超过容量限制")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	if previous, readErr := os.ReadFile(path); readErr == nil {
		if err := writeConfigBytes(path+".bak", previous); err != nil {
			return err
		}
	} else if !os.IsNotExist(readErr) {
		return readErr
	}
	return writeConfigBytes(path, b)
}

func restoreConfig(path string, c Config) error {
	if path == "" {
		return errors.New("配置文件路径为空")
	}
	if err := c.Validate(); err != nil {
		return err
	}
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	if len(b) > 32768 {
		return errors.New("配置超过容量限制")
	}
	return writeConfigBytes(path, b)
}

func writeConfigBytes(path string, b []byte, observers ...*storage.WriteMetrics) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	if len(b) >= 1<<20 {
		release, err := storage.Reserve(filepath.Dir(path), int64(len(b)))
		if err != nil {
			return err
		}
		defer release()
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".host-config-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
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
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	for _, metrics := range observers {
		metrics.Record(int64(len(b)))
	}
	if runtime.GOOS == "linux" {
		dir, err := os.Open(filepath.Dir(path))
		if err != nil {
			return err
		}
		defer dir.Close()
		return dir.Sync()
	}
	return nil
}

func (a *Agent) writeConfigBytes(path string, b []byte) (err error) {
	metrics := &a.persistence.otherConfig
	switch path {
	case filepath.Join(filepath.Dir(a.path), "inventory.json"):
		metrics = &a.persistence.inventory
	case a.chatFile():
		metrics = &a.persistence.conversations
	case a.autonomyFile("state"):
		metrics = &a.persistence.autonomyFiles
	case autonomyCursorPath(a.autonomyFile("state")):
		metrics = &a.persistence.autonomyCursor
	default:
		if filepath.Dir(path) == filepath.Join(filepath.Dir(a.path), "autonomy-archive") {
			metrics = &a.persistence.archive
		}
	}
	err = writeConfigBytes(path, b, metrics)
	if err != nil {
		metrics.Failures.Add(1)
	}
	return err
}

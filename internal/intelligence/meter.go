package intelligence

import (
	"context"
	"errors"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Call is one completed model request as recorded for the operator. It holds
// counts and outcomes only, never prompts, evidence or replies.
type Call struct {
	Time            time.Time         `json:"time"`
	Profile         string            `json:"profile"`
	Purpose         string            `json:"purpose"`
	Model           string            `json:"model"`
	Reasoning       ReasoningSettings `json:"reasoning,omitzero"`
	ReasoningTokens *int              `json:"reasoning_tokens,omitempty"`
	OK              bool              `json:"ok"`
	Kind            string            `json:"kind,omitempty"`
	Error           string            `json:"error,omitempty"`
	LatencyMS       int64             `json:"latency_ms"`
	TokensIn        int               `json:"tokens_in"`
	TokensOut       int               `json:"tokens_out"`
	Attempts        int               `json:"attempts"`
	UsageReported   bool              `json:"usage_reported"`
	ModelResponded  bool              `json:"model_responded"`
}

// Health is the circuit breaker view of one model profile.
type Health struct {
	State         string    `json:"state"`
	Failures      int       `json:"failures"`
	CooldownUntil time.Time `json:"cooldown_until,omitempty"`
	LastError     string    `json:"last_error,omitempty"`
	LastOK        time.Time `json:"last_ok,omitempty"`
	Trips         int       `json:"trips"`
}

// Usage aggregates calls for one profile and purpose since the process started.
type Usage struct {
	Profile      string    `json:"profile"`
	Purpose      string    `json:"purpose"`
	Calls        int       `json:"calls"`
	OK           int       `json:"ok"`
	Errors       int       `json:"errors"`
	TokensIn     int       `json:"tokens_in"`
	TokensOut    int       `json:"tokens_out"`
	LatencySum   int64     `json:"-"`
	AvgLatency   int64     `json:"avg_latency_ms"`
	LastCall     time.Time `json:"last_call"`
	Requests     int       `json:"requests"`
	UsageUnknown int       `json:"usage_unknown"`
}

const (
	transientTrip = 3
	recentCalls   = 40
)

// Cool-downs grow while a profile keeps failing after each trip.
var cooldowns = []time.Duration{time.Minute, 5 * time.Minute, 30 * time.Minute}

// Meter records model calls and decides which profiles are healthy. A hard
// failure (bad key, no credit, wrong path) opens the breaker at once; transient
// failures (timeouts, rate limits, server errors) open it after three in a row.
// Malformed model output is recorded but never opens the breaker: it says more
// about the task than about whether the provider is reachable.
type Meter struct {
	mu          sync.Mutex
	health      map[string]*Health
	usage       map[string]*Usage
	recent      []Call
	started     time.Time
	now         func() time.Time
	options     map[string]chatOptions
	optionOrder []string
}

func NewMeter() *Meter {
	return NewMeterWithClock(time.Now)
}

func NewMeterWithClock(now func() time.Time) *Meter {
	return &Meter{health: map[string]*Health{}, usage: map[string]*Usage{}, started: now().UTC(), now: now}
}

// FailureKind splits an error into the breaker's categories. "refused" is a
// model or its provider declining the task on content grounds: the model is
// working, so the breaker stays closed and the task goes to the next model.
func FailureKind(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, errProviderReportedFailure) {
		return "request"
	}
	var configuration *providerConfigurationError
	if errors.As(err, &configuration) {
		return "request"
	}
	if errors.Is(err, context.Canceled) {
		return "cancelled"
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "transient"
	}
	text := err.Error()
	if strings.HasPrefix(text, "model refused") {
		return "refused"
	}
	if strings.HasPrefix(text, "provider status ") {
		code, _ := strconv.Atoi(strings.TrimPrefix(text, "provider status "))
		var upstream *providerHTTPError
		if errors.As(err, &upstream) {
			code = upstream.status
		}
		switch {
		case code == 401 || code == 402 || code == 403 || code == 404:
			return "hard"
		case code == 408 || code == 429 || code >= 500:
			return "transient"
		default:
			return "request"
		}
	}
	if strings.HasPrefix(text, "provider ") {
		return "transient"
	}
	return "output"
}

func (m *Meter) Record(c Call) {
	if m == nil || c.Profile == "" {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if c.Time.IsZero() {
		c.Time = m.now().UTC()
	}
	key := c.Profile + "\x00" + c.Purpose
	u := m.usage[key]
	if u == nil {
		u = &Usage{Profile: c.Profile, Purpose: c.Purpose}
		m.usage[key] = u
	}
	u.Calls++
	u.Requests += c.Attempts
	if c.ModelResponded && !c.UsageReported {
		u.UsageUnknown++
	}
	u.TokensIn += c.TokensIn
	u.TokensOut += c.TokensOut
	u.LatencySum += c.LatencyMS
	u.LastCall = c.Time
	if c.OK {
		u.OK++
	} else {
		u.Errors++
	}
	m.recent = append(m.recent, c)
	if len(m.recent) > recentCalls {
		m.recent = m.recent[len(m.recent)-recentCalls:]
	}
	h := m.healthLocked(c.Profile)
	if c.OK {
		h.Failures = 0
		h.LastOK = c.Time
		h.CooldownUntil = time.Time{}
		h.Trips = 0
		return
	}
	h.LastError = c.Error
	if h.Trips > 0 && !h.CooldownUntil.After(m.now()) && c.Kind != "cancelled" {
		m.tripLocked(h)
		return
	}
	switch c.Kind {
	case "hard":
		m.tripLocked(h)
	case "transient":
		h.Failures++
		if h.Failures >= transientTrip {
			m.tripLocked(h)
		}
	}
}

// Observe applies a failure to a profile's breaker without counting it as
// usage: an operator's connection test of the saved configuration is evidence
// about the provider, not work done for a purpose.
func (m *Meter) Observe(profile, kind, text string) {
	if m == nil || profile == "" {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	h := m.healthLocked(profile)
	h.LastError = text
	if h.Trips > 0 && !h.CooldownUntil.After(m.now()) && kind != "cancelled" {
		m.tripLocked(h)
		return
	}
	switch kind {
	case "hard":
		m.tripLocked(h)
	case "transient":
		h.Failures++
		if h.Failures >= transientTrip {
			m.tripLocked(h)
		}
	}
}

// MarkOK records a successful contact for health without counting usage.
func (m *Meter) MarkOK(profile string) {
	if m == nil || profile == "" {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	h := m.healthLocked(profile)
	h.Failures, h.Trips, h.CooldownUntil, h.LastOK = 0, 0, time.Time{}, m.now().UTC()
}

// Ignore an obsolete probe if a manual test, config change or concurrent
// request has already settled this particular trip.
func (m *Meter) FinishProbe(profile string, started Health, success bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	h := m.health[profile]
	if h == nil || started.State != "half_open" || h.Trips != started.Trips || !h.CooldownUntil.Equal(started.CooldownUntil) {
		return
	}
	if success {
		h.Failures, h.Trips, h.CooldownUntil, h.LastOK, h.LastError = 0, 0, time.Time{}, m.now().UTC(), ""
	} else {
		h.LastError = "后台连通性探测失败"
		m.tripLocked(h)
	}
}

func (m *Meter) healthLocked(profile string) *Health {
	h := m.health[profile]
	if h == nil {
		h = &Health{}
		m.health[profile] = h
	}
	return h
}

func (m *Meter) tripLocked(h *Health) {
	step := h.Trips
	if step >= len(cooldowns) {
		step = len(cooldowns) - 1
	}
	h.CooldownUntil = m.now().UTC().Add(cooldowns[step])
	h.Trips++
	h.Failures = 0
}

// Available reports whether a profile may be used now.
func (m *Meter) Available(profile string) bool {
	if m == nil {
		return true
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	h := m.health[profile]
	return h == nil || !h.CooldownUntil.After(m.now())
}

func (m *Meter) Health(profile string) Health {
	if m == nil {
		return Health{State: "unknown"}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	h := m.health[profile]
	if h == nil {
		return Health{State: "unknown"}
	}
	out := *h
	switch {
	case h.CooldownUntil.After(m.now()):
		out.State = "cooling"
	case h.Trips > 0:
		out.State = "half_open"
	case h.Failures > 0:
		out.State = "degraded"
	case !h.LastOK.IsZero():
		out.State = "ok"
	default:
		out.State = "unknown"
	}
	return out
}

// Reset clears a profile's breaker, or every breaker when profile is empty.
func (m *Meter) Reset(profile string) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for key, h := range m.health {
		if profile == "" || key == profile {
			h.Failures = 0
			h.Trips = 0
			h.CooldownUntil = time.Time{}
		}
	}
}

// Snapshot returns usage per profile and purpose plus the most recent calls,
// newest first.
func (m *Meter) Snapshot() (usage []Usage, recent []Call, since time.Time) {
	if m == nil {
		return nil, nil, time.Time{}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, u := range m.usage {
		v := *u
		if v.Calls > 0 {
			v.AvgLatency = v.LatencySum / int64(v.Calls)
		}
		usage = append(usage, v)
	}
	sort.Slice(usage, func(i, j int) bool {
		if usage[i].Profile != usage[j].Profile {
			return usage[i].Profile < usage[j].Profile
		}
		return usage[i].Purpose < usage[j].Purpose
	})
	for i := len(m.recent) - 1; i >= 0; i-- {
		recent = append(recent, m.recent[i])
	}
	return usage, recent, m.started
}

// Key returns the credential a request will carry: a stored secret first,
// then the configured environment variable.
func (p Provider) Key() string {
	if p.Secret != "" {
		return p.Secret
	}
	if p.KeyEnv != "" && envName.MatchString(p.KeyEnv) {
		return os.Getenv(p.KeyEnv)
	}
	return ""
}

func (p Provider) HasKey() bool { return p.Key() != "" }

// BudgetName keeps each profile's per-minute budget separate, so a busy
// purpose cannot starve another model.
func (p Provider) BudgetName() string {
	if p.Profile != "" {
		return "llm:" + p.Profile
	}
	return "llm"
}

var errNoProvider = errors.New("没有可用的模型")

// First returns the first chain member that has a key and is not cooling down.
// When every member is cooling down it reports why instead of guessing.
func First(chain []Provider) (Provider, error) {
	cooling := false
	for _, p := range chain {
		if !p.HasKey() {
			continue
		}
		if p.Meter != nil && !p.Meter.Available(p.Profile) {
			cooling = true
			continue
		}
		return p, nil
	}
	if cooling {
		return Provider{}, errors.New("链上的模型都在熔断冷却中")
	}
	return Provider{}, errNoProvider
}

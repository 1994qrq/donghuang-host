package intelligence

import (
	"errors"
	"testing"
	"time"
)

func TestHardFailureTripsAtOnceTransientAfterThree(t *testing.T) {
	m := NewMeter()
	m.Record(Call{Profile: "a", OK: false, Kind: "hard", Error: "provider status 401"})
	if m.Available("a") || m.Health("a").State != "cooling" {
		t.Fatal("a rejected key must open the breaker immediately")
	}
	for i := 0; i < 2; i++ {
		m.Record(Call{Profile: "b", Kind: "transient"})
	}
	if !m.Available("b") || m.Health("b").State != "degraded" {
		t.Fatal("two transient failures must not open the breaker")
	}
	m.Record(Call{Profile: "b", Kind: "transient"})
	if m.Available("b") {
		t.Fatal("third transient failure must open the breaker")
	}
}

func TestOutputErrorsNeverOpenBreaker(t *testing.T) {
	m := NewMeter()
	for i := 0; i < 10; i++ {
		m.Record(Call{Profile: "a", Kind: FailureKind(errors.New("model returned malformed JSON"))})
	}
	if !m.Available("a") {
		t.Fatal("malformed output is a task problem, not an unreachable provider")
	}
}

func TestCooldownGrowsAndSuccessOrResetClears(t *testing.T) {
	m := NewMeter()
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	m.now = func() time.Time { return now }
	m.Record(Call{Profile: "a", Kind: "hard"})
	first := m.Health("a").CooldownUntil.Sub(now)
	now = now.Add(2 * time.Minute)
	m.Record(Call{Profile: "a", Kind: "hard"})
	if second := m.Health("a").CooldownUntil.Sub(now); first != time.Minute || second != 5*time.Minute {
		t.Fatal("cool-down did not grow", first, second)
	}
	m.Reset("a")
	if !m.Available("a") {
		t.Fatal("reset did not reopen the profile")
	}
	m.Record(Call{Profile: "a", Kind: "hard"})
	m.Record(Call{Profile: "a", OK: true})
	if !m.Available("a") || m.Health("a").State != "ok" {
		t.Fatal("success did not close the breaker")
	}
}

func TestFailureKinds(t *testing.T) {
	for text, want := range map[string]string{"provider status 401": "hard", "provider status 402": "hard", "provider status 429": "transient", "provider status 503": "transient", "provider status 400": "request", "provider connection failed": "transient", "model returned empty content": "output"} {
		if got := FailureKind(errors.New(text)); got != want {
			t.Fatal(text, got, want)
		}
	}
}

func TestFirstSkipsMissingKeysAndCoolingProfiles(t *testing.T) {
	m := NewMeter()
	m.Record(Call{Profile: "primary", Kind: "hard"})
	chain := []Provider{{Profile: "nokey", Meter: m}, {Profile: "primary", Secret: "k1", Meter: m}, {Profile: "backup", Secret: "k2", Meter: m}}
	p, err := First(chain)
	if err != nil || p.Profile != "backup" {
		t.Fatal("expected the healthy backup", p.Profile, err)
	}
	m.Record(Call{Profile: "backup", Kind: "hard"})
	if _, err = First(chain); err == nil {
		t.Fatal("an all-cooling chain must say so")
	}
}

func TestUsageKeepsCountsNotContent(t *testing.T) {
	m := NewMeter()
	m.Record(Call{Profile: "a", Purpose: "assets", OK: true, LatencyMS: 100, TokensIn: 10, TokensOut: 5})
	m.Record(Call{Profile: "a", Purpose: "assets", Kind: "transient", LatencyMS: 300})
	usage, recent, _ := m.Snapshot()
	if len(usage) != 1 || usage[0].Calls != 2 || usage[0].OK != 1 || usage[0].Errors != 1 || usage[0].AvgLatency != 200 || usage[0].TokensIn != 10 {
		t.Fatal("aggregate wrong", usage)
	}
	if len(recent) != 2 || recent[0].OK {
		t.Fatal("recent calls must be newest first", recent)
	}
}

func TestModelsURL(t *testing.T) {
	if u, err := ModelsURL("https://api.example.com/v1/chat/completions"); err != nil || u != "https://api.example.com/v1/models" {
		t.Fatal(u, err)
	}
	if _, err := ModelsURL("https://api.example.com/v1/responses"); err == nil {
		t.Fatal("a non-chat endpoint must not be guessed")
	}
}

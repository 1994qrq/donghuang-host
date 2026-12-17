package hostagent

import (
	"strings"
	"testing"
	"time"
)

func TestEngagementReportsOnlyRecordedStages(t *testing.T) {
	a, _ := newConfiguredAgent(t)
	a.mu.Lock()
	if e := a.engagementLocked(time.Now()); e.Available || len(e.Steps) != 0 {
		a.mu.Unlock()
		t.Fatalf("no alerts must yield no engagement: %+v", e)
	}
	a.mu.Unlock()
	now := time.Now().UTC()
	seedAlerts(t, a,
		Alert{ID: "plain", Kind: "web_probe", Source: "198.51.100.9", Severity: "high", Time: now.Add(-time.Minute), FirstSeen: now.Add(-time.Hour), Count: 3},
		Alert{ID: "info", Kind: "maintenance_change", Source: "local", Severity: "info", Time: now},
	)
	a.mu.Lock()
	e := a.engagementLocked(time.Now())
	a.mu.Unlock()
	if !e.Available || e.AlertID != "plain" {
		t.Fatalf("maintenance noise must not be picked: %+v", e)
	}
	byKey := map[string]EngagementStep{}
	for _, s := range e.Steps {
		byKey[s.Key] = s
	}
	if byKey["detect"].State != "done" || byKey["correlate"].State != "pending" || byKey["respond"].State != "pending" || byKey["verify"].State != "unavailable" {
		t.Fatalf("stages must reflect what was recorded: %+v", e.Steps)
	}
	// A correlated risk outranks a newer plain alert.
	seedAlerts(t, a,
		Alert{ID: "risky", Kind: "web_probe", Source: "198.51.100.10", Severity: "high", Time: now.Add(-2 * time.Minute), RiskEvidence: []RiskEvidence{{CVE: "CVE-X", Component: "nginx", Status: "affected"}}},
		Alert{ID: "newer", Kind: "port_scan", Source: "198.51.100.11", Severity: "high", Time: now},
	)
	a.mu.Lock()
	e = a.engagementLocked(time.Now())
	a.mu.Unlock()
	if e.AlertID != "risky" {
		t.Fatalf("version-risk correlation must be preferred, got %s", e.AlertID)
	}
	// An applied receipt completes "respond" but never "verify".
	a.mu.Lock()
	state := a.stateCopyLocked(a.effectiveCursorLocked())
	a.mu.Unlock()
	state.Actions = append(state.Actions, ActionReceipt{ID: "r1", Kind: "block", AlertID: "risky", Status: "applied", Detail: "内核已接受", Time: now})
	if err := a.commitEvidence(state, now); err != nil {
		t.Fatal(err)
	}
	a.mu.Lock()
	e = a.engagementLocked(time.Now())
	a.mu.Unlock()
	byKey = map[string]EngagementStep{}
	for _, s := range e.Steps {
		byKey[s.Key] = s
	}
	if byKey["respond"].State != "done" || byKey["verify"].State == "done" {
		t.Fatalf("execution success must not imply verified effect: %+v", e.Steps)
	}
	// Only what the kernel counted completes the last stage, and a source that
	// never came back is reported as exactly that.
	for packets, want := range map[uint64]string{37: "37 个数据包", 0: "没有再发来"} {
		a.mu.Lock()
		state = a.stateCopyLocked(a.effectiveCursorLocked())
		a.mu.Unlock()
		state.BlockEffects = map[string]BlockEffect{"198.51.100.10": {Packets: packets, Since: now, Updated: now}}
		if err := a.commitEvidence(state, now); err != nil {
			t.Fatal(err)
		}
		a.mu.Lock()
		e = a.engagementLocked(time.Now())
		a.mu.Unlock()
		verify := e.Steps[len(e.Steps)-1]
		if verify.Key != "verify" || verify.State != "done" || !strings.Contains(verify.Detail, want) {
			t.Fatalf("the kernel's count is the effect: %+v", verify)
		}
	}
}

func TestEngagementReviewReceiptIsNotAKernelAction(t *testing.T) {
	a, _ := newConfiguredAgent(t)
	now := time.Now().UTC()
	seedAlerts(t, a, Alert{ID: "a1", Kind: "web_probe", Source: "198.51.100.9", Severity: "high", Time: now})
	a.mu.Lock()
	state := a.stateCopyLocked(a.effectiveCursorLocked())
	a.mu.Unlock()
	state.Actions = append(state.Actions, ActionReceipt{ID: "r1", Kind: "resolve", AlertID: "a1", Status: "applied", Detail: "操作已执行并记录", Time: now})
	if err := a.commitEvidence(state, now); err != nil {
		t.Fatal(err)
	}
	a.mu.Lock()
	e := a.engagementLocked(time.Now())
	a.mu.Unlock()
	for _, s := range e.Steps {
		if s.Key == "respond" && (strings.Contains(s.Detail, "内核") || !strings.Contains(s.Detail, "未执行任何网络动作")) {
			t.Fatalf("a review action must not be described as a kernel action: %q", s.Detail)
		}
	}
}

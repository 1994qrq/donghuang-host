package hostagent

import (
	"strings"
	"testing"
	"time"
)

func TestBehaviorReadinessReasonMatchesBoolean(t *testing.T) {
	now := time.Now()
	for _, tc := range []struct {
		name, phase, reason string
		at                  time.Time
		ready               bool
	}{
		{"initial", "starting", "awaiting_first_success", time.Time{}, false},
		{"stale_active", "active", "evidence_stale", now.Add(-3 * time.Minute), false},
		{"stale_persisting", "persisting", "evidence_stale", now.Add(-3 * time.Minute), false},
		{"failed_recent", "error", "scan_failed", now, false},
		{"future", "active", "clock_ahead", now.Add(time.Minute), false},
		{"fresh_scan", "scanning", "fresh", now.Add(-time.Minute), true},
		{"fresh_persist", "persisting", "fresh", now.Add(-time.Minute), true},
		{"inactive", "disabled", "collector_inactive", now, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := &Agent{status: Status{Behavior: tc.phase, BehaviorLastScan: tc.at, BehaviorDetail: "扫描正常；当前扫描未发现变化"}}
			v := a.behaviorReadinessLocked(now)
			if v.Ready != tc.ready || v.Reason != tc.reason || a.readinessChecksLocked(now)["behavior"] != v.Ready {
				t.Fatalf("inconsistent readiness: %+v", v)
			}
			if !v.Ready && strings.Contains(v.Detail, "扫描正常") {
				t.Fatal("old successful text concealed failed readiness")
			}
			result := a.Readiness()
			observed := result["behavior"].(behaviorReadiness)
			if observed.Ready != result["checks"].(map[string]bool)["behavior"] || observed.Detail != result["details"].(map[string]string)["behavior"] {
				t.Fatal("HTTP fields did not share the same derivation")
			}
		})
	}
}

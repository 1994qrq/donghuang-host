package hostagent

import (
	"testing"
	"time"
)

// The first screen must be able to answer "what happened today, how often,
// and when". A total with no breakdown is not an answer.
func TestTodayLocked(t *testing.T) {
	now := time.Date(2026, 11, 21, 15, 0, 0, 0, time.Local)
	today := func(h int) time.Time {
		return time.Date(2026, 11, 21, h, 0, 0, 0, time.Local)
	}
	a := &Agent{state: State{Alerts: []Alert{
		{ID: "p1", Kind: "web_probe", Severity: "medium", Time: today(9), Count: 4},
		{ID: "p2", Kind: "web_probe", Severity: "medium", Time: today(13), Count: 2},
		{ID: "r1", Kind: "web_recon", Severity: "high", Time: today(10), Count: 1},
		{ID: "m1", Kind: "maintenance_change", Severity: "info", Time: today(11), Count: 5},
		{ID: "y1", Kind: "web_probe", Severity: "medium", Time: today(9).AddDate(0, 0, -1), Count: 9},
	}}}

	got := a.todayLocked(now)
	if got["count"].(int) != 7 {
		t.Fatalf("want 7 today (4+2+1, info and yesterday excluded), got %v", got["count"])
	}
	groups := got["groups"].([]*todayGroup)
	if len(groups) != 2 {
		t.Fatalf("want 2 groups, got %d", len(groups))
	}
	if groups[0].Kind != "web_probe" || groups[0].Count != 6 {
		t.Fatalf("largest group first, want web_probe x6, got %+v", *groups[0])
	}
	if !groups[0].First.Equal(today(9)) || !groups[0].Last.Equal(today(13)) {
		t.Fatalf("want span 09:00–13:00, got %s–%s", groups[0].First, groups[0].Last)
	}
	if len(groups[0].Examples) != 2 {
		t.Fatalf("want both alerts as examples, got %d", len(groups[0].Examples))
	}
	if groups[0].Label == "" || groups[0].Label == "web_probe" {
		t.Fatalf("label must be plain words, got %q", groups[0].Label)
	}
}

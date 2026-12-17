package intelligence

import (
	"testing"
	"time"
)

func TestHalfOpenHonorsManualRecoveryAndRejectsOldProbe(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	m := NewMeterWithClock(func() time.Time { return now })
	m.Record(Call{Profile: "p", Kind: "hard"})
	now = now.Add(time.Minute)
	h := m.Health("p")
	if h.State != "half_open" || !m.Available("p") {
		t.Fatal(h)
	}
	m.Observe("p", "transient", "timeout")
	if m.Available("p") || m.Health("p").CooldownUntil.Sub(now) != 5*time.Minute {
		t.Fatal(m.Health("p"))
	}
	m.FinishProbe("p", h, true)
	if m.Available("p") {
		t.Fatal("obsolete success reopened second cooldown")
	}
	now = now.Add(5 * time.Minute)
	h = m.Health("p")
	m.MarkOK("p")
	m.FinishProbe("p", h, false)
	if m.Health("p").State != "ok" {
		t.Fatal("obsolete failure replaced manual success")
	}
}

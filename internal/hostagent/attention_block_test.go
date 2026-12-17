package hostagent

import (
	"testing"
	"time"
)

// A reader of the timeline asks one question about a source: is it shut out
// now, until when, and has it been shut out before. These cases pin the
// answer to records the agent already keeps, and pin what is NOT counted.
func TestAttentionBlockFor(t *testing.T) {
	now := time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	later := now.Add(10 * time.Minute)
	earlier := now.Add(-40 * time.Minute)

	t.Run("active automatic block", func(t *testing.T) {
		state := State{Blocks: map[string]time.Time{"203.0.113.9": later}}
		got := attentionBlockFor(&state, "203.0.113.9", now)
		if got == nil || !got.Active || !got.Until.Equal(later) || got.Permanent {
			t.Fatalf("want active until %s, got %+v", later, got)
		}
		if got.Times != 0 {
			t.Fatalf("no blocked alert recorded yet, want 0 times, got %d", got.Times)
		}
	})

	t.Run("permanent manual block", func(t *testing.T) {
		state := State{ManualBlocks: map[string]time.Time{"203.0.113.9": {}}}
		got := attentionBlockFor(&state, "203.0.113.9", now)
		if got == nil || !got.Active || !got.Permanent || !got.Until.IsZero() {
			t.Fatalf("want active permanent block, got %+v", got)
		}
	})

	t.Run("two past blocks, now released", func(t *testing.T) {
		state := State{Alerts: []Alert{
			{Source: "203.0.113.9", Action: "blocked", Time: earlier, Expires: earlier.Add(10 * time.Minute)},
			{Source: "203.0.113.9", Action: "blocked", Time: now.Add(-5 * time.Minute), Expires: now.Add(5 * time.Minute)},
		}}
		got := attentionBlockFor(&state, "203.0.113.9", now)
		if got == nil {
			t.Fatal("want a summary for a source that was blocked twice")
		}
		if got.Active {
			t.Fatal("both blocks are past the alert expiry, want not active")
		}
		if got.Times != 2 {
			t.Fatalf("want 2 blocks counted, got %d", got.Times)
		}
		if !got.LastBlocked.Equal(now.Add(-5 * time.Minute)) {
			t.Fatalf("want the newer block as last, got %s", got.LastBlocked)
		}
		if !got.PrevBlocked.Equal(earlier) {
			t.Fatalf("want the older block as previous, got %s", got.PrevBlocked)
		}
	})

	t.Run("released is not a block", func(t *testing.T) {
		state := State{Alerts: []Alert{
			{Source: "203.0.113.9", Action: "released", Time: now.Add(-time.Minute)},
		}}
		if got := attentionBlockFor(&state, "203.0.113.9", now); got != nil {
			t.Fatalf("a release is not a block, want nil, got %+v", got)
		}
	})

	t.Run("other sources do not leak in", func(t *testing.T) {
		state := State{Alerts: []Alert{
			{Source: "198.51.100.7", Action: "blocked", Time: earlier, Expires: earlier.Add(time.Minute)},
		}}
		if got := attentionBlockFor(&state, "203.0.113.9", now); got != nil {
			t.Fatalf("want nil for an untouched source, got %+v", got)
		}
	})

	t.Run("non-IP source has no firewall state", func(t *testing.T) {
		state := State{Blocks: map[string]time.Time{"local": later}}
		if got := attentionBlockFor(&state, "local", now); got != nil {
			t.Fatalf("want nil for a non-address source, got %+v", got)
		}
	})
}

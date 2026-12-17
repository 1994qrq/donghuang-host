package hostagent

import (
	"testing"
	"time"
)

// A timed ban the agent placed under its own authority is stored in the manual
// set, because that is the only set that survives a restart. The console must
// still say who decided it: crediting the owner with a ban they never made is
// the one thing a record of actions must not do.
func TestAnAutonomousBanIsNotCreditedToTheOwner(t *testing.T) {
	a, _ := actionAgent(t)
	now := time.Now().UTC()
	until := now.Add(10 * time.Minute)

	a.mu.Lock()
	a.state.ManualBlocks["198.51.100.20"] = until
	a.state.Actions = append(a.state.Actions, ActionReceipt{
		ID: "job-autonomous", Kind: "block", Source: "198.51.100.20",
		Status: "applied", Origin: "autonomous", Expires: until, Time: now,
	})
	blocks := a.activeBlocksLocked(now)
	protection := a.sourceProtectionLocked("198.51.100.20", now)
	a.mu.Unlock()

	if len(blocks) != 1 || blocks[0].Origin != "autonomous" {
		t.Fatalf("an agent-placed ban was labelled with someone else's decision: %+v", blocks)
	}
	if len(protection.Rules) != 1 || protection.Rules[0].Origin != "autonomous" {
		t.Fatalf("the current-rule view credited the owner: %+v", protection.Rules)
	}
}

// The rule engine's escalation to a permanent ban leaves no receipt; the alert
// that ordered it is the record. That ban is automatic, not the owner's.
func TestAnEscalatedPermanentBanReadsAsAutomatic(t *testing.T) {
	a, _ := actionAgent(t)
	now := time.Now().UTC()

	a.mu.Lock()
	a.state.ManualBlocks["198.51.100.40"] = time.Time{}
	a.state.Alerts = append(a.state.Alerts, Alert{
		ID: "alert-escalated", Source: "198.51.100.40", Time: now.Add(-time.Minute),
		Kind: "web_probe", Action: "blocked", PermanentBan: true,
	})
	blocks := a.activeBlocksLocked(now)
	a.mu.Unlock()

	if len(blocks) != 1 || !blocks[0].Permanent || blocks[0].Origin != "automatic" {
		t.Fatalf("an escalated ban was credited to the owner: %+v", blocks)
	}
}

// The owner's own ban keeps its own name, and a rule no receipt explains is not
// upgraded to "the agent did it" on a guess.
func TestOnlyAReceiptCanAttributeABanToTheAgent(t *testing.T) {
	a, _ := actionAgent(t)
	now := time.Now().UTC()

	a.mu.Lock()
	a.state.ManualBlocks["198.51.100.30"] = now.Add(10 * time.Minute)
	a.state.Actions = append(a.state.Actions, ActionReceipt{
		ID: "job-manual", Kind: "block", Source: "198.51.100.30",
		Status: "applied", Origin: "manual", Expires: now.Add(10 * time.Minute), Time: now,
	})
	a.state.ManualBlocks["198.51.100.31"] = time.Time{}
	blocks := a.activeBlocksLocked(now)
	a.mu.Unlock()

	for _, block := range blocks {
		switch block.Source {
		case "198.51.100.30":
			if block.Origin != "manual" || block.Permanent {
				t.Fatalf("the owner's timed ban was relabelled: %+v", block)
			}
		case "198.51.100.31":
			if block.Origin != "manual" || !block.Permanent {
				t.Fatalf("an unexplained permanent ban was attributed without evidence: %+v", block)
			}
		}
	}
}

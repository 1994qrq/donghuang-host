package vuln

import "testing"

func TestComponentGapOnlyRoundsRetainAbsorptionAudit(t *testing.T) {
	gap := Coverage{Kind: "component_gap", ScopeKey: "same", Path: "alinux", Component: "example", Version: "0:1-1.al8", Architecture: "x86_64", Facts: map[string]string{"source_rpm": "example-1-1.al8.src.rpm"}}
	previous := Snapshot{Coverage: []Coverage{gap}}
	previous.Coverage[0].AbsorbedIDs = []string{"old-unknown-1", "old-unknown-2"}
	for round := 0; round < 3; round++ {
		current := Snapshot{Coverage: []Coverage{gap}}
		carryComponentAbsorption(&current, previous)
		if len(current.Coverage[0].AbsorbedIDs) != 2 || len(current.Findings) != 0 {
			t.Fatal("gap-only round lost audit or created verdict", round, current)
		}
		previous = current
	}
	changed := gap
	changed.Architecture = "aarch64"
	current := Snapshot{Coverage: []Coverage{changed}}
	carryComponentAbsorption(&current, previous)
	if len(current.Coverage[0].AbsorbedIDs) != 0 {
		t.Fatal("audit crossed architecture")
	}
}

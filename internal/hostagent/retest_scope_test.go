package hostagent

import (
	"donghuang/internal/vuln"
	"encoding/json"
	"os"
	"testing"
	"time"
)

func TestLegacyScopeRetestKeepsOriginalProofAndBytes(t *testing.T) {
	a := retestAgent(t)
	old := Retest{FindingID: "legacy-scoped", Component: "example", Outcome: "fixed", Detail: "original target-level conclusion", ProofVersion: 1, Finished: time.Now().UTC(), Proofs: []vuln.Coverage{{ID: "old-proof", Path: "ubuntu", State: "checked", TargetKeys: []string{"old-v1-target"}, Conclusion: "not_affected"}}}
	b, err := json.Marshal([]Retest{old})
	if err != nil {
		t.Fatal(err)
	}
	if err = writeConfigBytes(a.retestFile(), b); err != nil {
		t.Fatal(err)
	}
	a.loadRetests()
	got := a.retestForLocked(old.FindingID)
	if got == nil || got.Outcome != "unsure" || got.ReasonCode != "legacy_scope_unverified" || got.Original == nil || got.Original.Outcome != "fixed" || len(got.Proofs) != 1 || got.Proofs[0].ID != "old-proof" {
		t.Fatal(got)
	}
	backup, err := os.ReadFile(a.retestFile() + ".before-proof-v3-" + sensorID(string(b)))
	if err != nil || string(backup) != string(b) {
		t.Fatal("original bytes lost", err)
	}
	before, _ := os.ReadFile(a.retestFile())
	a.loadRetests()
	after, _ := os.ReadFile(a.retestFile())
	if string(before) != string(after) {
		t.Fatal("migration repeated")
	}
}

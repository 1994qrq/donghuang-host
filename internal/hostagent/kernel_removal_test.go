package hostagent

import (
	"donghuang/internal/vuln"
	"strings"
	"testing"
)

func TestRetestCannotTurnRemovalIntoFixed(t *testing.T) {
	a := retestAgent(t)
	r, err := a.RequestRetest("dep", a.revision)
	if err != nil {
		t.Fatal(err)
	}
	rescan(t, a, "partial", vuln.Finding{ID: "dep", Component: "minimist", Installed: "1.2.0", Status: "removed", Path: "osv", Reason: "本地对象已移除，不能证明修复"})
	got := a.retestForLocked(r.FindingID)
	if got == nil || got.Outcome != "unsure" || len(got.ProofIDs) > 0 {
		t.Fatalf("removal became fixed: %+v", got)
	}
	if _, err = a.RequestRetest("dep", a.revision); err == nil || !strings.Contains(err.Error(), "移除不等于修复") {
		t.Fatal("removed object offered repair retest", err)
	}
}

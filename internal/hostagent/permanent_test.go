package hostagent

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPermanentManualBlockHasNoTimeoutAndSurvivesRestart(t *testing.T) {
	a, runner := actionAgent(t)
	config, rev := a.ConfigSnapshot()
	request := ActionRequest{Kind: "block", Source: "198.51.100.20", Permanent: true, Confirmed: true}
	receipt, err := a.PerformAction(context.Background(), request, rev, runner)
	if err != nil || receipt.Status != "applied" || !receipt.Permanent || !receipt.Expires.IsZero() {
		t.Fatal(receipt, err)
	}
	if !manualBlocked(a.state.ManualBlocks, request.Source, time.Now().Add(365*24*time.Hour)) {
		t.Fatal("permanent expired")
	}
	if manualBlocked(a.state.ManualBlocks, "198.51.100.21", time.Now()) {
		t.Fatal("absent key treated as permanent")
	}
	f := &Firewall{Config: config, ManualBlocks: a.state.ManualBlocks}
	rules, err := f.compose(false, nil)
	if err != nil || !strings.Contains(rules, "manual_v4 { 198.51.100.20 }") || strings.Contains(rules, "198.51.100.20 timeout") {
		t.Fatal(rules, err)
	}
	restored, err := NewWithConfig(config, filepath.Dir(a.path), false, a.configPath)
	if err != nil || !manualBlocked(restored.state.ManualBlocks, request.Source, time.Now()) {
		t.Fatal("restart lost block", err)
	}
	blocks := restored.activeBlocksLocked(time.Now())
	if len(blocks) != 1 || !blocks[0].Permanent {
		t.Fatal(blocks)
	}
	_, rev = a.ConfigSnapshot()
	_, err = a.PerformAction(context.Background(), ActionRequest{Kind: "release", Source: request.Source, Confirmed: true}, rev, runner)
	if err != nil || manualBlocked(a.state.ManualBlocks, request.Source, time.Now()) {
		t.Fatal("release failed", err)
	}
}

func TestPermanentBlockUpgradeAndManagementProtection(t *testing.T) {
	a, runner := actionAgent(t)
	_, rev := a.ConfigSnapshot()
	a.state.Blocks["198.51.100.20"] = time.Now().Add(time.Minute)
	if p := a.PreviewAction(ActionRequest{Kind: "block", Source: "192.0.2.99", Permanent: true}); p.Allowed {
		t.Fatal("management blocked")
	}
	receipt, err := a.PerformAction(context.Background(), ActionRequest{Kind: "block", Source: "198.51.100.20", Permanent: true, Confirmed: true}, rev, runner)
	if err != nil || !receipt.Permanent || len(a.state.Blocks) != 0 {
		t.Fatal(receipt, err)
	}
	_, rev = a.ConfigSnapshot()
	_, err = a.PerformAction(context.Background(), ActionRequest{Kind: "allowlist", Source: "198.51.100.20", Confirmed: true}, rev, runner)
	if err != nil || len(a.state.ManualBlocks) != 0 {
		t.Fatal("allowlist failed to withdraw permanent", err)
	}
}

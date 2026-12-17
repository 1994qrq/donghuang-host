package hostagent

import (
	"net/http/httptest"
	"testing"
	"time"

	"donghuang/internal/inventory"
)

func TestCatalogUsesActualExecutorsAndRecoveryBoundaries(t *testing.T) {
	a := &Agent{config: DefaultConfig(), state: State{Actions: []ActionReceipt{{ID: "one", Kind: "restrict_port", Status: "applied", Time: time.Now()}, {ID: "review", Kind: "bulk_resolve", Status: "applied"}}}}
	items := a.strategyCatalogLocked(time.Now())
	if len(items) != 36 {
		t.Fatal(len(items))
	}
	for _, s := range items {
		if !s.Available && len(s.ActionKinds) != 0 {
			t.Fatal("planned executor exposed", s)
		}
		if s.ID != 4 && s.ID != 9 && s.ID != 22 && s.ID != 32 && s.Available {
			t.Fatal("invented host capability", s)
		}
	}
	if items[31].Runs != 1 || items[31].Applied != 1 || items[21].Runs != 0 {
		t.Fatal("non-action review counted as defense outcome")
	}
	if items[27].Recovery == items[35].Recovery {
		t.Fatal("recovery boundaries conflated")
	}
}

func TestIdentityCoverageDeduplicatesListenersAndDoesNotInventAccuracy(t *testing.T) {
	p := inventory.Process{PID: 12, Executable: "/usr/bin/custom", Unit: "custom.service"}
	a := &Agent{inventory: inventory.Snapshot{Assets: []inventory.Asset{
		{ID: "tcp", Protocol: "tcp", ObservedType: "unknown", Processes: []inventory.Process{p}, Profile: inventory.Profile{Status: "ready", Inference: &inventory.Inference{Service: "example"}}},
		{ID: "udp", Protocol: "udp", ObservedType: "unknown", Processes: []inventory.Process{p}},
		{ID: "unix", Protocol: "unix", ObservedType: "unknown", Processes: []inventory.Process{p}},
		{ID: "unowned", Protocol: "tcp", ObservedType: "unknown"},
	}}}
	m := a.identityMetricsLocked()
	if m["network_listeners"] != 3 || m["local_sockets"] != 1 || m["service_groups"] != 1 || m["inferred_service_groups"] != 1 || m["unowned_assets"] != 1 || m["accuracy"] != nil {
		t.Fatal(m)
	}
}

func TestAlertDetailDoesNotCountAnotherAlertFromSameIPAsItsReceipt(t *testing.T) {
	a := &Agent{config: DefaultConfig(), state: State{Alerts: []Alert{{ID: "a", Source: "198.51.100.1", MemberIDs: []string{"member"}}}, Actions: []ActionReceipt{{ID: "other", AlertID: "b", Source: "198.51.100.1"}, {ID: "valid", AlertID: "member", Source: "198.51.100.1"}}}}
	d, ok := a.alertDetail("a")
	if !ok {
		t.Fatal("missing detail")
	}
	receipts := d["actions"].([]ActionReceipt)
	if len(receipts) != 1 || receipts[0].ID != "valid" {
		t.Fatal(receipts)
	}
}

func TestGraphUsesExactActionLinksAndNeverInventsExploitation(t *testing.T) {
	now := time.Now()
	a := &Agent{config: DefaultConfig()}
	a.state = State{Alerts: []Alert{{ID: "a", Kind: "web_probe", Summary: "probe", Source: "198.51.100.9", Evidence: []string{"e", "missing"}, MemberIDs: []string{"member"}, AssetIDs: []string{"asset"}, AssetContext: []AssetContext{{ID: "asset", Type: "nginx", Port: 80}}, RiskEvidence: []RiskEvidence{{FindingID: "finding", CVE: "CVE-TEST", Status: "suspected"}}}}, Events: []Event{{ID: "e", Kind: "web_probe", AssetIDs: []string{"asset"}, Time: now}}, Actions: []ActionReceipt{{ID: "wrong", AlertID: "different", Source: "198.51.100.9", Kind: "block", Status: "applied"}, {ID: "right", AlertID: "member", Kind: "restrict_port", Status: "failed"}}}
	a.inventory = inventory.Snapshot{Assets: []inventory.Asset{{ID: "asset", Profile: inventory.Profile{Inference: &inventory.Inference{Service: "nginx?", Confidence: .5, EvidenceIDs: []string{"process"}}}}}}
	g := a.evidenceGraph(httptest.NewRequest("GET", "/api/v1/graph?alert_id=a", nil))
	if g.MissingEvidence != 1 || g.ShownAlerts != 1 {
		t.Fatal(g)
	}
	nodes := map[string]bool{}
	infer := false
	for _, n := range g.Nodes {
		nodes[n.ID] = true
		if n.ID == "receipt:wrong" {
			t.Fatal("same-source receipt misattributed")
		}
		if n.Kind == "inference" {
			infer = n.State == "inferred"
		}
	}
	if !nodes["receipt:right"] || !infer {
		t.Fatal("missing exact member receipt or inference")
	}
	for _, e := range g.Edges {
		if !nodes[e.Source] || !nodes[e.Target] || len(e.EvidenceIDs) == 0 || e.Basis == "" {
			t.Fatal("unbacked edge", e)
		}
		if e.Relation == "exploited" {
			t.Fatal("invented exploitation")
		}
	}
}

func TestOutcomeDoesNotTreatProbeOrAppliedReceiptAsVerifiedEffect(t *testing.T) {
	a := &Agent{state: State{Alerts: []Alert{{Kind: "web_probe"}}, Events: []Event{{Kind: "web_rule_hit", Detail: "HTTP GET；状态 403；模块动作 block；信号 x"}, {Kind: "web_rule_hit", Detail: "HTTP GET；状态 200；模块动作 allow；信号 x"}}, Actions: []ActionReceipt{{Kind: "block", Status: "applied"}, {Kind: "bulk_resolve", Status: "applied"}, {Kind: "restrict_port", Status: "failed"}}}}
	out := a.outcomesLocked()
	if out["detected_alerts"] != 1 || out["rule_blocked_requests"] != 1 || out["applied_actions"] != 1 || out["verified_effects"] != 0 || out["dropped_packets"] != uint64(0) {
		t.Fatal(out)
	}
	// Proof is what the kernel dropped, per source.
	a.state.BlockEffects = map[string]BlockEffect{"203.0.113.9": {Packets: 12}, "203.0.113.10": {Packets: 0}}
	out = a.outcomesLocked()
	if out["verified_effects"] != 1 || out["dropped_packets"] != uint64(12) || out["blocked_sources"] != 3 {
		t.Fatal(out)
	}
}

func TestRateLimitReceiptsAndRollbackBelongToTheirOwnStrategy(t *testing.T) {
	now := time.Now()
	a := &Agent{config: DefaultConfig(), state: State{Actions: []ActionReceipt{
		{ID: "r1", Kind: "limit_rate", Status: "applied", RestrictionID: "p1", Time: now},
		{ID: "r2", Kind: "release_port", Status: "applied", RestrictionID: "p1", Time: now},
		{ID: "r3", Kind: "restrict_port", Status: "applied", RestrictionID: "p2", Time: now},
		{ID: "r4", Kind: "release_port", Status: "applied", RestrictionID: "p2", Time: now},
		{ID: "r5", Kind: "release_port", Status: "applied", RestrictionID: "legacy", Time: now},
	}}}
	items := a.strategyCatalogLocked(now)
	if items[3].Runs != 2 || items[3].Applied != 2 {
		t.Fatalf("rate limit and its rollback must count under 以逸待劳: %+v", items[3])
	}
	if items[31].Runs != 3 {
		t.Fatalf("allow-list, its rollback and a legacy rollback count under 空城计: %+v", items[31])
	}
	if got := items[3].ActionKinds; len(got) != 2 || got[0] != "limit_rate" {
		t.Fatalf("executor kinds not exposed: %v", got)
	}
}

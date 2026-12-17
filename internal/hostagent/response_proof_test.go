package hostagent

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAppliedOutcomesCountReceiptsAndUnlinkedHistoryOnce(t *testing.T) {
	now := time.Now().UTC()
	agent := &Agent{}
	trigger := Alert{ID: "trigger", Kind: "web_honeypot", Source: "203.0.113.5", Action: "blocked"}
	agent.state.Alerts = []Alert{trigger, {ID: "covered", Kind: "port_scan", Action: "blocked", ActionReused: true}, {ID: "legacy", Kind: "ssh_bruteforce", Action: "blocked"}}
	recordAutomaticBlock(&agent.state, trigger, now)
	agent.state.Actions = append(agent.state.Actions, ActionReceipt{ID: "separate-owner-decision", AlertID: "trigger", Kind: "block", Status: "applied", Origin: "manual"})
	out := agent.outcomesLocked()
	if out["applied_actions"] != 3 || out["applied_receipts"] != 2 || out["historical_blocks_without_receipt"] != 1 {
		t.Fatal(out)
	}
	strategy := agent.strategyCatalogLocked(now)[21]
	if strategy.Applied != 3 || strategy.Runs != 3 {
		t.Fatal("strategy counted reused actions or double-counted alerts", strategy)
	}
}

func TestReconTriggerSurvivesCheckpointWithoutCreditingErrorOrQueryValues(t *testing.T) {
	agent, root, name, now := checkpointWebAgent(t)
	appendCheckpointLog(t, name, checkpointAccess(now, "/.git/config?session=private-test-marker", 403))
	agent.readWebLogsAt(context.Background(), root, now.Add(time.Second))
	reader, err := New(agent.config, filepath.Dir(agent.path), false)
	if err != nil {
		t.Fatal(err)
	}
	if len(reader.state.Alerts) != 1 {
		t.Fatalf("expected one aggregate alert, got %d", len(reader.state.Alerts))
	}
	alert := reader.state.Alerts[0]
	view, ok := reader.alertDetail(alert.ID)
	if !ok || view["missing_evidence"] != 0 || strings.Contains(alert.Summary, "404") {
		t.Fatalf("incomplete or invented proof: %+v", alert)
	}
	var sample, aggregate Event
	for _, event := range view["evidence"].([]Event) {
		if event.Kind == "web_honeypot" {
			aggregate = event
		}
		if event.Category == "recon_sample" {
			sample = event
		}
	}
	if sample.HTTPStatus != 403 || sample.Method != "GET" || sample.Path != "/.git/config" || sample.Hash == "" || sample.Request == nil || sample.Request.LogPath == "" || !stringIn(aggregate.CausalIDs, sample.ID) {
		t.Fatalf("no traceable trigger: %+v / %+v", sample, aggregate)
	}
	if aggregate.HTTPStatus != 0 {
		t.Fatal("copied a single response onto the entire window")
	}
	if _, err := reader.freshSourceEvidenceLocked(sample.Source, []string{aggregate.ID, sample.ID}, now.Add(2*time.Second)); err == nil {
		t.Fatal("sample unlocked autonomous renewal")
	}
	raw, err := json.Marshal(view)
	if err != nil || strings.Contains(string(raw), "private-test-marker") {
		t.Fatal("raw query leaked into evidence", err)
	}
}

package hostagent

import (
	"context"
	"donghuang/internal/inventory"
	"slices"
	"strings"
	"testing"
	"time"
)

func observedSourceCheck(a *Agent, source string, now time.Time) ChatCheck {
	z := newAliaser(nil, nil)
	result, _ := a.checkEvents(checkRequest{Source: source}, z)
	return ChatCheck{Tool: "events", ObservedAt: now, ResultHash: autonomyDigest(result), ExecutionFacts: deriveCheckExecutionFacts("events", result, z)}
}

func TestAutonomyBlockRevalidatesOccurrenceAndPriorContainment(t *testing.T) {
	for _, name := range []string{"fresh", "old_read_now", "future", "response_shape", "self_check", "missing", "already_blocked", "expired_same_evidence", "new_after_expiry", "wrong_source", "corroborated_network", "uncorroborated_network"} {
		t.Run(name, func(t *testing.T) {
			a, _, _ := hostAllInTestAgent(t)
			now := time.Now().UTC()
			source := "203.0.113.45"
			e := Event{ID: "original", Time: now.Add(-time.Second), Kind: "web_probe", Source: source, Pattern: "sensitive_probe_path", Path: "/.env"}
			want := name == "fresh" || name == "new_after_expiry" || name == "corroborated_network"
			switch name {
			case "corroborated_network", "uncorroborated_network":
				e.Kind = "network_probe"
				if name == "corroborated_network" {
					a.state.Alerts = []Alert{{ID: "native-port-scan", Kind: "port_scan", Source: source, Time: now, Evidence: []string{e.ID}}}
				}
			case "old_read_now":
				e.Time = now.Add(-48 * time.Hour)
			case "future":
				e.Time = now.Add(time.Second)
			case "response_shape":
				e.Kind = "web_response_pattern"
			case "self_check":
				e.Category = "self_check"
			case "already_blocked":
				a.state.Blocks[source] = now.Add(time.Minute)
			case "expired_same_evidence", "new_after_expiry":
				a.state.Actions = []ActionReceipt{{ID: "prior", Kind: "block", Source: source, Status: "applied", Time: now.Add(-3 * time.Minute), Expires: now.Add(-time.Minute)}}
				if name == "expired_same_evidence" {
					e.Time = now.Add(-2 * time.Minute)
				}
			}
			a.state.Events = []Event{e}
			check := observedSourceCheck(a, source, now)
			if name == "missing" {
				a.state.Events = nil
			}
			if name == "wrong_source" {
				a.state.Events[0].Source = "203.0.113.46"
			}
			_, err := a.autonomySourceEvidence(source, []ChatCheck{check}, now)
			if (err == nil) != want {
				t.Fatalf("accepted=%v want=%v err=%v", err == nil, want, err)
			}
		})
	}
}

func TestSourceTasksReuseEvidenceAcrossExpiryAndRestart(t *testing.T) {
	a, _, _ := hostAllInTestAgent(t)
	now := time.Now().UTC()
	source := "203.0.113.45"
	a.state.Events = []Event{{ID: "e1", Time: now, Kind: "web_probe", Source: source}, {ID: "e2", Time: now, Kind: "web_recon", Source: source}}
	a.state.Alerts = []Alert{{ID: "a", Kind: "web_probe", Source: source, Summary: "probe", Severity: "medium", Time: now, Evidence: []string{"e1"}}, {ID: "b", Kind: "web_recon", Source: source, Summary: "same campaign", Severity: "high", Time: now, Evidence: []string{"e1", "e2"}}}
	a.reconcileAutonomyTasksLocked(now)
	var idx int
	count := 0
	for i, x := range a.autonomy.Tasks {
		if x.Source == source {
			count++
			idx = i
		}
	}
	if count != 1 || len(a.autonomy.Tasks[idx].Refs) != 2 {
		t.Fatal("source evidence not grouped", a.autonomy.Tasks)
	}
	task := a.autonomy.Tasks[idx]
	a.autonomy.Tasks[idx].State = "investigating"
	a.autonomy.Tasks[idx].LastCaseID = "case-one"
	a.autonomy.Cases = []autonomyCase{{ID: "case-one", TaskID: task.ID, TaskFingerprint: task.Fingerprint, State: "no_action", Updated: now, Detail: "no new evidence"}}
	a.reconcileAutonomyTasksLocked(now.Add(time.Second))
	a.loadAutonomy()
	a.autonomyTaskInputs = nil
	a.reconcileAutonomyTasksLocked(now.Add(time.Hour))
	for _, x := range a.autonomy.Tasks {
		if x.Source == source && eligibleAutonomyTask(x, now.Add(time.Hour)) {
			t.Fatal("old evidence was scheduled again after expiry/restart")
		}
	}
	newNow := now.Add(time.Hour + time.Second)
	a.state.Events = append(a.state.Events, Event{ID: "e3", Time: newNow, Kind: "web_probe", Source: source})
	a.state.Alerts[0].Evidence = append(a.state.Alerts[0].Evidence, "e3")
	a.readGeneration.Add(1)
	a.reconcileAutonomyTasksLocked(newNow)
	ready := false
	for _, x := range a.autonomy.Tasks {
		if x.Source == source && eligibleAutonomyTask(x, newNow) {
			ready = true
		}
	}
	if !ready {
		t.Fatal("new original evidence did not reopen investigation")
	}
}

func TestResponsePatternIsBoundedObservationAcrossSites(t *testing.T) {
	d := NewDetector(DefaultConfig())
	now := time.Now().UTC()
	for i := 0; i < 30; i++ {
		at := now.Add(time.Duration(i) * 20 * time.Minute)
		d.pruneReplies(at)
		if e, ok := d.observeReply(replyEvent(itoa(i), "203.0.113.45", "/v1/messages", 403, 190+i%2, at), at); ok {
			t.Fatal("low-frequency traffic accumulated across hours", e)
		}
	}
	d = NewDetector(DefaultConfig())
	for i := 0; i < 20; i++ {
		e := replyEvent(itoa(i), "203.0.113.45", "/v1/messages", 403, 190+i%2, now)
		e.VHost = itoa(i%2) + ".invalid"
		if _, ok := d.observeReply(e, now); ok {
			t.Fatal("separate vhosts accumulated together")
		}
	}
	d = NewDetector(DefaultConfig())
	var observation Event
	for i := 0; i < 20; i++ {
		e, ok := d.observeReply(replyEvent(itoa(i), "203.0.113.45", "/v1/messages", 403, 190+i%2, now), now)
		if ok {
			observation = e
		}
	}
	if observation.Kind != "web_response_pattern" || strings.Contains(observation.Summary, "这是盲注") || attackShaped(observation.Kind) {
		t.Fatal("response shape became attack proof", observation)
	}
	s := State{Events: []Event{{ID: "old", Kind: "web_blind_probe", Summary: "旧版错误判断"}}, Alerts: []Alert{{ID: "old-alert", Kind: "web_blind_probe", Summary: "旧版错误判断", Severity: "high", Action: "blocked"}}, Actions: []ActionReceipt{{ID: "receipt", Status: "applied"}}}
	normalizeLegacyResponseObservations(&s)
	if s.Events[0].OriginalSummary != "旧版错误判断" || s.Alerts[0].Severity != "low" || s.Alerts[0].Action != "blocked" || s.Actions[0].ID != "receipt" {
		t.Fatal("classification correction lost audit history")
	}
	s.Alerts = append(s.Alerts, Alert{ID: "proxy-old", Kind: "web_recon", Action: "observe", ActionDetail: "这个地址同时带着许多不同的客户端，是 CDN、运营商共享出口或中转"})
	normalizeLegacyResponseObservations(&s)
	if s.Alerts[1].OriginalActionDetail == "" || !strings.Contains(s.Alerts[1].ActionDetail, "现已撤回") || s.Alerts[1].Action != "observe" {
		t.Fatal("legacy proxy exemption still appears current or history was changed")
	}
}

func TestDualStackAndDistinctDestinationsKeepCorrectOwners(t *testing.T) {
	now := time.Now().UTC()
	a := &Agent{}
	id := inventory.ListenerIdentity{Program: "frps", Application: "RDP", ApplicationBasis: "local_protocol_handshake", ApplicationObservedAt: now}
	v4 := serviceAsset("v4", 15648, "all_interfaces", "/opt/frps")
	v4.Address = "0.0.0.0"
	v4.ListenerEvidence = &id
	v6 := v4
	v6.ID = "v6"
	v6.Address = "::"
	a.inventory = inventory.Snapshot{CollectedAt: now, Assets: []inventory.Asset{v4, v6}}
	ports := a.sessionPortsLocked()
	entry, ok := ports[15648]
	if !ok {
		t.Fatal("dual stack disappeared")
	}
	for _, dst := range []string{"192.0.2.20", "2001:db8::20"} {
		info, ok := sessionEndpointInfo(entry, dst)
		if !ok || !info.RemoteManagement || !slices.Contains([]string{"v4", "v6"}, info.AssetID) {
			t.Fatal("destination not bound to real endpoint", info)
		}
	}
	web := serviceAsset("web", 15648, "specific_address", "/usr/sbin/nginx")
	web.Address = "192.0.2.30"
	a.inventory.Assets = append(a.inventory.Assets, web)
	entry = a.sessionPortsLocked()[15648]
	if _, ok := sessionEndpointInfo(entry, web.Address); ok {
		t.Fatal("web endpoint inherited RDP policy")
	}
	if info, ok := sessionEndpointInfo(entry, "192.0.2.20"); !ok || info.AssetID != "v4" {
		t.Fatal("specific web bind hid unrelated wildcard service")
	}
}

func TestLargeOrdinaryCheckpointsPreserveImmediateSecurityEvidence(t *testing.T) {
	a, root, logfile, now := checkpointWebAgent(t)
	a.persistence.lastBytes.Store(8 << 20)
	if a.bulkCheckpointInterval() != 3*time.Minute {
		t.Fatal("large state did not receive bounded coalescing")
	}
	writes := a.persistence.writes.Load()
	appendCheckpointLog(t, logfile, checkpointAccess(now, "/ordinary", 200))
	a.readWebLogsAt(context.Background(), root, now.Add(5*time.Second))
	if a.persistence.writes.Load() != writes {
		t.Fatal("ordinary counter bypassed coalescing")
	}
	appendCheckpointLog(t, logfile, checkpointAccess(now.Add(6*time.Second), "/.env", 404))
	a.readWebLogsAt(context.Background(), root, now.Add(10*time.Second))
	if a.persistence.writes.Load() <= writes || len(a.state.Alerts) == 0 {
		t.Fatal("security evidence waited for ordinary checkpoint")
	}
}

func TestUnchangedAutonomyAvoidsDiskWritesButPersistsIntent(t *testing.T) {
	a, _, _ := hostAllInTestAgent(t)
	if e := a.saveAutonomyLocked(); e != nil {
		t.Fatal(e)
	}
	before := a.persistence.autonomyWrites.Load()
	for i := 0; i < 5; i++ {
		a.autonomy.BudgetCursor++
		if e := a.saveAutonomyLocked(); e != nil {
			t.Fatal(e)
		}
	}
	if a.persistence.autonomyWrites.Load() != before || a.persistence.autonomySkipped.Load() < 5 {
		t.Fatal("unchanged autonomy state was rewritten")
	}
	a.autonomy.Reservations = append(a.autonomy.Reservations, autonomyReservation{CaseID: "new-intent", At: time.Now().UTC()})
	if e := a.saveAutonomyLocked(); e != nil {
		t.Fatal(e)
	}
	a.loadAutonomy()
	if len(a.autonomy.Reservations) != 1 || a.autonomy.Reservations[0].CaseID != "new-intent" {
		t.Fatal("execution intent was not durable")
	}
}

func TestLegacyReconCountsAndChangedDirectoryCannotClaimEvidence(t *testing.T) {
	now := time.Now().UTC()
	a := &Agent{}
	old := reconObservation{Source: "203.0.113.45", Window: now, Requests: 50, Errors: 50}
	for i := range old.PathBits {
		old.PathBits[i] = ^uint64(0)
	}
	s := State{Sensors: SensorState{Recon: map[string]reconObservation{old.Source: old}}}
	if _, raised := a.observeRecon(Event{Source: old.Source, Time: now, HTTPStatus: 200, Path: "/"}, &s, now); raised || s.Sensors.Recon[old.Source].distinctPaths() != 0 {
		t.Fatal("old double-bit counters survived format upgrade")
	}
	for _, state := range []string{"identity_changed", "identity_unavailable"} {
		h := AuditHealth{State: "active", WebReadback: true, WebRoots: []string{"/var/www"}, WebCoverage: []AuditRootStatus{{Path: "/var/www/app", State: state}}}
		if auditCoversRoot(h, "/var/www/app/public") {
			t.Fatal("unstable directory was shown as covered", state)
		}
	}
}

func TestAutonomousBlockRechecksEvidenceAfterPreview(t *testing.T) {
	a, runner := enforcingAgent(t)
	runner.calls = nil
	now := time.Now().UTC()
	source := "203.0.113.45"
	a.state.Events = []Event{{ID: "proof", Time: now.Add(-time.Second), Kind: "web_probe", Source: source, Pattern: "sensitive_probe_path"}}
	r := ActionRequest{Kind: "block", Source: source, TTL: 60, Reason: "isolated admission regression", autonomous: true, autonomousJobID: strings.Repeat("a", 32), autonomousEventIDs: []string{"proof"}}
	p := a.PreviewAction(r)
	if !p.Allowed {
		t.Fatal(p)
	}
	r.PreviewToken = p.PreviewToken
	a.mu.Lock()
	a.state.Events[0].Time = now.Add(-48 * time.Hour)
	a.mu.Unlock()
	if _, err := a.PerformAction(context.Background(), r, p.Revision, runner); err == nil {
		t.Fatal("valid preview bypassed stale original evidence")
	}
	if len(runner.calls) != 0 || len(a.state.Actions) != 0 {
		t.Fatal("stale evidence reached the executor or produced a pending receipt")
	}
}

func TestContainedSourceDoesNotStartAnotherModelCase(t *testing.T) {
	a, p, c := hostAllInTestAgent(t)
	now := time.Now().UTC()
	source := "203.0.113.45"
	a.state.Events = []Event{{ID: "e", Time: now, Kind: "web_probe", Source: source}}
	a.state.Alerts = []Alert{{ID: "a", Kind: "web_probe", Source: source, Severity: "high", Time: now, Evidence: []string{"e"}}}
	a.state.Blocks[source] = now.Add(time.Minute)
	a.reconcileAutonomyTasksLocked(now)
	var tasks []autonomyTask
	for _, x := range a.autonomy.Tasks {
		if x.Source == source {
			tasks = append(tasks, x)
		}
	}
	if len(tasks) != 1 {
		t.Fatal("source task missing")
	}
	a.autonomy.Tasks = tasks
	a.scheduleHostAutonomyLocked(c, p, now.Add(time.Second), true)
	if len(a.autonomy.Cases) != 0 || len(a.autonomy.Reservations) != 0 {
		t.Fatal("already-contained source started another model case")
	}
	if eligibleAutonomyTask(a.autonomy.Tasks[0], now.Add(2*time.Minute)) {
		t.Fatal("expiry alone reopened the old investigation")
	}
}

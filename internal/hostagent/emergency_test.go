package hostagent

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"donghuang/internal/inventory"
	"donghuang/internal/vuln"
)

type fakeServices struct {
	available bool
	fail      error
	calls     []string
	// old stands for a helper from before remedies existed.
	old      bool
	requests []map[string]any
}

func (f *fakeServices) Available() bool { return f.available }
func (f *fakeServices) Can(action string) bool {
	return action == "stop" || action == "start" || !f.old
}
func (f *fakeServices) Request(_ context.Context, action, unit string) error {
	f.calls = append(f.calls, action+" "+unit)
	return f.fail
}
func (f *fakeServices) Submit(_ context.Context, request map[string]any) error {
	b, _ := json.Marshal(request)
	f.calls = append(f.calls, string(b))
	f.requests = append(f.requests, request)
	return f.fail
}

type emergencyHarness struct {
	t        *testing.T
	a        *Agent
	services *fakeServices
	model    *chatModel
}

// emergencySetup builds a host with one exposed web service that has a shell
// spawned from it and a confirmed high-severity vulnerability.
func emergencySetup(t *testing.T, verdict map[string]any) emergencyHarness {
	t.Helper()
	server, model := fakeChatModel(t, verdict)
	c := modelConfig(server.URL + "/v1/chat/completions")
	c.EmergencyStop = true
	a := newModelAgent(t, c)
	_ = a.SetModelKey("spare", "key-spare-000")
	services := &fakeServices{available: true}
	now := time.Now().UTC().Add(-time.Minute)
	a.mu.Lock()
	a.services = services
	a.inventory.Assets = []inventory.Asset{
		{ID: "web", Protocol: "tcp", Port: 8080, BindScope: "all_interfaces", ObservedType: "nodejs", Processes: []inventory.Process{{PID: 10, Unit: "shop.service"}}},
		{ID: "ssh", Protocol: "tcp", Port: 22, BindScope: "all_interfaces", ObservedType: "ssh", Processes: []inventory.Process{{PID: 11, Unit: "ssh.service"}}},
		{ID: "local", Protocol: "tcp", Port: 9000, BindScope: "loopback", ObservedType: "python", Processes: []inventory.Process{{PID: 12, Unit: "internal.service"}}},
		{ID: "loose", Protocol: "tcp", Port: 9100, BindScope: "all_interfaces", ObservedType: "python", Processes: []inventory.Process{{PID: 13}}},
	}
	a.vulnState.Completed = now
	a.vulnState.Findings = []vuln.Finding{{ID: "f1", Vulnerability: "CVE-2026-0001", Component: "shop", Status: "affected", Severity: "high", AssetIDs: []string{"web"}, DirectAssetIDs: []string{"web"}}}
	a.state.Events = append(a.state.Events, Event{ID: "ev-shell", Kind: "web_shell", Time: now, Path: "/usr/bin/dash", AssetIDs: []string{"web"}, Summary: "Web 服务进程派生了 shell"})
	a.state.Alerts = append(a.state.Alerts, Alert{ID: "al-shell", Kind: "web_shell", Source: "local", Severity: "high", Time: now, AssetIDs: []string{"web"}, Evidence: []string{"ev-shell"}, Count: 1})
	a.state.Events[0].Sensor, a.state.Events[0].Source, a.state.Events[0].AuditID = "auditd", "local", "boot:1"
	a.state.Events[0].ProcessChain = []ProcessEvidence{{PID: 10, Unit: "shop.service"}}
	addNativeSignal(a, "web_egress", now)
	a.mu.Unlock()
	publishTestReadModels(t, a)
	return emergencyHarness{t: t, a: a, services: services, model: model}
}

func addNativeSignal(a *Agent, kind string, now time.Time) {
	a.state.Events = append(a.state.Events, Event{ID: "ev-signal", AuditID: "boot:2", Source: "local", Sensor: "auditd", Kind: kind, Time: now, AssetIDs: []string{"web"}, ProcessChain: []ProcessEvidence{{PID: 10, Unit: "shop.service"}}})
	a.state.Alerts = append(a.state.Alerts, Alert{ID: "al-signal", Kind: kind, Time: now, Source: "local", AssetIDs: []string{"web"}, Evidence: []string{"ev-signal"}, Count: 1})
}

func TestEmergencyCannotStopOnUncorroboratedOrChangedEvidence(t *testing.T) {
	for name, mutate := range map[string]func(*Agent){
		"script write and high CVE": func(a *Agent) {
			a.state.Alerts[0].Kind = "web_script_write"
			a.state.Events[0].Kind = "web_script_write"
		},
		"only shell and CVE": func(a *Agent) { a.state.Alerts = a.state.Alerts[:1] },
		"same audit event":   func(a *Agent) { a.state.Events[1].AuditID = "boot:1" },
		"stale event":        func(a *Agent) { a.state.Events[1].Time = time.Now().Add(-time.Hour) },
		"future alert":       func(a *Agent) { a.state.Alerts[0].Time = time.Now().Add(time.Hour) },
		"lost evidence":      func(a *Agent) { a.state.Events = nil },
		"different service":  func(a *Agent) { a.state.Events[1].ProcessChain[0].Unit = "other.service" },
		"assistant":          func(a *Agent) { a.state.Events[0].Category = "assistant_check" },
		"expected egress":    func(a *Agent) { a.state.Events[1].Category = "expected_dependency" },
		"maintenance": func(a *Agent) {
			a.state.Sensors.Maintenance = &MaintenanceWindow{Started: time.Now().Add(-time.Minute), Until: time.Now().Add(time.Hour)}
		},
		"revoked":      func(a *Agent) { a.config.EmergencyStop = false },
		"changed unit": func(a *Agent) { a.inventory.Assets[0].Processes[0].Unit = "other.service" },
	} {
		t.Run(name, func(t *testing.T) {
			h := emergencySetup(t, map[string]any{"decision": "stop", "confidence": 1, "reason": "fixture"})
			c := h.cases()[0]
			h.a.mu.Lock()
			mutate(h.a)
			h.a.mu.Unlock()
			h.a.emergencyTick(context.Background(), time.Now().UTC())
			if h.asked() != 0 {
				t.Fatal("ineligible evidence reached model")
			}
			h.a.emergencyStop(context.Background(), c, "stale verdict")
			if len(h.services.calls) != 0 || len(h.reviews()) != 1 || h.reviews()[0].Status != "hold" {
				t.Fatal("stale verdict was not safely held")
			}
		})
	}
}

func (h emergencyHarness) cases() []emergencyCase {
	publishTestReadModels(h.t, h.a)
	h.a.mu.Lock()
	defer h.a.mu.Unlock()
	return h.a.emergencyCasesLocked(time.Now().UTC())
}

func TestEmergencyStopsABreachedServiceWhenTheAIIsConfident(t *testing.T) {
	h := emergencySetup(t, map[string]any{"decision": "stop", "confidence": 0.93, "reason": "网站进程派生命令行，且存在已确认高危漏洞"})
	if cases := h.cases(); len(cases) != 1 || cases[0].Unit != "shop.service" || len(cases[0].Findings) != 1 {
		t.Fatalf("the breached, vulnerable service must be the only case: %+v", cases)
	}
	h.a.state.Events[0].Path = "/tmp/UNTRUSTED_SENTINEL"
	h.a.state.Alerts[1].Summary = "UNTRUSTED_SENTINEL"
	h.a.emergencyTick(context.Background(), time.Now().UTC())
	if strings.Join(h.services.calls, ",") != "stop shop.service" {
		t.Fatal("expected exactly one stop of the breached service", h.services.calls)
	}
	sent := h.model.last()
	if strings.Contains(sent, "UNTRUSTED_SENTINEL") || !strings.Contains(sent, "shop.service") || !strings.Contains(sent, "CVE-2026-0001") {
		t.Fatal("the model must see the service and the confirmed risk", sent)
	}
	h.a.mu.Lock()
	stopped, ok := h.a.state.Sensors.Stopped["shop.service"]
	inbox := h.a.inboxLocked(time.Now().UTC())
	last := h.a.state.Actions[len(h.a.state.Actions)-1]
	h.a.mu.Unlock()
	if !ok || stopped.Origin != "ai" || last.Kind != "stop_service" || last.Origin != "ai" || last.Status != "applied" {
		t.Fatalf("the stop must be recorded as the AI's: %+v %+v", stopped, last)
	}
	found := false
	for _, g := range inbox {
		found = found || (g.Kind == "service_stopped" && g.Unit == "shop.service" && g.Risk == riskDanger)
	}
	if !found {
		t.Fatalf("the owner must see the stop as an urgent matter: %+v", inbox)
	}
	// Once only: the same evidence does not trigger again.
	h.a.emergencyTick(context.Background(), time.Now().UTC())
	if len(h.services.calls) != 1 {
		t.Fatal("a case must be considered once", h.services.calls)
	}
	// The owner restores it; the AI then leaves it alone for a day.
	h.a.mu.Lock()
	revision := h.a.revision
	h.a.mu.Unlock()
	if _, err := h.a.PerformAction(context.Background(), ActionRequest{Kind: "start_service", Unit: "shop.service", Confirmed: true}, revision, nil); err != nil {
		t.Fatal(err)
	}
	h.a.mu.Lock()
	_, still := h.a.state.Sensors.Stopped["shop.service"]
	override := h.a.state.Sensors.Overrides["shop.service"]
	h.a.emergencySeen = nil
	h.a.state.Alerts = append(h.a.state.Alerts, Alert{ID: "al-shell-2", Kind: "web_shell", Source: "local", Severity: "high", Time: time.Now().UTC(), AssetIDs: []string{"web"}, Count: 1})
	inbox = h.a.inboxLocked(time.Now().UTC())
	h.a.mu.Unlock()
	if still || !override.After(time.Now().Add(23*time.Hour)) || h.services.calls[1] != "start shop.service" {
		t.Fatal("restore must clear the stop and set the owner's override", still, override, h.services.calls)
	}
	for _, g := range inbox {
		if g.Kind == "service_stopped" {
			t.Fatal("the stop matter must close when the service is restored")
		}
	}
	if cases := h.cases(); len(cases) != 0 {
		t.Fatal("a service the owner restored must not be stopped again", cases)
	}
}

func TestEmergencyHoldsWhenTheAIIsUnsureOrUnavailable(t *testing.T) {
	for name, verdict := range map[string]map[string]any{
		"hold":           {"decision": "hold", "confidence": 0.9, "reason": "更像是应用自身调用脚本"},
		"low confidence": {"decision": "stop", "confidence": 0.55, "reason": "证据不足"},
	} {
		h := emergencySetup(t, verdict)
		h.a.emergencyTick(context.Background(), time.Now().UTC())
		h.a.mu.Lock()
		last := h.a.state.Actions[len(h.a.state.Actions)-1]
		stopped := len(h.a.state.Sensors.Stopped)
		h.a.mu.Unlock()
		if len(h.services.calls) != 0 || stopped != 0 || last.Kind != "emergency_review" || last.Status != "hold" {
			t.Fatalf("%s: the service must keep running and the decision be recorded: %v %+v", name, h.services.calls, last)
		}
	}
	// Without consent to send evidence the model is never asked.
	h := emergencySetup(t, map[string]any{"decision": "stop", "confidence": 1, "reason": "x"})
	h.a.mu.Lock()
	h.a.config.AI.AllowEvidenceExport = false
	h.a.mu.Unlock()
	h.a.emergencyTick(context.Background(), time.Now().UTC())
	if len(h.services.calls) != 0 || h.model.last() != "" {
		t.Fatal("no consent, no model call, no stop")
	}
}

func TestEmergencyMarksUnreadyVulnerabilityEvidenceAndKeepsIndependentSignals(t *testing.T) {
	h := emergencySetup(t, map[string]any{"decision": "hold", "confidence": 0.9, "reason": "仍需核对现场"})
	inv := h.a.inventory
	inv.CollectedAt = time.Now().UTC().Add(time.Second)
	part, err := prepareGroupInventory(inv)
	if err != nil {
		t.Fatal(err)
	}
	h.a.mu.Lock()
	h.a.publishInventoryReadLocked(inv, part)
	h.a.state.Alerts = h.a.state.Alerts[:1]
	h.a.state.Events = h.a.state.Events[:1]
	h.a.mu.Unlock()
	h.a.emergencyTick(context.Background(), time.Now().UTC())
	if h.asked() != 0 || len(h.services.calls) != 0 {
		t.Fatal("stale vulnerability view authorized a model decision or action")
	}
	h.a.mu.Lock()
	addNativeSignal(h.a, "web_egress", time.Now().UTC())
	h.a.mu.Unlock()
	h.a.emergencyTick(context.Background(), time.Now().UTC())
	if h.asked() != 1 || len(h.services.calls) != 0 {
		t.Fatal("independent two-signal review was blocked or hold stopped service")
	}
	sent := h.model.last()
	if !strings.Contains(sent, `"vulnerability_evidence_state":"stale"`) || strings.Contains(sent, "CVE-2026-0001") {
		t.Fatal("model context confused unready evidence with current findings", sent)
	}
}

func (h emergencyHarness) asked() int {
	h.model.mu.Lock()
	defer h.model.mu.Unlock()
	return len(h.model.inputs)
}

func (h emergencyHarness) reviews() []ActionReceipt {
	h.a.mu.Lock()
	defer h.a.mu.Unlock()
	out := []ActionReceipt{}
	for _, action := range h.a.state.Actions {
		if action.Kind == "emergency_review" {
			out = append(out, action)
		}
	}
	return out
}

func TestEmergencyAsksAgainWhenTheModelFailsToAnswer(t *testing.T) {
	// A provider outage must not leave a breached service unexamined.
	now := time.Now().UTC()
	h := emergencySetup(t, map[string]any{"answer": "maybe"})
	h.a.emergencyTick(context.Background(), now)
	first := h.asked()
	h.a.emergencyTick(context.Background(), now.Add(5*time.Second))
	if first == 0 || h.asked() != first || len(h.reviews()) != 0 || len(h.services.calls) != 0 {
		t.Fatal("a failed answer waits for its retry and is not yet a decision", first, h.asked(), h.reviews())
	}
	h.model.mu.Lock()
	h.model.reply = `{"decision": "stop", "confidence": 0.95, "reason": "网站进程派生命令行"}`
	h.model.mu.Unlock()
	h.a.emergencyTick(context.Background(), now.Add(16*time.Second))
	if strings.Join(h.services.calls, ",") != "stop shop.service" {
		t.Fatal("the retry must reach the model and act on its answer", h.services.calls)
	}

	// A model that never answers is given up on, with one record of it.
	h = emergencySetup(t, map[string]any{"answer": "maybe"})
	for _, after := range []time.Duration{0, 16 * time.Second, 50 * time.Second, 115 * time.Second} {
		h.a.emergencyTick(context.Background(), now.Add(after))
	}
	gave := h.asked()
	h.a.emergencyTick(context.Background(), now.Add(10*time.Minute))
	reviews := h.reviews()
	if h.asked() != gave || len(h.services.calls) != 0 || len(reviews) != 1 || reviews[0].Status != "hold" || !strings.Contains(reviews[0].Detail, "4 次") {
		t.Fatalf("after the last attempt the case is closed as held: asked %d then %d, %+v", gave, h.asked(), reviews)
	}
}

func TestEmergencyRulesBoundWhatTheAICanBeAskedAbout(t *testing.T) {
	stop := map[string]any{"decision": "stop", "confidence": 1, "reason": "x"}
	now := time.Now().UTC()
	mutate := map[string]func(a *Agent){
		"switch off":      func(a *Agent) { a.config.EmergencyStop = false },
		"helper missing":  func(a *Agent) { a.services = &fakeServices{} },
		"no severe risk":  func(a *Agent) { a.vulnState.Findings = nil; a.state.Alerts = a.state.Alerts[:1] },
		"medium severity": func(a *Agent) { a.vulnState.Findings[0].Severity = "medium"; a.state.Alerts = a.state.Alerts[:1] },
		"only suspected":  func(a *Agent) { a.vulnState.Findings[0].Status = "suspected"; a.state.Alerts = a.state.Alerts[:1] },
		"old evidence":    func(a *Agent) { a.state.Alerts[0].Time = now.Add(-2 * time.Hour) },
		"already handled": func(a *Agent) { a.state.Reviews = map[string]AlertReview{"al-shell": {Status: "resolved"}} },
		"maintenance": func(a *Agent) {
			a.state.Sensors.Maintenance = &MaintenanceWindow{Started: now.Add(-time.Minute), Until: now.Add(time.Hour)}
		},
		"loopback service":   func(a *Agent) { a.state.Alerts[0].AssetIDs = []string{"local"} },
		"critical unit":      func(a *Agent) { a.state.Alerts[0].AssetIDs = []string{"ssh"} },
		"not a systemd unit": func(a *Agent) { a.state.Alerts[0].AssetIDs = []string{"loose"} },
		"probe is not a breach": func(a *Agent) {
			a.state.Alerts[0].Kind = "web_probe"
		},
		"hourly allowance used": func(a *Agent) {
			a.state.Actions = append(a.state.Actions, ActionReceipt{Kind: "stop_service", Origin: "ai", Time: now.Add(-10 * time.Minute)})
		},
	}
	for name, change := range mutate {
		h := emergencySetup(t, stop)
		h.a.mu.Lock()
		change(h.a)
		h.a.mu.Unlock()
		publishTestReadModels(t, h.a)
		h.a.emergencyTick(context.Background(), now)
		if len(h.services.calls) != 0 || h.model.last() != "" {
			t.Fatalf("%s: the AI must not even be asked: calls=%v", name, h.services.calls)
		}
	}
	// A second, different sign of intrusion counts as severe risk on its own.
	h := emergencySetup(t, stop)
	h.a.mu.Lock()
	h.a.vulnState.Findings = nil
	h.a.state.Events[1].Kind = "web_script_write"
	h.a.state.Alerts[1].Kind = "web_script_write"
	h.a.mu.Unlock()
	if cases := h.cases(); len(cases) != 1 || len(cases[0].Signals) != 1 {
		t.Fatalf("two different intrusion signs on one service are a case: %+v", cases)
	}
}

func TestManualServiceStopNeedsPreviewAndRefusesCriticalUnits(t *testing.T) {
	h := emergencySetup(t, map[string]any{})
	h.a.mu.Lock()
	revision := h.a.revision
	h.a.mu.Unlock()
	if p := h.a.PreviewAction(ActionRequest{Kind: "stop_service", AssetID: "ssh"}); p.Allowed || !strings.Contains(p.Reason, "关键服务") {
		t.Fatal("SSH must never be stoppable", p)
	}
	if p := h.a.PreviewAction(ActionRequest{Kind: "stop_service", AssetID: "loose"}); p.Allowed {
		t.Fatal("a process without its own unit is not stoppable", p)
	}
	if p := h.a.PreviewAction(ActionRequest{Kind: "start_service", Unit: "nginx.service"}); p.Allowed {
		t.Fatal("only services this product stopped can be started", p)
	}
	p := h.a.PreviewAction(ActionRequest{Kind: "stop_service", AssetID: "web"})
	if !p.Allowed || p.Scope != "停止服务 shop.service" || len(p.Ports) != 1 {
		t.Fatal("preview must name the unit and its ports", p)
	}
	if _, err := h.a.PerformAction(context.Background(), ActionRequest{Kind: "stop_service", AssetID: "web"}, revision, nil); err == nil {
		t.Fatal("a stop without confirmation must be refused")
	}
	if _, err := h.a.PerformAction(context.Background(), ActionRequest{Kind: "stop_service", AssetID: "web", Confirmed: true}, revision+7, nil); !errors.Is(err, ErrHostConfigConflict) {
		t.Fatal("a stale revision must be refused", err)
	}
	h.services.fail = errors.New("unit is not active")
	receipt, err := h.a.PerformAction(context.Background(), ActionRequest{Kind: "stop_service", AssetID: "web", Confirmed: true}, revision, nil)
	h.a.mu.Lock()
	stopped := len(h.a.state.Sensors.Stopped)
	revision = h.a.revision
	h.a.mu.Unlock()
	if err == nil || receipt.Status != "failed" || stopped != 0 {
		t.Fatal("a failed stop must be recorded as failed and not listed as stopped", err, receipt)
	}
	h.services.fail = nil
	if receipt, err = h.a.PerformAction(context.Background(), ActionRequest{Kind: "stop_service", AssetID: "web", Confirmed: true, Reason: "被入侵，先停"}, revision, nil); err != nil || receipt.Origin != "manual" {
		t.Fatal(err, receipt)
	}
	for _, unit := range []string{"sshd.service", "systemd-journald.service", "donghuang-host.service", "donghuang-service-control.service", "donghuang-audit-refresh.service", "donghuang-repair-control.service", "donghuang-update.service", "donghuang-package-example.service", "NetworkManager.service", "getty@tty1.service"} {
		if !protectedUnit(unit) {
			t.Fatal("must be protected:", unit)
		}
	}
	for _, unit := range []string{"nginx.service", "shop.service", "mysql.service", "isolated-lab-vuln.service"} {
		if protectedUnit(unit) {
			t.Fatal("must be stoppable:", unit)
		}
	}
}

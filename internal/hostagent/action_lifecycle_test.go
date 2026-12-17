package hostagent

import (
	"context"
	"donghuang/internal/inventory"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func lifecycleChat(a *Agent, source string) ChatSuggestion {
	s := ChatSuggestion{ID: "suggestion", Status: "open", Action: &ChatAction{Kind: "block", Source: source}}
	a.chats = []Conversation{{ID: "conversation", Messages: []ChatMessage{{Suggestions: []ChatSuggestion{s}}}}}
	return s
}
func lifecycleConfirm(t *testing.T, a *Agent, r ActionRequest, runner CommandRunner) ActionReceipt {
	t.Helper()
	p := a.PreviewAction(r)
	if !p.Allowed {
		t.Fatalf("preview: %+v", p)
	}
	r.Confirmed = true
	r.PreviewToken = p.PreviewToken
	got, err := a.PerformAction(context.Background(), r, p.Revision, runner)
	if err != nil {
		t.Fatal(err)
	}
	return got
}
func TestLifecyclePermanentChatBlockReleaseAndRelatedHistory(t *testing.T) {
	a, runner := actionAgent(t)
	source := "198.51.100.20"
	s := lifecycleChat(a, source)
	now := time.Now().UTC()
	a.state.Alerts = []Alert{
		{ID: "scan1", Source: source, Kind: "port_scan", Severity: "high", Time: now, Evidence: []string{"one"}},
		{ID: "scan2", Source: source, Kind: "web_probe", Severity: "high", Time: now},
		{ID: "vulnerable", Source: source, Kind: "web_probe", Severity: "high", Time: now, RiskEvidence: []RiskEvidence{{Status: "affected"}}},
		{ID: "intrusion", Source: source, Kind: "web_shell", Severity: "high", Time: now},
		{ID: "other", Source: "198.51.100.21", Kind: "port_scan", Severity: "high", Time: now},
	}
	r := ActionRequest{Kind: "block", Source: source, Permanent: true, LinkRelated: true, ConversationID: "conversation", SuggestionID: s.ID}
	entry := lifecycleConfirm(t, a, r, runner)
	if len(entry.RelatedAlertIDs) != 2 || entry.SuggestionID != s.ID {
		t.Fatalf("receipt: %+v", entry)
	}
	for _, id := range []string{"scan1", "scan2"} {
		if openReview(&a.state, id) || a.state.Reviews[id].ActionID != entry.ID {
			t.Fatal("not settled", id)
		}
	}
	for _, id := range []string{"vulnerable", "intrusion", "other"} {
		if !openReview(&a.state, id) {
			t.Fatal("unrelated risk hidden", id)
		}
	}
	view := a.withActionExecutions(revealed(a.chats[0]))
	execution := view.Messages[0].Suggestions[0].Execution
	if execution.State != "active" || execution.Recovery == nil || execution.Recovery.RecoveryOf != entry.ID {
		t.Fatalf("missing real recovery: %+v", execution)
	}
	reverse := lifecycleConfirm(t, a, *execution.Recovery, runner)
	if reverse.Kind != "release" || reverse.RecoveryOf != entry.ID || manualBlocked(a.state.ManualBlocks, source, time.Now()) {
		t.Fatal("not actually released", reverse)
	}
	view = a.withActionExecutions(revealed(a.chats[0]))
	execution = view.Messages[0].Suggestions[0].Execution
	if execution.State != "completed" || execution.Recovery != nil {
		t.Fatal("stale button", execution)
	}
	if a.PreviewAction(r).Allowed {
		t.Fatal("old suggestion re-executed")
	}
	if openReview(&a.state, "scan1") {
		t.Fatal("release reopened old history")
	}
	fresh := Alert{ID: "new-scan", Kind: "web_probe", Source: source, Time: now.Add(time.Second), Severity: "high"}
	mergeObservationAlert(&a.state, fresh)
	if !openReview(&a.state, fresh.ID) {
		t.Fatal("new evidence hidden")
	}
	restored, err := NewWithConfig(a.config, filepath.Dir(a.path), false, a.configPath)
	if err != nil || openReview(&restored.state, "scan1") || manualBlocked(restored.state.ManualBlocks, source, time.Now()) {
		t.Fatal("lifecycle not durable", err)
	}
}

func TestLifecycleStaleRecoveryCannotReleaseReplacement(t *testing.T) {
	a, runner := actionAgent(t)
	source := "198.51.100.20"
	r := ActionRequest{Kind: "block", Source: source, Permanent: true}
	old := lifecycleConfirm(t, a, r, runner)
	reverse, _ := a.recoveryLocked(old)
	p := a.PreviewAction(*reverse)
	lifecycleConfirm(t, a, ActionRequest{Kind: "release", Source: source}, runner)
	next := lifecycleConfirm(t, a, r, runner)
	reverse.Confirmed = true
	reverse.PreviewToken = p.PreviewToken
	if _, err := a.PerformAction(context.Background(), *reverse, revisionOf(a), runner); err == nil {
		t.Fatal("old reverse removed replacement")
	}
	if !manualBlocked(a.state.ManualBlocks, source, time.Now()) {
		t.Fatal("replacement missing")
	}
	if a.PreviewAction(*reverse).Allowed {
		t.Fatal("stale recovery preview allowed")
	}
	a.state.Blocks[source] = time.Now().Add(time.Minute)
	if recovery, _ := a.recoveryLocked(next); recovery != nil {
		t.Fatal("would delete independent automatic block")
	}
}

func TestLifecyclePreviewDriftAndFailedActionNeverSettle(t *testing.T) {
	a, runner := actionAgent(t)
	source := "198.51.100.20"
	a.state.Alerts = []Alert{{ID: "scan", Kind: "port_scan", Source: source, Severity: "high", Time: time.Now()}}
	r := ActionRequest{Kind: "block", Source: source, TTL: 60, LinkRelated: true}
	p := a.PreviewAction(r)
	r.Confirmed = true
	r.PreviewToken = p.PreviewToken
	a.state.Alerts[0].Evidence = []string{"new-risk"}
	if _, err := a.PerformAction(context.Background(), r, p.Revision, runner); err == nil {
		t.Fatal("changed evidence accepted")
	}
	if !openReview(&a.state, "scan") || len(a.state.ManualBlocks) != 0 {
		t.Fatal("stale preview mutated state")
	}
	p = a.PreviewAction(r)
	r.PreviewToken = p.PreviewToken
	runner.failAt = map[int]bool{runner.applies + 1: true}
	entry, err := a.PerformAction(context.Background(), r, p.Revision, runner)
	if err == nil || entry.Status != "failed" || !openReview(&a.state, "scan") || len(entry.RelatedAlertIDs) != 0 {
		t.Fatal("failed action settled records", entry, err)
	}
}

func TestLifecycleLegacyBlockAcknowledgementDoesNotReapply(t *testing.T) {
	a, runner := actionAgent(t)
	source := "198.51.100.20"
	s := lifecycleChat(a, source)
	a.state.Alerts = []Alert{{ID: "scan", Kind: "port_scan", Source: source, Severity: "high", Time: time.Now()}}
	entry := lifecycleConfirm(t, a, ActionRequest{Kind: "block", Source: source, Permanent: true}, runner)
	view := a.withActionExecutions(revealed(a.chats[0]))
	status := view.Messages[0].Suggestions[0].Execution
	if status.State != "active" || status.Settle == nil || status.Recovery == nil || status.Receipt.ID != entry.ID {
		t.Fatal("legacy action not reflected", status)
	}
	applies := runner.applies
	ack := lifecycleConfirm(t, a, *status.Settle, runner)
	if len(ack.RelatedAlertIDs) != 1 || runner.applies != applies || openReview(&a.state, "scan") {
		t.Fatal("ack re-applied or did not settle", ack)
	}
	view = a.withActionExecutions(revealed(a.chats[0]))
	if view.Messages[0].Suggestions[0].Execution.Settle != nil {
		t.Fatal("perpetual ack button")
	}
	// The same target in another conversation also reflects actual protection.
	a.chats = append(a.chats, Conversation{ID: "another", Messages: []ChatMessage{{Suggestions: []ChatSuggestion{s}}}})
	view = a.withActionExecutions(revealed(a.chats[1]))
	if view.Messages[0].Suggestions[0].Execution.State != "active" {
		t.Fatal("cross conversation duplicate")
	}
}

func TestLifecycleForgedBindingAndIrreversibleRecovery(t *testing.T) {
	a, _ := actionAgent(t)
	lifecycleChat(a, "198.51.100.20")
	w := httptest.NewRecorder()
	a.serveChat(w, httptest.NewRequest("POST", "/api/v1/conversations/conversation/suggestions/suggestion", strings.NewReader(`{"status":"open"}`)), "conversations/conversation/suggestions/suggestion")
	if w.Code == 200 {
		t.Fatal("legacy fake undo endpoint still accepted executable suggestion")
	}
	r := ActionRequest{Kind: "block", Source: "198.51.100.21", ConversationID: "conversation", SuggestionID: "suggestion", TTL: 60}
	if a.PreviewAction(r).Allowed {
		t.Fatal("wrong target linked")
	}
	for _, kind := range []string{"kill_process", "stop_service", "quarantine_file", "disable_unit"} {
		if recovery, _ := a.recoveryLocked(ActionReceipt{Kind: kind, Status: "applied"}); recovery != nil {
			t.Fatal("unverified recovery offered", kind)
		}
	}
	pure := RepairPlan{Changes: []RepairChange{{Path: "/srv/app/test.txt"}}}
	if !fileRecoveryEligible(pure) {
		t.Fatal("pure file repair excluded")
	}
	pure.Commands = []RepairCommand{{Argv: []string{"apt-get", "upgrade"}}}
	if fileRecoveryEligible(pure) {
		t.Fatal("upgrade offered file undo")
	}
	pure.Commands = nil
	pure.RestartUnits = []string{"test.service"}
	if !fileRecoveryEligible(pure) {
		t.Fatal("file restoration with an explicitly previewed fresh service restart excluded")
	}
	pure.Changes = nil
	if fileRecoveryEligible(pure) {
		t.Fatal("restart alone cannot undo process memory")
	}
}

func TestLifecyclePortScopeAndBoundRecovery(t *testing.T) {
	a, runner, r := portAgent(t)
	r.LinkRelated = true
	a.state.Alerts = []Alert{
		{ID: "covered", Kind: "web_probe", Source: "198.51.100.20", AssetIDs: []string{"web"}, Compromise: "unconfirmed"},
		{ID: "allowed", Kind: "web_probe", Source: "198.51.100.8", AssetIDs: []string{"web"}},
		{ID: "multiple", Kind: "web_probe", Source: "198.51.100.20", AssetIDs: []string{"web", "db"}},
		{ID: "critical", Kind: "web_probe", Source: "198.51.100.20", AssetIDs: []string{"web"}, Severity: "critical"},
	}
	entry := lifecycleConfirm(t, a, r, runner)
	if len(entry.RelatedAlertIDs) != 1 || entry.RelatedAlertIDs[0] != "covered" {
		t.Fatal("wrong port scope", entry)
	}
	reverse, _ := a.recoveryLocked(entry)
	if reverse == nil {
		t.Fatal("no bound port release")
	}
	released := lifecycleConfirm(t, a, *reverse, runner)
	if len(a.state.PortRestrictions) != 0 || released.RecoveryOf != entry.ID {
		t.Fatal("port not released")
	}
	next := lifecycleConfirm(t, a, r, runner)
	if a.PreviewAction(*reverse).Allowed || next.RestrictionID == entry.RestrictionID {
		t.Fatal("old port release allowed")
	}
}

func TestLifecycleSameServiceAcrossListeningAssets(t *testing.T) {
	h := emergencySetup(t, map[string]any{})
	a := h.a
	a.inventory.Assets = append(a.inventory.Assets, inventory.Asset{ID: "another-listener", Protocol: "tcp", Port: 8443, Namespace: "host", Processes: []inventory.Process{{Unit: "shop.service", PID: 9}}})
	a.state.Alerts = []Alert{{ID: "one", Kind: "web_probe", Source: "198.51.100.20", AssetIDs: []string{"web"}, Compromise: "unconfirmed"}, {ID: "two", Kind: "web_probe", Source: "198.51.100.21", AssetIDs: []string{"another-listener"}, Compromise: "unconfirmed"}}
	receipt := lifecycleConfirm(t, a, ActionRequest{Kind: "stop_service", AssetID: "web", LinkRelated: true}, nil)
	if len(receipt.RelatedAlertIDs) != 2 {
		t.Fatal("same service history not settled", receipt)
	}
	s := ChatSuggestion{ID: "other", Status: "open", Action: &ChatAction{Kind: "stop_service", AssetID: "another-listener"}}
	e := a.suggestionExecutionLocked("other-chat", s)
	if e.State != "active" || e.Receipt == nil || e.Receipt.ID != receipt.ID || e.Recovery != nil {
		t.Fatal("same service offered duplicate or fake undo", e)
	}
}

func TestLifecycleServiceIdentityChangeInvalidatesPreview(t *testing.T) {
	h := emergencySetup(t, map[string]any{})
	a := h.a
	r := ActionRequest{Kind: "stop_service", AssetID: "web", LinkRelated: true}
	p := a.PreviewAction(r)
	if !p.Allowed {
		t.Fatal(p)
	}
	for i := range a.inventory.Assets {
		if a.inventory.Assets[i].ID == "web" {
			a.inventory.Assets[i].Processes = []inventory.Process{{Unit: "replacement.service", PID: 777}}
		}
	}
	r.Confirmed = true
	r.PreviewToken = p.PreviewToken
	if _, err := a.PerformAction(context.Background(), r, p.Revision, nil); err == nil {
		t.Fatal("stopped replacement unit using original unit preview")
	}
	if len(h.services.requests) != 0 {
		t.Fatal("replacement service was touched")
	}
}

// Only explicitly requested in an isolated Linux network namespace. Never
// touch the installed agent's host firewall or use external traffic.
func TestLifecycleNativeNFT(t *testing.T) {
	if runtime.GOOS != "linux" || os.Getenv("DONGHUANG_LIFECYCLE_NATIVE") != "1" {
		t.Skip("requires isolated Linux network namespace")
	}
	self, e1 := os.Readlink("/proc/self/ns/net")
	host, e2 := os.Readlink("/proc/1/ns/net")
	if e1 != nil || e2 != nil || self == host {
		t.Fatal("refuse to touch host network namespace")
	}
	a, _ := newConfiguredAgent(t)
	config, revision := a.ConfigSnapshot()
	config.ManagementAllowlist = []string{"192.0.2.99/32"}
	config.Mode = "enforce"
	runner := NFTRunner{Path: "/usr/sbin/nft"}
	if err := a.UpdateConfig(context.Background(), config, revision, runner); err != nil {
		t.Fatal(err)
	}
	source := "198.51.100.20"
	lifecycleChat(a, source)
	a.state.Alerts = []Alert{{ID: "native-1", Source: source, Kind: "port_scan", Severity: "high", Time: time.Now()}, {ID: "native-2", Source: source, Kind: "web_probe", Severity: "high", Compromise: "unconfirmed", Time: time.Now()}}
	receipt := lifecycleConfirm(t, a, ActionRequest{Kind: "block", Source: source, Permanent: true, LinkRelated: true, ConversationID: "conversation", SuggestionID: "suggestion"}, runner)
	readSet := func() string {
		b, err := exec.Command("/usr/sbin/nft", "-j", "list", "table", "inet", "donghuang_host").CombinedOutput()
		if err != nil {
			t.Fatal(err, string(b))
		}
		return string(b)
	}
	if !strings.Contains(readSet(), source) || len(receipt.RelatedAlertIDs) != 2 {
		t.Fatal("kernel or lifecycle not applied")
	}
	recovery, _ := a.recoveryLocked(receipt)
	if recovery == nil {
		t.Fatal("missing native recovery")
	}
	released := lifecycleConfirm(t, a, *recovery, runner)
	if strings.Contains(readSet(), source) || released.Status != "applied" || openReview(&a.state, "native-1") {
		t.Fatal("native release failed")
	}
	t.Log("PASS: isolated nftables permanent block, linked records, bound release, kernel element absent; host namespace untouched")
	// An automatic rule can arrive without incrementing the configuration
	// revision. The previously approved release must not remove this new rule.
	lifecycleConfirm(t, a, ActionRequest{Kind: "block", Source: source, TTL: 600}, runner)
	state := a.currentSourceProtection(source)
	oldRelease := *state.Release
	oldPreview := a.PreviewAction(oldRelease)
	a.state.Blocks[source] = time.Now().Add(5 * time.Minute)
	fw := &Firewall{Config: config, Runner: runner, ManualBlocks: a.state.ManualBlocks}
	rules, err := fw.Prepare(context.Background(), a.state.Blocks)
	if err != nil {
		t.Fatal(err)
	}
	if err := fw.Apply(context.Background(), rules); err != nil {
		t.Fatal(err)
	}
	if strings.Count(readSet(), source) < 2 {
		t.Fatal("expected separate manual and automatic kernel elements")
	}
	oldRelease.Confirmed = true
	oldRelease.PreviewToken = oldPreview.PreviewToken
	if _, err := a.PerformAction(context.Background(), oldRelease, oldPreview.Revision, runner); err == nil {
		t.Fatal("stale release cleared new kernel rule")
	}
	state = a.currentSourceProtection(source)
	if len(state.Rules) != 2 || state.Release == nil {
		t.Fatal("combined snapshot incomplete")
	}
	lifecycleConfirm(t, a, *state.Release, runner)
	if strings.Contains(readSet(), source) {
		t.Fatal("explicit combined release left a rule")
	}
	t.Log("PASS: current-state fingerprint rejects concurrent automatic kernel rule; explicit two-rule release clears both")
	ipv6 := lifecycleConfirm(t, a, ActionRequest{Kind: "block", Source: "2001:db8::20", Permanent: true}, runner)
	if !strings.Contains(readSet(), "2001:db8::20") {
		t.Fatal("IPv6 rule missing")
	}
	recovery, _ = a.recoveryLocked(ipv6)
	if recovery == nil {
		t.Fatal("IPv6 recovery missing")
	}
	lifecycleConfirm(t, a, *recovery, runner)
	if strings.Contains(readSet(), "2001:db8::20") {
		t.Fatal("IPv6 rule remains")
	}
	a.inventory = inventory.Snapshot{CollectedAt: time.Now(), Assets: []inventory.Asset{{ID: "native-web", Namespace: "host", Protocol: "tcp", Port: 8080, BindScope: "all_interfaces"}}}
	port := lifecycleConfirm(t, a, ActionRequest{Kind: "restrict_port", AssetID: "native-web", TTL: 600, LinkRelated: true}, runner)
	if !strings.Contains(readSet(), "pr_"+port.RestrictionID) {
		t.Fatal("port rule missing")
	}
	recovery, _ = a.recoveryLocked(port)
	if recovery == nil {
		t.Fatal("port recovery missing")
	}
	lifecycleConfirm(t, a, *recovery, runner)
	if strings.Contains(readSet(), "pr_"+port.RestrictionID) {
		t.Fatal("port rule remains")
	}
	t.Log("PASS: IPv6 permanent block and port restriction have real bound recovery; kernel rules removed")
}

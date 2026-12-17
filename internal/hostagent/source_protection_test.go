package hostagent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestSourceProtectionAllEntrypointsAndDuplicate(t *testing.T) {
	a, runner := actionAgent(t)
	source := "198.51.100.20"
	lifecycleChat(a, source)
	a.state.Alerts = []Alert{{ID: "manual", Kind: "port_scan", Source: source, Severity: "high", Time: time.Now()}}
	clear := a.currentSourceProtection(source)
	if clear.State != "clear" || clear.Block == nil || clear.Release != nil {
		t.Fatal(clear)
	}
	request := *clear.Block
	request.Permanent = true
	request.TTL = 0
	entry := lifecycleConfirm(t, a, request, runner)
	state := a.currentSourceProtection(source)
	a.state.BlockEffects = map[string]BlockEffect{source: {Packets: 3, Updated: time.Now(), Since: time.Now()}}
	if after := a.currentSourceProtection(source); after.Fingerprint != state.Fingerprint {
		t.Fatal("packet counter invalidated approval")
	}
	if state.State != "active" || len(state.Rules) != 1 || !state.Rules[0].Permanent || state.Rules[0].Receipt.ID != entry.ID || state.Block != nil || state.MakePermanent != nil || state.Release == nil {
		t.Fatalf("permanent snapshot: %+v", state)
	}
	detail, ok := a.alertDetail("manual")
	if !ok {
		t.Fatal("missing detail")
	}
	conversation := a.withActionExecutions(revealed(a.chats[0]))
	fromChat := conversation.Messages[0].Suggestions[0].Execution.Protection
	fromDetail := detail["source_protection"].(SourceProtection)
	list := a.sourceProtectionPage(1, 10)["items"].([]SourceProtection)
	if fromChat == nil || len(list) != 1 || fromChat.Fingerprint != state.Fingerprint || fromDetail.Fingerprint != state.Fingerprint || list[0].Fingerprint != state.Fingerprint {
		t.Fatal("entrypoints disagree")
	}
	count, applies := len(a.state.Actions), runner.applies
	duplicate := ActionRequest{Kind: "block", Source: source, TTL: 600, LinkRelated: true}
	p := a.PreviewAction(duplicate)
	if p.Allowed || p.Outcome != "already_active" || p.Protection == nil || p.Protection.Release == nil {
		t.Fatalf("missing actionable duplicate: %+v", p)
	}
	duplicate.Confirmed = true
	_, err := a.PerformAction(context.Background(), duplicate, p.Revision, runner)
	var conflict *actionStateError
	if !errors.As(err, &conflict) {
		t.Fatalf("missing typed duplicate: %v", err)
	}
	w := httptest.NewRecorder()
	apiError(w, err)
	var body struct {
		Code    string        `json:"code"`
		Applied bool          `json:"applied"`
		Preview ActionPreview `json:"preview"`
	}
	if json.Unmarshal(w.Body.Bytes(), &body) != nil || w.Code != 409 || body.Code != "already_active" || body.Applied || body.Preview.Protection == nil {
		t.Fatal(w.Code, w.Body.String())
	}
	if len(a.state.Actions) != count || runner.applies != applies || !a.state.ManualBlocks[source].IsZero() {
		t.Fatal("duplicate changed state")
	}
	lifecycleConfirm(t, a, *state.Release, runner)
	state = a.currentSourceProtection(source)
	if state.State != "clear" || state.Release != nil || state.Block == nil {
		t.Fatal("not released", state)
	}
}

func TestSourceProtectionAutomaticDriftAndExplicitCombinedRelease(t *testing.T) {
	a, runner := actionAgent(t)
	source := "198.51.100.20"
	entry := lifecycleConfirm(t, a, ActionRequest{Kind: "block", Source: source, TTL: 600}, runner)
	original := a.currentSourceProtection(source)
	r := *original.Release
	p := a.PreviewAction(r)
	revision := a.revision
	a.state.Blocks[source] = time.Now().Add(5 * time.Minute)
	if a.revision != revision {
		t.Fatal("fixture must not change config")
	}
	r.Confirmed = true
	r.PreviewToken = p.PreviewToken
	applies := runner.applies
	_, err := a.PerformAction(context.Background(), r, p.Revision, runner)
	var conflict *actionStateError
	if !errors.As(err, &conflict) || conflict.Preview.Outcome != "changed" || runner.applies != applies {
		t.Fatal("stale page cleared a new automatic rule", err)
	}
	if reverse, _ := a.recoveryLocked(entry); reverse != nil {
		t.Fatal("old receipt can erase automatic rule")
	}
	current := a.currentSourceProtection(source)
	if len(current.Rules) != 2 || current.Rules[0].Origin != "automatic" || current.Rules[1].Origin != "manual" || current.Release == nil || current.Release.RecoveryOf != "" || current.Fingerprint == original.Fingerprint {
		t.Fatalf("missing distinct identities: %+v", current)
	}
	combined := a.PreviewAction(*current.Release)
	if !combined.Allowed || !strings.Contains(combined.Scope, "2 项") {
		t.Fatal("combined release scope", combined)
	}
	lifecycleConfirm(t, a, *current.Release, runner)
	if got := a.currentSourceProtection(source); got.State != "clear" || len(got.Rules) > 0 {
		t.Fatal("combined release incomplete", got)
	}
}

func TestSourceProtectionUnknownNeverMeansClear(t *testing.T) {
	cases := []struct {
		name   string
		change func(*Agent)
	}{
		{"storage", func(a *Agent) { a.status.StorageOK = false }},
		{"network", func(a *Agent) { a.status.Network = "error" }},
		{"disabled", func(a *Agent) { a.config.NetworkMonitor = false }},
		{"replay", func(a *Agent) { a.status.Replay = true }},
		{"pending", func(a *Agent) {
			a.state.Actions = append(a.state.Actions, ActionReceipt{ID: "pending", Kind: "block", Source: "198.51.100.20", Status: "pending"})
		}},
		{"uncertain", func(a *Agent) {
			a.state.Actions = append(a.state.Actions, ActionReceipt{ID: "uncertain", Kind: "release", Source: "198.51.100.20", Status: "uncertain"})
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a, _ := actionAgent(t)
			tc.change(a)
			state := a.currentSourceProtection("198.51.100.20")
			if state.State != "unknown" || state.Block != nil || state.Release != nil || state.Allowlist != nil {
				t.Fatal(state)
			}
			p := a.PreviewAction(ActionRequest{Kind: "block", Source: state.Source, TTL: 60})
			if p.Allowed || p.Outcome != "unavailable" {
				t.Fatal(p)
			}
			if tc.name == "pending" || tc.name == "uncertain" {
				items := a.sourceProtectionPage(1, 10)["items"].([]SourceProtection)
				if len(items) != 1 || items[0].State != "unknown" {
					t.Fatal("unconfirmed action hidden from protection list")
				}
			}
		})
	}
}

func TestSourceProtectionExpiryProtectedAndPaging(t *testing.T) {
	a, _ := actionAgent(t)
	source := "198.51.100.20"
	a.state.ManualBlocks[source] = time.Now().Add(time.Minute)
	state := a.currentSourceProtection(source)
	if state.Rules[0].Permanent || state.MakePermanent == nil || state.Release == nil {
		t.Fatal(state)
	}
	a.state.ManualBlocks[source] = time.Now().Add(-time.Second)
	expired := a.currentSourceProtection(source)
	if expired.State != "clear" || expired.Fingerprint == state.Fingerprint {
		t.Fatal(expired)
	}
	a.config.ManagementAllowlist = append(a.config.ManagementAllowlist, "198.51.100.20/32")
	protected := a.currentSourceProtection(source)
	if !protected.Protected || protected.Block != nil || protected.Allowlist != nil {
		t.Fatal(protected)
	}
	a.state.ManualBlocks["198.51.100.21"] = time.Time{}
	a.state.Blocks["198.51.100.21"] = time.Now().Add(time.Minute)
	a.state.Blocks["198.51.100.22"] = time.Now().Add(time.Minute)
	first := a.sourceProtectionPage(1, 1)
	second := a.sourceProtectionPage(2, 1)
	if first["total"].(int) != 2 || len(first["items"].([]SourceProtection)) != 1 || first["items"].([]SourceProtection)[0].Source == second["items"].([]SourceProtection)[0].Source {
		t.Fatal("source pagination duplicates or drops rows")
	}
}

func TestSourceProtectionCombinedRulesStillSettleOnlyCoveredProbes(t *testing.T) {
	a, runner := actionAgent(t)
	source := "198.51.100.20"
	entry := lifecycleConfirm(t, a, ActionRequest{Kind: "block", Source: source, Permanent: true}, runner)
	a.state.Blocks[source] = time.Now().Add(time.Minute)
	a.state.Alerts = []Alert{
		{ID: "old", Kind: "port_scan", Source: source, Severity: "high", Time: entry.Time.Add(-time.Second)},
		{ID: "new", Kind: "port_scan", Source: source, Severity: "high", Time: entry.Time.Add(time.Second)},
		{ID: "vuln", Kind: "web_probe", Source: source, FindingIDs: []string{"CVE-local-fixture"}},
		{ID: "shell", Kind: "web_shell", Source: source},
	}
	current := a.currentSourceProtection(source)
	if current.Settle == nil || current.CoveredCount != 1 {
		t.Fatal("additional rule prevents coverage acknowledgement", current)
	}
	r := *current.Settle
	p := a.PreviewAction(r)
	r.Confirmed = true
	r.PreviewToken = p.PreviewToken
	a.state.Alerts[0].Evidence = []string{"new"}
	if _, err := a.PerformAction(context.Background(), r, p.Revision, runner); err == nil {
		t.Fatal("new evidence consumed by stale acknowledgement")
	}
	before := runner.applies
	current = a.currentSourceProtection(source)
	receipt := lifecycleConfirm(t, a, *current.Settle, runner)
	if runner.applies != before || len(receipt.RelatedAlertIDs) != 1 || openReview(&a.state, "old") || !openReview(&a.state, "vuln") || !openReview(&a.state, "shell") || !openReview(&a.state, "new") {
		t.Fatal("coverage altered firewall or hid independent risk", receipt)
	}
	found := false
	for _, action := range a.actionsForAlertLocked("old", source) {
		if action.ID == receipt.ID {
			found = true
		}
	}
	if !found {
		t.Fatal("covered record lost its actual review receipt")
	}
	if exactAlertAction(a.state.Alerts[1], receipt) {
		t.Fatal("same source incorrectly links new evidence to old receipt")
	}
}

func TestSourceProtectionSamePreviewCannotExecuteTwice(t *testing.T) {
	a, runner := actionAgent(t)
	request := *a.currentSourceProtection("198.51.100.20").Block
	p := a.PreviewAction(request)
	if !p.Allowed {
		t.Fatal(p)
	}
	request.Confirmed = true
	request.PreviewToken = p.PreviewToken
	results := make(chan error, 2)
	start := make(chan struct{})
	applies := runner.applies
	for i := 0; i < 2; i++ {
		go func() {
			<-start
			_, err := a.PerformAction(context.Background(), request, p.Revision, runner)
			results <- err
		}()
	}
	close(start)
	succeeded, conflicted := 0, 0
	for i := 0; i < 2; i++ {
		err := <-results
		if err == nil {
			succeeded++
		} else {
			var state *actionStateError
			if !errors.As(err, &state) {
				t.Fatal(err)
			}
			conflicted++
		}
	}
	if succeeded != 1 || conflicted != 1 || runner.applies != applies+1 || len(a.state.Actions) != 1 {
		t.Fatal("same confirmation executed more than once", succeeded, conflicted, runner.applies, applies, len(a.state.Actions))
	}
}

func TestSourceProtectionExpiredOriginalNeverOffersRecovery(t *testing.T) {
	a, runner := actionAgent(t)
	entry := lifecycleConfirm(t, a, ActionRequest{Kind: "block", Source: "198.51.100.20", TTL: 60}, runner)
	expired := time.Now().Add(-time.Minute)
	a.state.ManualBlocks[entry.Source] = expired
	entry.Expires = expired
	a.state.Actions[len(a.state.Actions)-1] = entry
	if a.manualReceiptCurrentLocked(entry, time.Now()) {
		t.Fatal("expired receipt considered current")
	}
	if reverse, _ := a.recoveryLocked(entry); reverse != nil {
		t.Fatal("expired receipt recovery offered")
	}
	if p := a.PreviewAction(ActionRequest{Kind: "release", Source: entry.Source, RecoveryOf: entry.ID}); p.Allowed {
		t.Fatal("expired recovery preview allowed")
	}
}

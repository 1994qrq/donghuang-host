package hostagent

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"
)

func attentionTestTime() time.Time { return time.Date(2026, 11, 16, 12, 0, 0, 0, time.UTC) }

func TestAttentionCurrentCountsAndNonSuppressibleRisk(t *testing.T) {
	now := attentionTestTime()
	state := State{EventSequence: 42, Reviews: map[string]AlertReview{
		"closed": {Status: "resolved"}, "false-positive": {Status: "false_positive"}, "suppressed": {Status: "suppressed"},
	}, CorrelationLoss: CorrelationLossSummary{Count: 9, LastAt: now}}
	state.Alerts = []Alert{
		{ID: "critical", Kind: "port_scan", Severity: "critical", Time: now, Action: "blocked", Expires: now.Add(time.Hour)},
		{ID: "shell", Kind: "web_shell", Severity: "low", Time: now, Action: "blocked", Expires: now.Add(time.Hour)},
		{ID: "pending", Kind: "port_scan", Severity: "high", Time: now, CorrelationState: "pending", Action: "blocked", Expires: now.Add(time.Hour)},
		{ID: "timeout", Kind: "port_scan", Severity: "high", Time: now, CorrelationState: "unresolved_timeout", Action: "blocked", Expires: now.Add(time.Hour)},
		{ID: "changed", Kind: "web_probe", Severity: "medium", Time: now, CorrelationState: "unresolved_evidence_changed"},
		{ID: "incomplete", Kind: "web_probe", Severity: "low", Time: now, CorrelationState: "incomplete"},
		{ID: "no-match", Kind: "web_probe", Severity: "medium", Time: now, CorrelationState: "completed_no_positive_match"},
		{ID: "ordinary-blocked", Kind: "port_scan", Severity: "high", Time: now, Action: "blocked", Expires: now.Add(time.Hour)},
		{ID: "closed", Kind: "web_shell", Severity: "critical", CorrelationState: "pending"},
		{ID: "false-positive", Kind: "web_shell", Severity: "critical", CorrelationState: "incomplete"},
		{ID: "suppressed", Kind: "port_scan", Severity: "high", CorrelationState: "unresolved_timeout"},
		{ID: "maintenance", Kind: "maintenance_change", Severity: "high", CorrelationState: "pending"},
	}
	view := buildAttentionProjection(state, now)
	want := attentionCounts{Open: 8, Critical: 1, Pending: 1, Unresolved: 2, Incomplete: 1, Urgent: 2, Review: 5}
	if view.Counts != want || view.Watermark != 42 || !view.CapturedAt.Equal(now) {
		t.Fatalf("current counts or watermark differ: %+v", view)
	}
	if view.Loss.Count != 9 || view.ItemsTotal != 7 || len(view.Items) != 5 || !view.ItemsTruncated || !view.CountsComplete {
		t.Fatalf("retention loss or item bounds conflated: %+v", view)
	}
	if view.Items[0].ID != "critical" || view.Items[1].ID != "shell" {
		t.Fatal("critical or non-suppressible intrusion indication was hidden")
	}
	for _, item := range view.Items {
		if item.ID == "ordinary-blocked" {
			t.Fatal("already-blocked ordinary scan became a current urgent/review task")
		}
		if item.ID == "pending" && item.Priority != "review" {
			t.Fatal("pending correlation was presented as a completed judgment")
		}
	}
}

func TestAttentionProtectionRecordsDoNotHidePendingOrRisk(t *testing.T) {
	now := attentionTestTime()
	base := Alert{ID: "scan", Kind: "port_scan", Source: "198.51.100.9", Severity: "high", Action: "blocked"}
	cases := []struct {
		name string
		edit func(*State, *Alert)
		want string
	}{
		{"expired-record", func(_ *State, a *Alert) { a.Expires = now.Add(-time.Second) }, "urgent"},
		{"alert-expiry", func(_ *State, a *Alert) { a.Expires = now.Add(time.Second) }, ""},
		{"current-automatic-record", func(s *State, _ *Alert) { s.Blocks = map[string]time.Time{base.Source: now.Add(time.Minute)} }, ""},
		{"permanent-manual-record", func(s *State, _ *Alert) { s.ManualBlocks = map[string]time.Time{base.Source: {}} }, ""},
		{"pending", func(_ *State, a *Alert) { a.Expires = now.Add(time.Hour); a.CorrelationState = "pending" }, "review"},
		{"unresolved", func(_ *State, a *Alert) { a.Expires = now.Add(time.Hour); a.CorrelationState = "unresolved_timeout" }, "review"},
		{"incomplete", func(_ *State, a *Alert) { a.Expires = now.Add(time.Hour); a.CorrelationState = "incomplete" }, "review"},
		{"critical-pending", func(_ *State, a *Alert) { a.Severity = "critical"; a.CorrelationState = "pending" }, "urgent"},
		{"web-script-write", func(_ *State, a *Alert) {
			a.Kind = "web_script_write"
			a.Severity = "low"
			a.Expires = now.Add(time.Hour)
		}, "urgent"},
		{"risk-evidence", func(_ *State, a *Alert) {
			a.RiskEvidence = []RiskEvidence{{Reason: "synthetic"}}
			a.Expires = now.Add(time.Hour)
		}, "urgent"},
		{"existing-confirmed-state", func(_ *State, a *Alert) { a.Compromise = "confirmed"; a.Expires = now.Add(time.Hour) }, "urgent"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, a := State{}, base
			tc.edit(&s, &a)
			if got := attentionPriority(&s, a, now); got != tc.want {
				t.Fatalf("priority=%q want %q", got, tc.want)
			}
		})
	}
}

func TestAttentionReviewReopenDeleteAndLossAreIndependent(t *testing.T) {
	now := attentionTestTime()
	state := State{Alerts: []Alert{{ID: "a", Kind: "web_probe", Severity: "high", CorrelationState: "pending"}}, Reviews: map[string]AlertReview{}}
	if got := buildAttentionProjection(state, now); got.Counts.Open != 1 || got.Counts.Pending != 1 {
		t.Fatal("initial pending alert is not visible")
	}
	for _, status := range []string{"resolved", "false_positive", "suppressed", "unknown_future_closed_state"} {
		state.Reviews["a"] = AlertReview{Status: status}
		got := buildAttentionProjection(state, now)
		if got.Counts.Open != 0 || got.Counts.Pending != 0 || len(got.Items) != 0 {
			t.Fatalf("review %s left phantom current alerts", status)
		}
	}
	state.Reviews["a"] = AlertReview{Status: "open"}
	state.Alerts[0].CorrelationState = "incomplete"
	state.CorrelationLoss = CorrelationLossSummary{Count: 1, LastAt: now, Examples: []CorrelationLossExample{{AlertID: "a", Reason: "event_evicted"}}}
	got := buildAttentionProjection(state, now)
	if got.Counts.Open != 1 || got.Counts.Incomplete != 1 || got.Counts.Pending != 0 || got.Loss.Count != 1 {
		t.Fatal("existing incomplete alert and cumulative loss were not separated")
	}
	state.Alerts = nil
	got = buildAttentionProjection(state, now)
	if got.Counts != (attentionCounts{}) || len(got.Items) != 0 || got.Loss.Count != 1 {
		t.Fatal("deleted alert remained current or historical loss disappeared")
	}
}

func TestAttentionDoesNotInventCorrelationTransitionsFromClock(t *testing.T) {
	now := attentionTestTime()
	state := State{Alerts: []Alert{{ID: "pending", Kind: "web_probe", Severity: "medium", CorrelationState: "pending", CorrelationDeadline: now.Add(-time.Hour)}}}
	view := buildAttentionProjection(state, now)
	if view.Counts.Pending != 1 || view.Counts.Unresolved != 0 || view.Counts.Incomplete != 0 || view.Items[0].CorrelationState != "pending" {
		t.Fatal("read projection performed an uncommitted correlation transition")
	}
}

func TestAttentionCoreCountsDifferentialAtRetentionLimit(t *testing.T) {
	state := State{Reviews: map[string]AlertReview{}}
	want := attentionCounts{}
	statuses := []string{"", "pending", "unresolved_timeout", "incomplete", "completed_no_positive_match", "unresolved_evidence_changed"}
	for i := 0; i < maxHostAlerts; i++ {
		a := Alert{ID: fmt.Sprintf("alert-%d", i), Kind: "web_probe", Severity: "medium", CorrelationState: statuses[i%len(statuses)]}
		if i%9 == 0 {
			a.Severity = "critical"
		}
		if i%13 == 0 {
			a.Kind = "maintenance_change"
		}
		if i%7 == 0 {
			state.Reviews[a.ID] = AlertReview{Status: "resolved"}
		}
		state.Alerts = append(state.Alerts, a)
		if i%7 == 0 || i%13 == 0 {
			continue
		}
		want.Open++
		if i%9 == 0 {
			want.Critical++
		}
		switch i % len(statuses) {
		case 1:
			want.Pending++
		case 2, 5:
			want.Unresolved++
		case 3:
			want.Incomplete++
		}
	}
	got := buildAttentionProjection(state, attentionTestTime()).Counts
	if got.Open != want.Open || got.Critical != want.Critical || got.Pending != want.Pending || got.Unresolved != want.Unresolved || got.Incomplete != want.Incomplete {
		t.Fatalf("retained raw-alert differential mismatch got=%+v want=%+v", got, want)
	}
}

func TestAttentionTopFiveBoundedInputAndNoMutableAliases(t *testing.T) {
	now := attentionTestTime()
	state := State{CorrelationLoss: CorrelationLossSummary{Count: 8, LastAt: now}}
	for i := 0; i < maxHostAlerts+3; i++ {
		state.Alerts = append(state.Alerts, Alert{ID: fmt.Sprintf("a-%04d", i), Kind: "web_probe", Severity: "low", Time: now.Add(time.Duration(i) * time.Second)})
	}
	state.Alerts[len(state.Alerts)-1].Severity = "critical"
	for i := 0; i < 8; i++ {
		state.CorrelationLoss.Examples = append(state.CorrelationLoss.Examples, CorrelationLossExample{AlertID: fmt.Sprintf("lost-%d", i), Reason: "alert_evicted"})
	}
	view := buildAttentionProjection(state, now)
	if view.CountsComplete || view.OmittedAlerts != 3 || view.Counts.Open != maxHostAlerts || len(view.Items) != 5 || len(view.Loss.Examples) != 5 {
		t.Fatalf("projection exceeded limits or claimed full coverage: %+v", view)
	}
	if view.Items[0].ID != state.Alerts[len(state.Alerts)-1].ID {
		t.Fatal("new critical alert was hidden by older entries")
	}
	before, _ := json.Marshal(view)
	state.Alerts[len(state.Alerts)-1].ID = "changed"
	state.CorrelationLoss.Examples[0].Reason = "changed"
	state.CorrelationLoss.Examples[0].AlertID = "changed"
	after, _ := json.Marshal(view)
	if !bytes.Equal(before, after) {
		t.Fatal("projection aliases mutable state")
	}
}

func TestAttentionDoesNotExposeRawEvidenceOrArbitraryDetails(t *testing.T) {
	secret := "SYNTHETIC_PRIVATE curl --token sk-secret /private/file"
	state := State{
		Events: []Event{{ID: "event", Summary: secret, Detail: secret}},
		Alerts: []Alert{{ID: "visible", Kind: "web_shell", Severity: "critical", Summary: secret, ActionDetail: secret, Recommendation: secret, Source: secret,
			CorrelationState: "pending", CorrelationDetail: secret, Evidence: []string{secret}, AssetIDs: []string{secret},
			RiskEvidence: []RiskEvidence{{Reason: secret}}}},
		CorrelationLoss: CorrelationLossSummary{Count: 1, Examples: []CorrelationLossExample{{AlertID: secret, Reason: secret}}},
	}
	body, err := json.Marshal(buildAttentionProjection(state, attentionTestTime()))
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"SYNTHETIC_PRIVATE", "sk-secret", "/private/file", "raw_events", "risk_evidence", "asset_ids", "correlation_basis", "correlation_detail"} {
		if bytes.Contains(body, []byte(forbidden)) {
			t.Fatalf("private metadata escaped through %q", forbidden)
		}
	}
	if !bytes.Contains(body, []byte(`"id":"visible"`)) || !bytes.Contains(body, []byte(`"priority":"urgent"`)) {
		t.Fatal("safe detail target or risk disappeared")
	}
}

func TestAttentionNoProjectionIsPreparingThenRestoredAtomically(t *testing.T) {
	a := &Agent{}
	w := httptest.NewRecorder()
	a.serveAttention(w, httptest.NewRequest(http.MethodGet, "/api/v1/attention", nil))
	if w.Code != http.StatusServiceUnavailable || w.Header().Get("Retry-After") != "5" || !strings.Contains(w.Body.String(), "attention_preparing") || !strings.Contains(w.Body.String(), `"busy":true`) || strings.Contains(w.Body.String(), `"counts"`) {
		t.Fatal("unrestored state was presented as empty/safe", w.Code, w.Body.String())
	}
	state := State{EventSequence: 8, Alerts: []Alert{{ID: "restored", Kind: "web_shell", Severity: "critical"}}}
	p := buildAttentionProjection(state, attentionTestTime())
	p.Epoch, p.Generation = "boot-epoch", 2
	a.attention.Store(p)
	w = httptest.NewRecorder()
	a.serveAttention(w, httptest.NewRequest(http.MethodGet, "/api/v1/attention", nil))
	var got attentionProjection
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &got) != nil || got.Epoch != "boot-epoch" || got.Generation != 2 || got.Watermark != 8 || got.Counts.Critical != 1 {
		t.Fatal("restored projection metadata was not coherent", w.Code, w.Body.String())
	}
	if w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("current attention can be cached across updates")
	}
}

func TestAttentionReadsOnlyPublishedProjectionWhileStateLocked(t *testing.T) {
	a := &Agent{}
	a.attention.Store(buildAttentionProjection(State{Alerts: []Alert{{ID: "published", Kind: "web_shell", Severity: "critical"}}}, attentionTestTime()))
	a.state = State{Alerts: []Alert{{ID: "live-private", Severity: "low"}}, Events: []Event{{Summary: "live-private"}}}
	a.mu.Lock()
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		w := httptest.NewRecorder()
		a.serveAttention(w, httptest.NewRequest(http.MethodGet, "/api/v1/attention", nil))
		done <- w
	}()
	select {
	case w := <-done:
		a.mu.Unlock()
		if w.Code != 200 || !strings.Contains(w.Body.String(), "published") || strings.Contains(w.Body.String(), "live-private") {
			t.Fatal("attention read live state")
		}
	case <-time.After(time.Second):
		a.mu.Unlock()
		<-done
		t.Fatal("attention request waited on the live state mutex")
	}
}

func TestAttentionConcurrentPublicationMetadataNeverMixes(t *testing.T) {
	a := &Agent{}
	publish := func(generation uint64) {
		p := buildAttentionProjection(State{EventSequence: generation * 10}, attentionTestTime())
		p.Epoch, p.Generation, p.Counts.Open = "session", generation, int(generation)
		a.attention.Store(p)
	}
	publish(1)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := uint64(2); i < 300; i++ {
			publish(i)
		}
	}()
	for i := 0; i < 100; i++ {
		w := httptest.NewRecorder()
		a.serveAttention(w, httptest.NewRequest(http.MethodGet, "/api/v1/attention", nil))
		var got attentionProjection
		if json.Unmarshal(w.Body.Bytes(), &got) != nil || got.Epoch != "session" || got.Watermark != got.Generation*10 || got.Counts.Open != int(got.Generation) {
			t.Fatal("mixed atomic generations")
		}
	}
	wg.Wait()
}

func TestAttentionAuthenticatedMuxNeverWaitsOnStateLock(t *testing.T) {
	a := &Agent{}
	token := strings.Repeat("synthetic-token-", 3)
	handler := Handler(a, token, "127.0.0.1:18083", fstest.MapFS{"index.html": {Data: []byte("synthetic")}})
	request := func(authorized bool) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:18083/api/v1/attention", nil)
		if authorized {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	a.mu.Lock()
	done := make(chan []*httptest.ResponseRecorder, 1)
	go func() {
		preparing := request(true)
		p := buildAttentionProjection(State{EventSequence: 3, Alerts: []Alert{{ID: "critical", Kind: "web_shell", Severity: "critical"}}}, attentionTestTime())
		p.Epoch, p.Generation = "epoch", 4
		a.attention.Store(p)
		done <- []*httptest.ResponseRecorder{preparing, request(true), request(false)}
	}()
	select {
	case replies := <-done:
		a.mu.Unlock()
		if replies[0].Code != 503 || !strings.Contains(replies[0].Body.String(), "attention_preparing") {
			t.Fatal("authenticated preparing response is missing")
		}
		if replies[1].Code != 200 || !strings.Contains(replies[1].Body.String(), `"critical":1`) {
			t.Fatal("authenticated attention read failed", replies[1].Code)
		}
		if replies[2].Code != 401 || strings.Contains(replies[2].Body.String(), `"counts"`) {
			t.Fatal("unauthenticated client could read attention")
		}
	case <-time.After(time.Second):
		a.mu.Unlock()
		<-done
		t.Fatal("authenticated attention route waited on live state")
	}
}

// The home page used to call an outbound connection, a new startup item and a
// changed login file all "a host alert to check".
func TestAttentionNamesEveryKindTheAgentCanName(t *testing.T) {
	now := attentionTestTime()
	for kind := range kindLabels {
		view := buildAttentionProjection(State{Alerts: []Alert{{ID: "a", Kind: kind, Severity: "high", Time: now}}}, now)
		if len(view.Items) != 1 {
			t.Fatalf("%s: want one item, got %d", kind, len(view.Items))
		}
		if view.Items[0].Kind != kind || view.Items[0].Title == "" || view.Items[0].Title == "主机安全告警待核对" {
			t.Errorf("%s is shown as %q (%q)", kind, view.Items[0].Kind, view.Items[0].Title)
		}
	}
	if kind, title := attentionTitle("arbitrary <b>kind</b>"); kind != "other" || title != "主机安全告警待核对" {
		t.Fatalf("an unknown kind must not reach the page: %q %q", kind, title)
	}
}

func TestAttentionShowsBlockedAttacksApartFromWork(t *testing.T) {
	now := attentionTestTime()
	state := State{Blocks: map[string]time.Time{"198.51.100.9": now.Add(time.Hour)}, Alerts: []Alert{
		{ID: "local-change", Kind: "persistence_new", Source: "local", Severity: "high", Time: now.Add(-time.Minute)},
		{ID: "scan", Kind: "web_probe", Source: "198.51.100.9", Severity: "high", Time: now, Action: "blocked", Expires: now.Add(time.Hour)},
		{ID: "probe", Kind: "web_probe", Source: "198.51.100.10", Severity: "medium", Time: now.Add(-2 * time.Minute)},
		{ID: "failed", Kind: "port_scan", Source: "198.51.100.11", Severity: "high", Time: now.Add(-90 * time.Second)},
		{ID: "old", Kind: "port_scan", Source: "198.51.100.12", Severity: "high", Time: now.Add(-3 * time.Minute)},
	}}
	view := buildAttentionProjection(state, now)
	for _, item := range view.Items {
		if item.Source == "198.51.100.9" {
			t.Fatal("a source still blocked became a current task")
		}
	}
	if len(view.Attacks) != 3 || view.Attacks[0].Source != "198.51.100.9" || view.Attacks[0].Action != "blocked" || view.Attacks[0].Block == nil || !view.Attacks[0].Block.Active {
		t.Fatalf("blocked attacks missing from the timeline: %+v", view.Attacks)
	}
	if view.Attacks[1].Source != "198.51.100.11" || view.Attacks[2].Source != "198.51.100.10" {
		t.Fatalf("attacks not newest first: %+v", view.Attacks)
	}
	// Outside attacks come before changes made on this host in the task list.
	if view.Counts.Urgent != 3 || len(view.Items) < 2 || view.Items[0].Source == "local" {
		t.Fatalf("local change outranked an outside attack: %+v", view.Items)
	}
}

func TestPackageScriptletsAndReplacedBinariesAreNotNoiseAlerts(t *testing.T) {
	for p, want := range map[string]bool{"/var/tmp/rpm-tmp.kRZjwY": true, "/tmp/rpm-tmp.A1b2C3": true, "/var/tmp/evil.sh": false, "/tmp/x/rpm-tmp.1": false, "/www/wwwroot/rpm-tmp.1": false} {
		if packageScriptlet(p) != want {
			t.Errorf("packageScriptlet(%q) = %v", p, !want)
		}
	}
	// Still flagged: temp directories, and deleted files elsewhere.
	for _, exe := range []string{"/tmp/x", "/var/tmp/rpm-tmp.abc", "/opt/app/run (deleted)", "/usr/bin/gone (deleted)"} {
		if !suspiciousProcess(processObservation{Exe: exe}) {
			t.Errorf("%s must stay flagged", exe)
		}
	}
}

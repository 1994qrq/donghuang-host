package hostagent

import (
	"encoding/json"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestContinuousWebFaultsStayScopedAndDoNotAuthorizeBlocks(t *testing.T) {
	a, _ := enforcingAgent(t)
	state := a.stateCopyLocked("")
	now := time.Now().UTC()
	candidates := map[string]bool{}
	for cycle := 0; cycle < 4; cycle++ {
		at := now.Add(time.Duration(cycle) * 30 * time.Minute)
		for _, site := range []string{"/var/log/site-a.log", "/var/log/site-b.log"} {
			for i := 0; i < 20; i++ {
				e := Event{ID: sensorID(site, itoa(cycle), itoa(i)), Time: at.Add(time.Duration(i) * time.Millisecond), Kind: "web_access", Source: "203.0.113.45", Path: "/v1/chat/completions", HTTPStatus: 503, AssetIDs: []string{"same-nginx"}, Request: &HTTPRequestFacts{LogPath: site}}
				a.applyWebObservation(e, &state, e.Time, candidates, func() {})
			}
		}
	}
	if len(state.Alerts) != 2 || len(candidates) != 0 {
		t.Fatal("errors were split, mixed or made actionable", len(state.Alerts), candidates)
	}
	for _, row := range state.Alerts {
		if row.Pattern != "server_error_burst" || row.Count != 4 || !strings.Contains(row.Summary, "服务端错误") {
			t.Fatal(row)
		}
	}
	before := taskAlertInputs(&state)
	for i := 0; i < 20; i++ {
		e := Event{ID: "next-" + itoa(i), Time: now.Add(2 * time.Hour), Kind: "web_access", Source: "203.0.113.45", Path: "/v1/chat/completions", HTTPStatus: 503, AssetIDs: []string{"same-nginx"}, Request: &HTTPRequestFacts{LogPath: "/var/log/site-a.log"}}
		a.applyWebObservation(e, &state, e.Time, candidates, func() {})
	}
	after := taskAlertInputs(&state)
	if len(groupedAlertTasks(before)) != 0 || len(groupedAlertTasks(after)) != 0 {
		t.Fatal("unchanged continuing fault spent another investigation")
	}
	for i := 0; i < 20; i++ {
		e := Event{ID: "auth-" + itoa(i), Time: now.Add(2*time.Hour + time.Second), Kind: "web_access", Source: "203.0.113.45", Path: "/v1/messages", HTTPStatus: 403, AssetIDs: []string{"same-nginx"}, Request: &HTTPRequestFacts{LogPath: "/var/log/site-a.log"}}
		a.applyWebObservation(e, &state, e.Time, candidates, func() {})
	}
	if len(state.Alerts) != 3 || len(candidates) != 0 {
		t.Fatal("authentication rejection merged with outage or authorized a block")
	}
}

func TestOperationalProjectionRetainsHistoryReviewsAndRisk(t *testing.T) {
	now := time.Now().UTC()
	s := State{Reviews: map[string]AlertReview{}}
	for i := 0; i < 49; i++ {
		e := Event{ID: itoa(i), Kind: "web_error_burst", Time: now.Add(time.Duration(i) * 30 * time.Minute), HTTPStatus: 503, Source: "203.0.113.45", Summary: "old mixed error label", Request: &HTTPRequestFacts{LogPath: "/var/log/site.log"}}
		s.Events = append(s.Events, e)
		s.Alerts = append(s.Alerts, Alert{ID: e.ID + "-alert", Kind: e.Kind, Time: e.Time, Source: e.Source, Action: "observe", Severity: "medium", Summary: e.Summary, Evidence: []string{e.ID}, Count: 1})
	}
	normalizeWebObservationQuality(&s)
	before, _ := json.Marshal(s)
	rows := displayAlerts(&s)
	if len(rows) != 1 || rows[0].Count != 49 || len(rows[0].Evidence) != 49 || rows[0].FirstSeen != now || rows[0].Time != s.Alerts[48].Time {
		t.Fatal("historical projection did not form one bounded episode", len(rows))
	}
	after, _ := json.Marshal(s)
	if string(before) != string(after) {
		t.Fatal("read projection mutated raw history")
	}
	if ids := operationalReviewIDs(&s, []string{rows[0].ID}); len(ids) != 49 {
		t.Fatal("reviewing a merged episode leaves hidden open records", len(ids))
	}
	s.Reviews[s.Alerts[20].ID] = AlertReview{Status: "false_positive"}
	s.Alerts[30].FindingIDs = []string{"real-risk"}
	rows = displayAlerts(&s)
	if len(rows) < 3 {
		t.Fatal("reviewed or vulnerability-linked record disappeared")
	}
	// Same symptom after an hour of silence is a new incident, not an eternal cache.
	last := s.Alerts[48]
	last.ID = "tomorrow"
	last.Time = last.Time.Add(2 * time.Hour)
	s.Alerts = append(s.Alerts, last)
	if got := displayAlerts(&s); len(got) <= len(rows) {
		t.Fatal("new episode lost")
	}
}

func TestReconErrorsAreObservationsAndSensitiveScansRemainActionable(t *testing.T) {
	a, _ := enforcingAgent(t)
	s := a.stateCopyLocked("")
	now := time.Now().UTC()
	candidates := map[string]bool{}
	for i := 0; i < 120; i++ {
		e := Event{ID: "normal-" + itoa(i), Kind: "web_access", HTTPStatus: 404, Path: "/docs/old-" + itoa(i), Source: "203.0.113.45", Time: now}
		a.applyWebObservation(e, &s, now, candidates, func() {})
	}
	for _, row := range s.Alerts {
		if row.Kind == "web_recon" && (row.Severity == "high" || strings.Contains(row.Summary, "不是人")) {
			t.Fatal("404s assert an attack", row)
		}
	}
	if len(candidates) != 0 {
		t.Fatal("path count alone blocks")
	}
	for i, p := range []string{"/.env", "/backup.sql", "/.git/config"} {
		a.applyWebObservation(Event{ID: "sensitive-" + itoa(i), Kind: "web_probe", Pattern: "sensitive_probe_path", HTTPStatus: 404, Path: p, Source: "203.0.113.46", Time: now}, &s, now, candidates, func() {})
	}
	if !candidates["203.0.113.46"] {
		t.Fatal("independent sensitive probing was hidden")
	}
}

func TestRelatedSourceReceiptIsNotAnInventedAlertAction(t *testing.T) {
	a, _ := enforcingAgent(t)
	now := time.Now().UTC()
	a.state.Alerts = []Alert{{ID: "warning", Source: "203.0.113.45", Time: now, Kind: "service_connect", Action: "observe", Severity: "medium"}}
	a.state.Actions = []ActionReceipt{{ID: "applied", Kind: "block", Source: "203.0.113.45", Time: now.Add(30 * time.Second), Expires: now.Add(time.Hour), Status: "applied"}, {ID: "failed", Kind: "block", Source: "203.0.113.45", Time: now.Add(time.Minute), Status: "failed"}}
	before := a.state.Alerts[0]
	page, err := a.listAlerts(httptest.NewRequest("GET", "/api/v1/alerts", nil))
	if err != nil {
		t.Fatal(err)
	}
	rows := page.Items.([]AlertItem)
	if rows[0].Action != "observe" || rows[0].SourceResponse == nil || rows[0].SourceResponse.ReceiptID != "applied" {
		t.Fatal(rows)
	}
	if !reflect.DeepEqual(before, a.state.Alerts[0]) {
		t.Fatal("projection rewrote detector history")
	}
	for _, r := range []ActionReceipt{{ID: "late", Kind: "block", Status: "applied", Source: before.Source, Time: now.Add(time.Hour)}, {ID: "expired", Kind: "block", Status: "applied", Source: before.Source, Time: now.Add(-2 * time.Hour), Expires: now.Add(-time.Hour)}} {
		if alertWithSourceResponse(alertItem(before, nil), sourceResponseIndex([]ActionReceipt{r})).SourceResponse != nil {
			t.Fatal("unrelated response attached", r.ID)
		}
	}
}

func TestNormalizationDoesNotDemoteIndependentRisk(t *testing.T) {
	s := State{Alerts: []Alert{{ID: "risk", Kind: "web_recon", Pattern: "recon_slow", Severity: "critical", FindingIDs: []string{"vulnerability"}}, {ID: "plain", Kind: "web_recon", Pattern: "recon_sustained", Severity: "high", Summary: "请求了多个路径；这是持续踩点，不是人找页面"}}}
	normalizeWebObservationQuality(&s)
	if s.Alerts[0].Severity != "critical" || s.Alerts[1].Severity != "medium" || s.Alerts[1].OriginalSeverity != "high" {
		t.Fatal(s.Alerts)
	}
	original := s.Alerts[1].OriginalSummary
	normalizeWebObservationQuality(&s)
	if s.Alerts[1].OriginalSummary != original {
		t.Fatal("normalization overwrote original evidence")
	}
}

func TestClientHostRotationDoesNotResetProbeThreshold(t *testing.T) {
	a, _ := enforcingAgent(t)
	s := a.stateCopyLocked("")
	now := time.Now().UTC()
	candidates := map[string]bool{}
	for i := 0; i < webProbeBlockThreshold; i++ {
		e := Event{ID: "host-" + itoa(i), Kind: "web_probe", Pattern: "sensitive_probe_path", Path: "/.env", Source: "203.0.113.45", Time: now, HTTPStatus: 404, VHost: itoa(i) + ".example.invalid", Request: &HTTPRequestFacts{LogPath: "/var/log/same-site.log"}, AssetIDs: []string{"nginx"}}
		a.applyWebObservation(e, &s, now, candidates, func() {})
	}
	if !candidates["203.0.113.45"] {
		t.Fatal("client-controlled Host evaded the existing per-site blocking threshold")
	}
}

func TestFaultScopesDoNotPartitionSecurityCounters(t *testing.T) {
	a, _ := enforcingAgent(t)
	s := a.stateCopyLocked("")
	now := time.Now().UTC()
	candidates := map[string]bool{}
	for i := 0; i < webProbeBlockThreshold; i++ {
		e := Event{ID: "site-" + itoa(i), Kind: "web_probe", Pattern: "sensitive_probe_path", Path: "/.env", Source: "203.0.113.45", Time: now, HTTPStatus: 404, AssetIDs: []string{"same-service"}, Request: &HTTPRequestFacts{LogPath: "/var/log/site-" + itoa(i) + ".log"}}
		a.applyWebObservation(e, &s, now, candidates, func() {})
	}
	if !candidates["203.0.113.45"] {
		t.Fatal("operational site scoping weakened the established probe threshold")
	}
	copy := cloneSensorState(s.Sensors)
	for key, w := range copy.WebErrors {
		w.Counts[0]++
		copy.WebErrors[key] = w
		if s.Sensors.WebErrors[key].Counts[0] == w.Counts[0] {
			t.Fatal("fault window clone aliases published state")
		}
	}
}

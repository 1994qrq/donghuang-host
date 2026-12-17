package hostagent

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"donghuang/internal/inventory"
)

// Slow missing-path traffic remains visible across minute windows. Without
// independent attack evidence it is an observation, not a high-risk verdict.
func TestSlowProbingIsReportedWithoutAnySingleBadMinute(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("production log cursor uses Linux inode identity; covered by native VM test")
	}
	root := t.TempDir()
	name := filepath.Join(root, "var/log/site.log")
	_ = os.MkdirAll(filepath.Dir(name), 0700)
	_ = os.WriteFile(name, []byte("previous content\n"), 0600)
	c := DefaultConfig()
	c.Sensors.LearningSeconds = 0
	c.Sensors.ManualLogs = []LogSource{{Path: "/var/log/site.log", AssetID: "web", Format: "auto"}}
	a, err := New(c, t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	if err = a.InitSensors(root); err != nil {
		t.Fatal(err)
	}
	a.inventory = inventory.Snapshot{CollectedAt: time.Now(), Assets: []inventory.Asset{{ID: "web", Namespace: "host", Protocol: "tcp", Port: 8080, ObservedType: "unknown", BindScope: "all_interfaces"}}}
	a.readWebLogs(context.Background(), root)

	// Three missing paths a minute for eight minutes: 24 distinct paths, never
	// more than three per minute, all 404.
	f, e := os.OpenFile(name, os.O_APPEND|os.O_WRONLY, 0600)
	if e != nil {
		t.Fatal(e)
	}
	for minute := 0; minute < 8; minute++ {
		at := time.Now().Add(-time.Duration(minute) * time.Minute)
		for i := 0; i < 3; i++ {
			fmt.Fprintf(f, "203.0.113.9 - - [%s] \"GET /missing-%d-%d HTTP/1.1\" 404 0 \"-\" \"Mozilla/5.0\"\n",
				at.Format("02/Jan/2006:15:04:05 -0700"), minute, i)
		}
	}
	f.Close()
	a.readWebLogs(context.Background(), root)

	found := false
	for _, alert := range a.state.Alerts {
		if alert.Kind == "web_recon" && alert.Source == "203.0.113.9" {
			found = true
			if alert.Severity != "medium" || alert.Action != "observe" {
				t.Errorf("missing paths must remain medium observations: severity=%q action=%q", alert.Severity, alert.Action)
			}
			if len(alert.AssetIDs) != 1 || alert.AssetIDs[0] != "web" {
				t.Errorf("recon lost its target asset: %+v", alert.AssetIDs)
			}
		}
	}
	if !found {
		t.Fatalf("slow probing produced no recon alert: %+v", a.state.Alerts)
	}
	// The per-minute probe rule must not have fired: that is the whole point.
	for _, alert := range a.state.Alerts {
		if alert.Kind == "web_probe" {
			t.Errorf("per-minute probe rule fired instead; test no longer exercises the slow case: %+v", alert)
		}
	}
}

// Ordinary visitors must stay quiet even with plenty of 404s, because a shared
// proxy address collects broken links from everyone behind it.
func TestOrdinaryTrafficDoesNotBecomeRecon(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("production log cursor uses Linux inode identity; covered by native VM test")
	}
	root := t.TempDir()
	name := filepath.Join(root, "var/log/site.log")
	_ = os.MkdirAll(filepath.Dir(name), 0700)
	_ = os.WriteFile(name, []byte("previous content\n"), 0600)
	c := DefaultConfig()
	c.Sensors.LearningSeconds = 0
	c.Sensors.ManualLogs = []LogSource{{Path: "/var/log/site.log", AssetID: "web", Format: "auto"}}
	a, err := New(c, t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	if err = a.InitSensors(root); err != nil {
		t.Fatal(err)
	}
	a.inventory = inventory.Snapshot{CollectedAt: time.Now(), Assets: []inventory.Asset{{ID: "web", Namespace: "host", Protocol: "tcp", Port: 8080, ObservedType: "unknown", BindScope: "all_interfaces"}}}
	a.readWebLogs(context.Background(), root)
	f, _ := os.OpenFile(name, os.O_APPEND|os.O_WRONLY, 0600)
	// A busy proxy address: mostly successful page views, a handful of 404s.
	for i := 0; i < 200; i++ {
		status := 200
		target := fmt.Sprintf("/article/%d", i)
		if i%25 == 0 {
			status, target = 404, fmt.Sprintf("/old-link-%d", i)
		}
		fmt.Fprintf(f, "10.1.2.3 - - [%s] \"GET %s HTTP/1.1\" %d 100 \"-\" \"Mozilla/5.0\"\n",
			time.Now().Format("02/Jan/2006:15:04:05 -0700"), target, status)
	}
	f.Close()
	a.readWebLogs(context.Background(), root)
	for _, alert := range a.state.Alerts {
		if alert.Kind == "web_recon" {
			t.Fatalf("a shared proxy address was reported as a scanner: %+v", alert)
		}
	}
}

// The recon level may rise, but it must not raise the same level twice, or a
// sustained scan becomes hundreds of duplicate alerts.
func TestReconRaisesEachLevelOnce(t *testing.T) {
	now := time.Now().UTC()
	state := &State{}
	a := &Agent{}
	raised := 0
	for i := 0; i < 60; i++ {
		ev := Event{Source: "198.51.100.7", Path: fmt.Sprintf("/p%d", i), HTTPStatus: 404, Time: now}
		if _, ok := a.observeRecon(ev, state, now); ok {
			raised++
		}
	}
	if raised == 0 {
		t.Fatal("sixty distinct missing paths raised nothing")
	}
	if raised > 3 {
		t.Fatalf("recon raised %d alerts for one episode; expected at most one per level", raised)
	}
}

// Sensitive paths are worth escalating even in a short episode.
func TestSensitivePathsEscalateRecon(t *testing.T) {
	now := time.Now().UTC()
	state := &State{}
	a := &Agent{}
	level := 0
	for _, p := range []string{"/.env", "/.git/config", "/backup.sql"} {
		ev := Event{Source: "198.51.100.8", Path: p, HTTPStatus: 404, Pattern: "sensitive_probe_path", Time: now}
		if alert, ok := a.observeRecon(ev, state, now); ok {
			level = state.Sensors.Recon["198.51.100.8"].Level
			_ = alert
		}
	}
	if level < 2 {
		t.Fatalf("three sensitive paths reached level %d, want >= 2", level)
	}
}

// A source that probes several sites on this host is one intruder, not several.
func TestReconCountsAcrossSites(t *testing.T) {
	now := time.Now().UTC()
	state := &State{}
	a := &Agent{}
	for i := 0; i < 20; i++ {
		ev := Event{Source: "198.51.100.9", Path: fmt.Sprintf("/p%d", i), VHost: []string{"a.example", "b.example", "c.example"}[i%3], HTTPStatus: 404, Time: now}
		a.observeRecon(ev, state, now)
	}
	o := state.Sensors.Recon["198.51.100.9"]
	if o.distinctPaths() < 12 {
		t.Fatalf("distinct paths = %d, want >= 12", o.distinctPaths())
	}
	if o.distinctVHosts() < 2 {
		t.Fatalf("distinct vhosts = %d, want >= 2", o.distinctVHosts())
	}
	if level := o.level(); level < 1 {
		t.Fatalf("cross-site probing reached level %d", level)
	}
}

// Memory must return to baseline when an episode ends.
func TestReconPrunesExpiredSources(t *testing.T) {
	now := time.Now().UTC()
	state := &State{Sensors: SensorState{Recon: map[string]reconObservation{
		"old": {Source: "old", Window: now.Add(-2 * reconWindow), LastSeen: now.Add(-2 * reconWindow)},
		"new": {Source: "new", Window: now, LastSeen: now},
	}}}
	pruneRecon(&state.Sensors, now)
	if _, ok := state.Sensors.Recon["old"]; ok {
		t.Fatal("expired source was kept forever")
	}
	if _, ok := state.Sensors.Recon["new"]; !ok {
		t.Fatal("live source was pruned")
	}
}

// Uploads are counted but a normal upload must not be a probe alert.
func TestOrdinaryUploadIsNotAProbe(t *testing.T) {
	e, ok := parseWebLine([]byte(`203.0.113.145 - - [02/Jan/2026:15:04:05 -0700] "POST /api/profile/avatar HTTP/1.1" 200 10 "-" "Mozilla/5.0"`), "auto", time.Now())
	if !ok {
		t.Fatal("line did not parse")
	}
	if e.Pattern != "upload_candidate" {
		t.Fatalf("pattern = %q, want upload_candidate", e.Pattern)
	}
	if e.Kind == "web_probe" {
		t.Fatal("an ordinary upload was turned into a probe alert")
	}
}

// The error burst guard must fire on crossing, not only at exactly 20.
func TestErrorBurstFiresOnceOnCrossing(t *testing.T) {
	now := time.Now().UTC()
	state := &State{Sensors: SensorState{Clients: map[string]ClientObservation{}}}
	a := &Agent{}
	key := sensorID("198.51.100.10", "web", "8080")
	raised := 0
	for i := 0; i < 30; i++ {
		ev := Event{Source: "198.51.100.10", Path: "/x", HTTPStatus: 404, AssetIDs: []string{"web"}, Port: 8080, Time: now}
		before := len(state.Alerts)
		a.applyWebObservation(ev, state, now, map[string]bool{}, func() {})
		if len(state.Alerts) > before {
			raised++
		}
	}
	_ = key
	if raised != 1 {
		t.Fatalf("error burst raised %d alerts across 30 errors, want 1", raised)
	}
}

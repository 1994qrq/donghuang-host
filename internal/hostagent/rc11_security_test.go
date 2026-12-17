package hostagent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestRC11OwnerActionsCannotUseStandingHostGrant(t *testing.T) {
	for _, kind := range []string{"release", "release_port", "restore_file", "start_service", "enable_unit", "quarantine_file", "kill_process", "stop_service"} {
		t.Run(kind, func(t *testing.T) {
			a := &Agent{}
			a.state.ManualBlocks = map[string]time.Time{"203.0.113.10": {}}
			x := autonomyCase{State: "investigating"}
			a.consumeAutonomyActionLocked(&x, autonomyControl{Mode: hostAllIn}, autonomyPolicy{}, Conversation{}, ChatSuggestion{Action: &ChatAction{Kind: kind, Source: "203.0.113.10"}}, nil, time.Now())
			if x.State != "needs_owner" {
				t.Fatalf("%s", x.State)
			}
			if !manualBlocked(a.state.ManualBlocks, "203.0.113.10", time.Now()) {
				t.Fatal("administrator permanent block removed")
			}
			if a.previewActionLocked(ActionRequest{Kind: kind, Source: "203.0.113.10", autonomous: true}).Allowed {
				t.Fatal("lower action gate accepted autonomous request")
			}
		})
	}
}

func TestRC11HostFilePlanNeedsOwnerButPackageDraftRemainsValid(t *testing.T) {
	for _, path := range []string{"/usr/lib/test.json", "/usr/lib64/test.json", "/etc/crontab", "/etc/profile.d/test.sh"} {
		content := "synthetic harmless data"
		p := RepairPlan{Title: "test", RollbackBoundary: "none", Changes: []RepairChange{{Path: path, Before: strings.Repeat("a", 64), Content: &content}}}
		if validAutonomyRepairPlanShape(p, autonomyControl{Mode: hostAllIn}, autonomyPolicy{Policy: autonomyPolicyBody{Version: 3, Mode: hostAllIn}}) {
			t.Fatal("host file plan accepted", path)
		}
	}
}

func TestRC11ErrorLogsNeverAuthorizeSource(t *testing.T) {
	now := time.Now()
	for _, line := range []string{
		`2026/12/09 12:00:00 [error] 1#1: *1 open() "/site/client: 203.0.113.10/.git/config" failed (2: missing), client: 198.51.100.12, server: test, request: "GET /.git/config HTTP/1.1", host: "test"`,
		`2026/12/09 12:00:00 [error] 1#1: *1 missing, client: 198.51.100.12, server: test, request: "GET /.git/config HTTP/1.1", host: "client: 203.0.113.10"`,
		`2026/12/09 12:00:00 [error] 1#1: *1 missing, client: 198.51.100.12, server: test, request: "GET /.git/config HTTP/1.1", referrer: "client: 203.0.113.10"`,
	} {
		e, ok := parseWebLine([]byte(line), "error", now)
		if !ok {
			t.Fatal("error clue discarded")
		}
		e.ID = "error"
		e.Time = now
		if e.Category != "untrusted_error_log" || e.Kind != "web_error_hint" {
			t.Fatal(e)
		}
		a := &Agent{}
		a.state.Events = []Event{e}
		state := State{Sensors: SensorState{Clients: map[string]ClientObservation{}}}
		scanners := map[string]bool{}
		a.applyWebObservation(e, &state, now, scanners, func() {})
		if len(scanners) != 0 || len(state.Sensors.Clients) != 0 {
			t.Fatal("untrusted error entered blocking windows")
		}
		if ids, err := a.freshSourceEvidenceLocked(e.Source, []string{e.ID}, now); err == nil || len(ids) != 0 {
			t.Fatal("error clue authorized a source")
		}
	}
	// Old persisted error observations also lack a trustworthy status.
	a := &Agent{}
	a.state.Events = []Event{{ID: "legacy", Source: "203.0.113.10", Time: now, Kind: "web_honeypot", Sensor: "web_log", HTTPStatus: 0}}
	if _, err := a.freshSourceEvidenceLocked("203.0.113.10", []string{"legacy"}, now); err == nil {
		t.Fatal("legacy error evidence authorized")
	}
	line := `198.51.100.12 - - [09/Dec/2026:12:00:00 +0000] "GET /.git/config HTTP/1.1" 404 12 "client: 203.0.113.10" "scanner"`
	e, ok := parseWebLine([]byte(line), "combined", now)
	if !ok || e.Source != "198.51.100.12" || e.Kind != "web_honeypot" {
		t.Fatal("trusted access-log source changed", e)
	}
}

func TestRC11EnvAndHistoryValuesWithheldBeforeClipping(t *testing.T) {
	for _, p := range []string{"/srv/app/.env", "/srv/app/.env.production", "/srv/app/config.env", "/root/.bash_history", "/home/user/.local/share/fish/fish_history"} {
		s := maskFileSecrets(p, "APP_KEY=base64:synthetic-not-a-real-key\nDATABASE_URL=local-value\nmysql -psynthetic-inline-password\ncontinuation-secret")
		for _, v := range []string{"synthetic", "local-value", "continuation-secret"} {
			if strings.Contains(s, v) {
				t.Fatal("secret leaked", p)
			}
		}
	}
	if s := maskSecrets("mysql -pinlineFixtureSecret --host localhost"); strings.Contains(s, "inlineFixtureSecret") {
		t.Fatal(s)
	}
}

func TestRC11DailyRequestBudgetDurableConcurrentAndEmergency(t *testing.T) {
	a := &Agent{path: filepath.Join(t.TempDir(), "host-state.json")}
	now := time.Now().UTC()
	b := modelDailyBudget{Version: 1, Day: now.Format("2006-01-02"), Limit: 7, EmergencyLimit: 2}
	raw, _ := json.Marshal(b)
	if err := os.WriteFile(a.autonomyFile("model-budget"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var accepted atomic.Int32
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if a.reserveModelRequest(false, now) == nil {
				accepted.Add(1)
			}
		}()
	}
	wg.Wait()
	if accepted.Load() != 7 {
		t.Fatal(accepted.Load())
	}
	restarted := &Agent{path: a.path}
	if restarted.reserveModelRequest(false, now) == nil {
		t.Fatal("restart reset budget")
	}
	for i := 0; i < 2; i++ {
		if err := restarted.reserveModelRequest(true, now); err != nil {
			t.Fatal(err)
		}
	}
	if restarted.reserveModelRequest(true, now) == nil {
		t.Fatal("emergency cap exceeded")
	}
	if restarted.reserveModelRequest(false, now.Add(-24*time.Hour)) == nil {
		t.Fatal("clock reversal reset budget")
	}
	if err := restarted.reserveModelRequest(false, now.Add(24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(a.autonomyFile("model-budget"), []byte("broken"), 0600); err != nil {
		t.Fatal(err)
	}
	if restarted.reserveModelRequest(true, now) == nil {
		t.Fatal("corrupt budget failed open")
	}
}

func TestRC11ProbeMeterKeepsTCPServicePortsAndVisibleLoss(t *testing.T) {
	rules := (&Firewall{Config: DefaultConfig()}).Rules(false)
	for _, text := range []string{"meter probe_tcp_v4 size 4096", "saddr timeout 60s", "jump probe_tcp", "jump probe_udp", "probe_tcp_source_suppressed", "probe_tcp_global_suppressed"} {
		if !strings.Contains(rules, text) {
			t.Fatal(text)
		}
	}
	if strings.Contains(rules, "limit rate 30/second") {
		t.Fatal("shared legacy flood bucket remains")
	}
}

func TestRC11ErrorCluesNeverForceUrgentPersistence(t *testing.T) {
	for _, pattern := range []string{"", "honeypot_probe", "path_traversal"} {
		t.Run("pattern="+pattern, func(t *testing.T) {
			a := &Agent{}
			s := State{Sensors: SensorState{Clients: map[string]ClientObservation{}}}
			urgent := false
			now := time.Now().UTC()
			e := Event{ID: "error-clue", Time: now, Source: "203.0.113.77", Kind: "web_error_hint", Category: "untrusted_error_log", Pattern: pattern}
			if check := a.applyWebObservation(e, &s, now, map[string]bool{}, func() { urgent = true }); check != nil || urgent {
				t.Fatal("error log requested urgent persistence or exposure check")
			}
			want := 0
			if pattern != "" {
				want = 1
			}
			if len(s.Events) != want || len(s.Sensors.Clients) != 0 {
				t.Fatalf("events=%d, clients=%d", len(s.Events), len(s.Sensors.Clients))
			}
		})
	}
}

func TestRC11ErrorClueBatchRetainedUntilOrdinaryCheckpoint(t *testing.T) {
	a, root, name, now := checkpointWebAgent(t)
	a.config.Sensors.ManualLogs[0].Format = "error"
	a.persistence.lastBytes.Store(8 << 20) // 180-second coalescing window
	a.readWebLogsAt(context.Background(), root, now)
	writes := a.persistence.writes.Load()
	line := func(target string) string {
		return fmt.Sprintf("%s [error] 1#1: *1 open() failed (2: missing), client: 203.0.113.77, server: example.test, request: \"GET %s HTTP/1.1\", host: \"example.test\"\n", now.Format("2006/01/02 15:04:05"), target)
	}
	appendCheckpointLog(t, name, line("/favicon.ico"))
	a.readWebLogsAt(context.Background(), root, now.Add(time.Second))
	if a.persistence.writes.Load() != writes || len(a.state.Events) != 0 {
		t.Fatal("ordinary error caused write or evidence event")
	}
	appendCheckpointLog(t, name, line("/.git/config"))
	a.readWebLogsAt(context.Background(), root, now.Add(2*time.Second))
	if a.persistence.writes.Load() != writes || len(a.state.Events) != 0 {
		t.Fatal("suspicious error bypassed deferred durability")
	}
	if a.pendingState == nil || len(a.pendingState.Events) != 1 || a.pendingState.Events[0].Category != "untrusted_error_log" {
		t.Fatal("correlation clue lost while preparing pending batch")
	}
	// An idle poll and then a new ordinary error must preserve the pending clue.
	a.readWebLogsAt(context.Background(), root, now.Add(3*time.Second))
	appendCheckpointLog(t, name, line("/favicon.ico"))
	a.readWebLogsAt(context.Background(), root, now.Add(4*time.Second))
	if err := a.FlushCursor(now.Add(180*time.Second), false); err != nil {
		t.Fatal(err)
	}
	if a.persistence.writes.Load() != writes+1 || len(a.state.Events) != 1 {
		t.Fatal("checkpoint lost clue or rewrote once per error")
	}
	b, err := New(a.config, filepath.Dir(a.path), false)
	if err != nil {
		t.Fatal(err)
	}
	if len(b.state.Events) != 1 || b.state.Events[0].Category != "untrusted_error_log" {
		t.Fatal("checkpointed correlation clue did not survive restart")
	}
}

func TestRC11ManualChatSurvivesExhaustedAutomaticBudget(t *testing.T) {
	h, model, _ := chatSetup(t, goodReply)
	now := time.Now().UTC()
	b := modelDailyBudget{Version: 1, Day: now.Format("2006-01-02"), Limit: 1, EmergencyLimit: 1, Used: 1}
	raw, _ := json.Marshal(b)
	if err := os.WriteFile(h.a.autonomyFile("model-budget"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	if h.a.reserveModelRequest(false, now) == nil {
		t.Fatal("fixture did not exhaust automatic budget")
	}
	code, c := h.call("POST", "/api/v1/conversations", `{"kind":"alert","id":"al-1"}`)
	if code != 200 {
		t.Fatal(code, c)
	}
	h.settled(c["id"].(string))
	if model.last() == "" {
		t.Fatal("manual conversation did not reach provider")
	}
	if h.a.reserveModelRequest(false, now) == nil {
		t.Fatal("manual conversation reset automatic budget")
	}
}

func TestRC11WideScanBlockSurvivesUDPNoise(t *testing.T) {
	rules := (&Firewall{Config: DefaultConfig()}).Rules(false)
	for _, text := range []string{"limit rate 60/minute burst 40 packets", "limit rate 4/second burst 40 packets"} {
		if !strings.Contains(rules, text) {
			t.Fatal("TCP meter cannot cover blocking floor:", text)
		}
	}
	a, runner := enforcingAgent(t)
	now := time.Now().UTC()
	seq := 0
	for i := 0; i < 40; i++ {
		for _, udp := range []bool{true, false} {
			seq++
			proto, source, port := "TCP", "203.0.113.90", 21000+i
			if udp {
				proto, source, port = "UDP", "198.51.100.7", 50000+i
			}
			at := now.Add(time.Duration(seq) * time.Millisecond)
			line := fmt.Sprintf("DH-PROBE IN=eth0 SRC=%s DST=192.0.2.2 PROTO=%s SPT=2345 DPT=%d", source, proto, port)
			if err := a.Process(context.Background(), journalLine(seq, at, line, map[string]string{"_TRANSPORT": "kernel"}), at); err != nil {
				t.Fatal(err)
			}
		}
	}
	if !a.state.Blocks["203.0.113.90"].After(now) || automaticTestWrites(runner, "203.0.113.90") != 1 {
		t.Fatal("40-port TCP scan did not reach automatic block")
	}
}

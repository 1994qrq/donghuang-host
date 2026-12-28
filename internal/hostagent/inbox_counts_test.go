package hostagent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"reflect"
	"strings"
	"testing"
	"time"
)

func assertInboxCountProjection(t *testing.T, a *Agent, now time.Time, names map[string]string) map[string]int {
	t.Helper()
	full, err := a.inboxContextLocked(context.Background(), now, names)
	if err != nil {
		t.Fatal(err)
	}
	before, _ := json.Marshal(full)
	counts, err := a.inboxCountsContext(context.Background(), now, names)
	if err != nil || !reflect.DeepEqual(counts, inboxCounts(full)) {
		t.Fatalf("counts differ from full projection: %v %v %v", counts, inboxCounts(full), err)
	}
	lean, err := a.inboxProjectionContext(context.Background(), now, names, false)
	if err != nil {
		t.Fatal(err)
	}
	riskByID := map[string]string{}
	for _, g := range full {
		riskByID[g.ID] = g.Risk
	}
	for _, g := range lean {
		if g.ID == "" || g.Risk != riskByID[g.ID] || !reflect.DeepEqual(g, InboxGroup{ID: g.ID, Risk: g.Risk}) {
			t.Fatal("counts path changed group risk or retained presentation", g)
		}
	}
	afterFull, err := a.inboxContextLocked(context.Background(), now, names)
	after, _ := json.Marshal(afterFull)
	if err != nil || string(before) != string(after) {
		t.Fatal("counts path changed complete inbox output")
	}
	return counts
}

func TestInboxCountsProjectionSharesAllClassificationBranches(t *testing.T) {
	now := time.Date(2026, 11, 16, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		name   string
		kind   string
		change func(*Agent)
		want   string
	}{
		{"source", "web_probe", nil, riskAttention},
		{"stopped", "service_stopped", nil, riskDanger},
		{"assistant", "assistant_check", nil, riskAttention},
		{"test", "web_probe", func(a *Agent) { a.state.Alerts[0].Source = "192.0.2.1" }, riskRoutine},
		{"confirmed_test", "web_probe", func(a *Agent) { a.state.Alerts[0].Source = "192.0.2.1"; a.state.Alerts[0].Compromise = "confirmed" }, riskDanger},
		{"speed_medium", "machine_speed", nil, riskAttention},
		{"speed_high", "machine_speed", func(a *Agent) { a.state.Alerts[0].Severity = "high" }, riskDanger},
		{"self", "suspicious_process", func(a *Agent) {
			a.state.Events[0].ProcessChain = sshChain(ProcessEvidence{UID: "1000", Executable: "/bin/example"})
		}, riskRoutine},
		{"confirmed_self", "suspicious_process", func(a *Agent) {
			a.state.Events[0].ProcessChain = sshChain(ProcessEvidence{UID: "1000", Executable: "/bin/example"})
			a.state.Alerts[0].Compromise = "confirmed"
		}, riskDanger},
		{"web_shell_not_self", "web_shell", func(a *Agent) {
			a.state.Events[0].ProcessChain = sshChain(ProcessEvidence{UID: "1000", Executable: "/bin/example"})
		}, riskDanger},
		{"stale_before", "web_probe", func(a *Agent) {
			a.state.Alerts[0].Time = now.Add(-staleAfter + time.Nanosecond)
			a.state.Alerts[0].Evidence = []string{"gone"}
		}, riskAttention},
		{"stale_exact", "web_probe", func(a *Agent) {
			a.state.Alerts[0].Time = now.Add(-staleAfter)
			a.state.Alerts[0].Evidence = []string{"gone"}
		}, riskAttention},
		{"stale_after", "web_probe", func(a *Agent) {
			a.state.Alerts[0].Time = now.Add(-staleAfter - time.Nanosecond)
			a.state.Alerts[0].Evidence = []string{"gone"}
		}, riskStale},
		{"old_retained", "web_probe", func(a *Agent) { a.state.Alerts[0].Time = now.Add(-staleAfter - time.Hour) }, riskAttention},
		{"persistence", "persistence_new", nil, riskAttention},
		{"ssh_keys", "persistence_changed", func(a *Agent) { a.state.Events[0].Path = "/home/example/.ssh/authorized_keys" }, riskDanger},
		{"tunnel", "tunnel_tool", nil, riskAttention},
		{"forward", "ssh_forward", nil, riskAttention},
		{"spray", "ssh_spray", nil, riskAttention},
		{"spray_password_disabled", "ssh_spray", func(a *Agent) {
			a.posture.sshd = "read"
			a.posture.sshdValue = map[string]string{"passwordauthentication": "no"}
		}, riskRoutine},
		{"danger", "temporary_script", nil, riskDanger},
		{"default_local", "unfamiliar_kind", func(a *Agent) { a.state.Alerts[0].Source = "local" }, riskAttention},
		{"closed", "web_probe", func(a *Agent) { a.state.Reviews["one"] = AlertReview{Status: "resolved"} }, ""},
		{"false_positive", "web_probe", func(a *Agent) { a.state.Reviews["one"] = AlertReview{Status: "false_positive"} }, ""},
		{"suppressed", "web_probe", func(a *Agent) { a.state.Reviews["one"] = AlertReview{Status: "suppressed"} }, ""},
		{"maintenance", "maintenance_change", nil, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := &Agent{config: DefaultConfig(), state: State{Reviews: map[string]AlertReview{}, Events: []Event{{ID: "e", Path: "/srv/example", Time: now}}, Alerts: []Alert{{ID: "one", Kind: tc.kind, Source: "240.0.0.142", Severity: "medium", Time: now, Evidence: []string{"e"}}}}}
			if tc.change != nil {
				tc.change(a)
			}
			counts := assertInboxCountProjection(t, a, now, map[string]string{"1000": "operator"})
			want := map[string]int{"groups": 0, "needs_you": 0, "danger": 0}
			if tc.want != "" {
				want["groups"] = 1
			}
			if tc.want == riskDanger || tc.want == riskAttention {
				want["needs_you"] = 1
			}
			if tc.want == riskDanger {
				want["danger"] = 1
			}
			if !reflect.DeepEqual(counts, want) {
				t.Fatal(counts, want)
			}
		})
	}
}

func TestInboxCountsFoldingBlockingAndFirstRisk(t *testing.T) {
	now := time.Date(2026, 11, 16, 12, 0, 0, 0, time.UTC)
	for _, mode := range []string{"observe", "enforce"} {
		for _, n := range []int{3, 4} {
			for _, state := range []string{"loose", "handled", "manual", "exposed"} {
				t.Run(fmt.Sprintf("%s/%d/%s", mode, n, state), func(t *testing.T) {
					a := &Agent{config: DefaultConfig(), state: State{ManualBlocks: map[string]time.Time{}}}
					a.config.Mode = mode
					for i := 0; i < n; i++ {
						source := fmt.Sprintf("10.2.3.%d", i+1)
						al := Alert{ID: fmt.Sprintf("a%d", i), Kind: "web_probe", Source: source, Severity: "medium", Time: now}
						if state == "handled" {
							al.Action = "blocked"
						}
						if state == "manual" {
							a.state.ManualBlocks[source] = time.Time{}
						}
						if state == "exposed" {
							al.RiskEvidence = []RiskEvidence{{}}
						}
						a.state.Alerts = append(a.state.Alerts, al)
					}
					counts := assertInboxCountProjection(t, a, now, map[string]string{})
					wantGroups := n
					if state == "handled" || n == 4 && state != "exposed" {
						wantGroups = 1
					}
					if counts["groups"] != wantGroups {
						t.Fatal(counts)
					}
				})
			}
		}
	}
	for _, severity := range [][]string{{"medium", "high"}, {"high", "medium"}} {
		a := &Agent{}
		for i, s := range severity {
			a.state.Alerts = append(a.state.Alerts, Alert{ID: fmt.Sprint(i), Kind: "machine_speed", Severity: s, Time: now})
		}
		counts := assertInboxCountProjection(t, a, now, map[string]string{})
		wantDanger := 0
		if severity[0] == "high" {
			wantDanger = 1
		}
		if counts["danger"] != wantDanger {
			t.Fatal("first insertion risk changed", counts)
		}
	}
}

func TestInboxCountsDuplicateMissingAndSharedEvidence(t *testing.T) {
	a, now := sharedInboxFixture()
	assertInboxCountProjection(t, a, now, map[string]string{})
	for i := range a.state.Alerts {
		a.state.Alerts[i].Source = "240.0.0.142"
		a.state.Alerts[i].Kind = "suspicious_process"
	}
	// Last duplicate has SSH attribution; retaining it changes the classification.
	counts := assertInboxCountProjection(t, a, now, map[string]string{"1000": "operator"})
	if counts["danger"] != 0 {
		t.Fatal("last duplicate identity was lost", counts)
	}
	for i := range a.state.Alerts {
		a.state.Alerts[i].Evidence = []string{"missing"}
		a.state.Alerts[i].Time = now.Add(-staleAfter - time.Second)
	}
	counts = assertInboxCountProjection(t, a, now, map[string]string{})
	if counts["groups"] != 1 || counts["needs_you"] != 0 {
		t.Fatal("missing stale evidence changed grouping", counts)
	}
}

func TestInboxCountsCancelledNeverReturnsCompleteZeros(t *testing.T) {
	a, _ := sharedInboxFixture()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, agent := range []*Agent{a, {}} {
		counts, err := agent.inboxCountsContext(ctx, time.Now(), map[string]string{})
		if !errors.Is(err, context.Canceled) || counts != nil {
			t.Fatal("cancelled counts looked complete", counts, err)
		}
	}
}

func BenchmarkInboxCountsSharedEvidence(b *testing.B) {
	a, now := sharedInboxFixture()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		counts, err := a.inboxCountsContext(context.Background(), now, map[string]string{})
		if err != nil || counts["groups"] != 1 {
			b.Fatal(counts, err)
		}
	}
}

func TestInboxCountsSharedEvidenceAllocatesLessThanFull(t *testing.T) {
	const modeEnv = "DONGHUANG_INBOX_ALLOCATION_MODE"
	type measurement struct {
		Mode   string `json:"mode"`
		Bytes  int64  `json:"bytes"`
		Allocs int64  `json:"allocs"`
	}
	if mode := os.Getenv(modeEnv); mode == "full" || mode == "counts" {
		a, now := sharedInboxFixture()
		names := map[string]string{}
		result := testing.Benchmark(func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				var err error
				if mode == "full" {
					_, err = a.inboxContextLocked(context.Background(), now, names)
				} else {
					_, err = a.inboxCountsContext(context.Background(), now, names)
				}
				if err != nil {
					b.Fatal(err)
				}
			}
		})
		encoded, err := json.Marshal(measurement{mode, result.AllocedBytesPerOp(), result.AllocsPerOp()})
		if err != nil {
			t.Fatal(err)
		}
		fmt.Printf("INBOX_ALLOCATION %s\n", encoded)
		return
	}
	// Benchmark MemStats counters are process-wide. Isolate both paths from
	// unrelated agent goroutines and from each other's pools, using this same
	// test executable (including its race instrumentation when enabled).
	measure := func(mode string) measurement {
		t.Helper()
		binary, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, binary, "-test.run=^TestInboxCountsSharedEvidenceAllocatesLessThanFull$", "-test.count=1", "-test.v", "-test.timeout=110s")
		cmd.Env = append(os.Environ(), modeEnv+"="+mode)
		output, err := cmd.CombinedOutput()
		if err != nil || !strings.Contains(string(output), "--- PASS: TestInboxCountsSharedEvidenceAllocatesLessThanFull (") {
			t.Fatalf("isolated %s measurement did not execute and pass: %v\n%s", mode, err, output)
		}
		for _, line := range strings.Split(string(output), "\n") {
			if raw, found := strings.CutPrefix(line, "INBOX_ALLOCATION "); found {
				var result measurement
				if json.Unmarshal([]byte(raw), &result) != nil || result.Mode != mode || result.Bytes <= 0 || result.Allocs <= 0 {
					t.Fatalf("invalid isolated measurement: %s", raw)
				}
				return result
			}
		}
		t.Fatalf("isolated %s measurement returned no allocation result", mode)
		return measurement{}
	}
	full, counts := measure("full"), measure("counts")
	t.Logf("isolated synthetic 10000+1 events/300 alerts: full %d B/op %d allocs/op; counts %d B/op %d allocs/op", full.Bytes, full.Allocs, counts.Bytes, counts.Allocs)
	if counts.Bytes >= full.Bytes || counts.Allocs >= full.Allocs {
		t.Fatal("counts path did not remove presentation allocation")
	}
}

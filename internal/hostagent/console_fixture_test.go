package hostagent

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"donghuang/hostweb"
	"donghuang/internal/workload"
)

// Test-only HTTP process for browser checks. The production handlers, config
// writer and detector are real; the kernel executor is explicitly simulated.
// This test is never built into the shipped host binary.
func TestHostConsoleFixture(t *testing.T) {
	descriptor := os.Getenv("DONGHUANG_CONSOLE_FIXTURE")
	if descriptor == "" {
		t.Skip("browser fixture not requested")
	}
	dir := filepath.Dir(descriptor)
	c := DefaultConfig()
	if os.Getenv("DONGHUANG_CONSOLE_VOLUME") == "10000" {
		c.ManagementAllowlist = []string{"192.0.2.99/32"}
	}
	path := filepath.Join(dir, "host.json")
	if err := SaveConfig(path, c); err != nil {
		t.Fatal(err)
	}
	a, err := NewWithConfig(c, filepath.Join(dir, "state"), false, path)
	if err != nil {
		t.Fatal(err)
	}
	runner := &transactionRunner{}
	if err = a.InitNetwork(context.Background(), runner); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(dir, "host-root")
	for _, sub := range []string{"proc", "etc/cron.d"} {
		if err = os.MkdirAll(filepath.Join(root, sub), 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err = a.ScanBehavior(root, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(root, "etc/cron.d/example"), []byte("# synthetic fixture\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = a.ScanBehavior(root, time.Now().Add(time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	a.CollectorState("connected", "浏览器测试夹具：系统日志及网络执行器为替身，未连接真实 Linux")
	if os.Getenv("DONGHUANG_CONSOLE_RESOURCE") == "1" {
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		go func() {
			ticker := time.NewTicker(500 * time.Millisecond)
			defer ticker.Stop()
			for {
				mode, _ := os.ReadFile(filepath.Join(dir, "resource-mode"))
				sample := workload.Sample{At: time.Now(), Known: true, CPUs: 8, HostTotal: 8 << 30, HostAvailable: 4 << 30, MemoryLimit: 2 << 30, Headroom: 1 << 30}
				switch string(mode) {
				case "limited":
					sample.MemoryLimit = 256 * workload.MiB
					sample.Headroom = 100 * workload.MiB
				case "paused":
					sample.HostAvailable = 32 * workload.MiB
				case "unknown":
					sample.Known = false
				}
				a.budget.Update(sample)
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
				}
			}
		}()
		go func() {
			job, end := a.budget.Task(ctx, "隔离夹具扫描")
			defer end()
			for ctx.Err() == nil {
				if workload.Checkpoint(job, "无害资源调度验证") != nil {
					return
				}
				time.Sleep(100 * time.Millisecond)
			}
		}()
	}
	if repairRoot := os.Getenv("DONGHUANG_CONSOLE_REPAIR_ROOT"); repairRoot != "" {
		a.sensorRoot = repairRoot
	}
	if os.Getenv("DONGHUANG_CONSOLE_REFRESH") == "continuous" {
		stop := make(chan struct{})
		t.Cleanup(func() { close(stop) })
		go func() {
			ticker := time.NewTicker(300 * time.Millisecond)
			defer ticker.Stop()
			for {
				select {
				case <-stop:
					return
				case <-ticker.C:
					a.mu.Lock()
					a.status.Records++
					a.mu.Unlock()
				}
			}
		}()
	}
	if os.Getenv("DONGHUANG_CONSOLE_VOLUME") == "10000" {
		now := time.Now().UTC()
		for i := 0; i < 10000; i++ {
			a.state.Events = append(a.state.Events, Event{ID: fmt.Sprintf("fixture-%d", i), Time: now.Add(-time.Duration(10000-i) * time.Second), Kind: "network_probe", Source: "198.51.100.20", Port: uint16(1000 + i%16), Protocol: "TCP", Summary: "隔离浏览器夹具：网络探测"})
		}
		a.state.Events = a.state.Events[len(a.state.Events)-10000:]
		evidence := []string{}
		for i := 9984; i < 10000; i++ {
			evidence = append(evidence, fmt.Sprintf("fixture-%d", i))
		}
		a.state.Alerts = append(a.state.Alerts, Alert{ID: "fixture-scan", Time: now, Kind: "port_scan", Source: "198.51.100.20", Severity: "medium", Summary: "隔离浏览器夹具：120 秒内多端口探测", Evidence: evidence, Action: "observe", ActionDetail: "替身执行器，仅验证 UI 和 API"})
		if err = a.commitEvidence(a.state, now); err != nil {
			t.Fatal(err)
		}
	}
	if os.Getenv("DONGHUANG_CONSOLE_TRUSTED_LOOP") == "1" {
		seedTrustedConsole(t, a)
	}
	if os.Getenv("DONGHUANG_CONSOLE_AUTONOMY") == "1" {
		seedAutonomyConsole(t, a)
	}
	seedNativeConsoleReplay(t, a)
	if os.Getenv("DONGHUANG_CONSOLE_GUIDED") == "1" {
		seedGuidedConsole(t, a, root)
	}
	if os.Getenv("DONGHUANG_CONSOLE_HOST_ALL_IN") == "1" {
		seedHostAllInConsole(t, a)
	}
	if os.Getenv("DONGHUANG_CONSOLE_CLOSE_UNKNOWN") == "1" {
		seedUnknownClosureConsole(t, a)
	}
	if os.Getenv("DONGHUANG_CONSOLE_WORK_REVIEW") == "1" {
		fixture := manualReviewAgent(t)
		a.inventory, a.vulnState = fixture.inventory, fixture.vulnState
		a.inventoryState = "ready"
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if os.Getenv("DONGHUANG_CONSOLE_LIFECYCLE") == "1" {
		now := time.Now().UTC()
		a.config.ManagementAllowlist = []string{"192.0.2.99/32"}
		a.state.Alerts = append(a.state.Alerts, Alert{ID: "lifecycle-one", Kind: "port_scan", Source: "198.51.100.20", Severity: "high", Time: now, Summary: "隔离夹具：同源端口扫描"}, Alert{ID: "lifecycle-two", Kind: "web_probe", Source: "198.51.100.20", Severity: "high", Time: now, Summary: "隔离夹具：同源网站探测"})
		s := ChatSuggestion{ID: "lifecycle-block", Title: "封禁测试来源", Detail: "浏览器夹具，无真实攻击；核验处置与恢复闭环", Status: "open", Action: &ChatAction{Kind: "block", Source: "198.51.100.20", Target: "198.51.100.20"}}
		for _, id := range []string{"lifecycle-chat", "lifecycle-related"} {
			a.chats = append(a.chats, Conversation{ID: id, Title: "处置生命周期测试", Created: now, Updated: now, Subject: ChatRef{Kind: "alert", ID: "lifecycle-one"}, Refs: []ChatRef{{Kind: "alert", ID: "lifecycle-one", Label: "测试记录"}}, Messages: []ChatMessage{{ID: id + "-message", Role: "assistant", Time: now, Text: "请核对来源后预览执行。", Suggestions: []ChatSuggestion{s}}}})
		}
		plan := RepairPlan{Title: "隔离夹具：已有修复作业", Workspace: "/srv/fixture", Commands: []RepairCommand{{Argv: []string{"/usr/bin/true"}}}, Verify: []RepairCommand{{Argv: []string{"/usr/bin/true"}}}, RollbackBoundary: "test fixture only"}
		a.chats = append(a.chats, Conversation{ID: "lifecycle-repair", Title: "修复回执夹具", Created: now, Updated: now, Subject: ChatRef{Kind: "host", ID: "host"}, Messages: []ChatMessage{{ID: "repair-message", Time: now, Role: "assistant", Text: "静态修复回执夹具，未执行命令。", Suggestions: []ChatSuggestion{{ID: "repair-suggestion", Title: plan.Title, Repair: &plan, Status: "open"}}}}})
		jobPlan := plan
		jobPlan.ConversationID, jobPlan.SuggestionID = "lifecycle-repair", "repair-suggestion"
		b, _ := json.Marshal(jobPlan)
		jobID := "00112233445566778899aabbccddeeff"
		a.sensorRoot = root
		if err := a.writeRepair(repairRequest{ID: jobID, Operation: "execute", Created: now.Add(time.Millisecond), PlanJSON: string(b)}); err != nil {
			t.Fatal(err)
		}
		jobDir := filepath.Join(a.repairStatusDir(), "jobs", jobID)
		if err := os.MkdirAll(jobDir, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(jobDir, "receipt.json"), []byte(`{"state":"succeeded","verified":true,"backup_verified":true,"backup_id":"00112233445566778899aabbccddeeff","fixture":true}`), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	publishTestReadModels(t, a)
	a.StartReadModels(context.Background())
	random := make([]byte, 32)
	if _, err = rand.Read(random); err != nil {
		t.Fatal(err)
	}
	token := hex.EncodeToString(random)
	var handler http.Handler = hostHandler(a, token, listener.Addr().String(), hostweb.Assets, runner)
	if os.Getenv("DONGHUANG_CONSOLE_HOST_ALL_IN") == "1" {
		handler = hostAllInFixtureHandler(a, token, handler)
	}
	if os.Getenv("DONGHUANG_CONSOLE_GUIDED") == "1" {
		production := handler
		handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/fixture/slow-summary" {
				production.ServeHTTP(w, r)
				return
			}
			if r.Method != "GET" || r.Header.Get("Authorization") != "Bearer "+token {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			select {
			case <-r.Context().Done():
				return
			case <-time.After(20 * time.Second):
			}
			request := r.Clone(r.Context())
			url := *r.URL
			url.Path = "/api/v1/summary"
			request.URL = &url
			production.ServeHTTP(w, request)
		})
	}
	if os.Getenv("DONGHUANG_CONSOLE_TRUSTED_LOOP") == "1" {
		production := handler
		handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/fixture/new-observation" {
				production.ServeHTTP(w, r)
				return
			}
			if r.Method != "POST" || r.Header.Get("Authorization") != "Bearer "+token {
				w.WriteHeader(403)
				return
			}
			a.assessMu.Lock()
			a.assess.Last.Findings[0].Checks[0].ResultHash = sensorID("changed-fixture-evidence", time.Now().UTC().Format(time.RFC3339Nano))
			a.publishAssessmentLocked()
			a.assessMu.Unlock()
			a.mu.Lock()
			a.assetRevision++
			a.status.Records++
			a.mu.Unlock()
			writeAPI(w, map[string]bool{"simulated": true})
		})
	}
	if os.Getenv("DONGHUANG_CONSOLE_SOURCE_STATE") == "1" {
		production := handler
		// Isolated test-only ingress: simulates an automatic rule racing a UI
		// confirmation. This file is never part of the installed binary.
		handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/fixture/automatic" {
				production.ServeHTTP(w, r)
				return
			}
			if r.Method != "POST" || r.Header.Get("Authorization") != "Bearer "+token {
				w.WriteHeader(403)
				return
			}
			a.processMu.Lock()
			defer a.processMu.Unlock()
			a.mu.Lock()
			a.state.Blocks["198.51.100.20"] = time.Now().Add(5 * time.Minute)
			a.mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			writeAPI(w, map[string]bool{"simulated": true})
		})
	}
	if os.Getenv("DONGHUANG_CONSOLE_CLOSE_UNKNOWN") == "1" {
		handler = unknownClosureFixtureHandler(a, token, handler)
	}
	server := &http.Server{Handler: handler, ReadHeaderTimeout: time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 10 * time.Second}
	b, _ := json.Marshal(map[string]any{"address": listener.Addr().String(), "token": token, "pid": os.Getpid(), "config_path": path})
	if err = os.WriteFile(descriptor, b, 0600); err != nil {
		t.Fatal(err)
	}
	if err = server.Serve(listener); err != nil && err != http.ErrServerClosed {
		t.Fatal(err)
	}
}

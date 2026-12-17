package hostagent

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"donghuang/internal/intelligence"
)

// Opt-in real-provider acceptance. The root helper and harmless application
// are separate native processes. This test supplies authorization, not a plan,
// finding, tool output or model response.
func TestNativeAutonomyRealModel(t *testing.T) {
	file := os.Getenv("DONGHUANG_NATIVE_AUTONOMY")
	if file == "" || runtime.GOOS != "linux" {
		t.Skip("isolated native acceptance not requested")
	}
	var input struct{ Endpoint, Model, Key, Data, RepairState, Output string }
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(b, &input); err != nil {
		t.Fatal("invalid private acceptance config")
	}
	if !strings.HasPrefix(input.Endpoint, "http://127.0.0.1:") {
		t.Fatal("acceptance must use the local authenticated tunnel")
	}
	t.Setenv("DONGHUANG_NATIVE_MODEL_KEY", input.Key)
	c := DefaultConfig()
	c.AI.AllowEvidenceExport = true
	c.AI.LLM = intelligence.Provider{Enabled: true, Endpoint: input.Endpoint, Model: input.Model, KeyEnv: "DONGHUANG_NATIVE_MODEL_KEY", TimeoutMS: 120000, PerMinute: 12}
	a, err := New(c, input.Data, false)
	if err != nil {
		t.Fatal(err)
	}
	a.sensorRoot = "/"
	a.repairControlRoot = input.RepairState
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Minute)
	defer cancel()
	go a.MonitorResources(ctx, "/")
	p := a.autonomyPolicyView()
	if !p.Available {
		t.Fatal(p.Error)
	}
	body, _ := json.Marshal(map[string]any{"enabled": true, "confirmed": true, "policy_sha256": p.SHA, "scopes": []string{p.Policy.Scopes[0].ID}, "interval_seconds": 3600, "revision": ""})
	w := httptest.NewRecorder()
	a.serveAutonomy(w, httptest.NewRequest("POST", "/api/v1/autonomy", strings.NewReader(string(body))), "autonomy")
	if w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	defer func() {
		a.autonomyMu.Lock()
		defer a.autonomyMu.Unlock()
		control, e := a.autonomyControl()
		if e == nil {
			control.Enabled = false
			control.Revision = randomOr(time.Now().String())
			raw, _ := json.Marshal(control)
			_ = writeConfigBytes(a.autonomyFile("control"), raw)
		}
	}()
	go a.MonitorAutonomy(ctx)
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			t.Fatal("autonomous acceptance exceeded time budget")
		case <-tick.C:
		}
		a.autonomyMu.Lock()
		cases := append([]autonomyCase{}, a.autonomy.Cases...)
		status := a.autonomy.Status
		a.autonomyMu.Unlock()
		if len(cases) == 0 {
			continue
		}
		x := cases[len(cases)-1]
		if x.State == "investigating" || x.State == "submitting" || x.State == "submitted" {
			continue
		}
		a.chatMu.Lock()
		i := a.chatIndexLocked(x.ConversationID)
		var conversation Conversation
		if i >= 0 {
			conversation = revealed(a.chats[i])
		}
		a.chatMu.Unlock()
		var receipt map[string]any
		if x.JobID != "" {
			_, receipt, _ = a.readRepair(x.JobID)
		}
		report := map[string]any{"case": x, "status": status, "conversation": conversation, "receipt": receipt, "model": input.Model, "real_provider": true, "native_helper": true, "manual_plan_injected": false}
		raw, _ := json.MarshalIndent(report, "", "  ")
		if err := os.WriteFile(filepath.Clean(input.Output), raw, 0600); err != nil {
			t.Fatal(err)
		}
		if x.State != "succeeded" || !x.Verified {
			t.Fatalf("autonomous result %s: %s (private evidence saved)", x.State, x.Detail)
		}
		t.Logf("real model autonomous operation %s passed native verification", x.JobID)
		return
	}
}

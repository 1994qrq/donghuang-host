package intelligence

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

// Explicit opt-in: exercise only the named gateway/profile combinations with
// the product probe. Log structured outcomes; never log model replies or keys.
func TestNativeReasoningProbe(t *testing.T) {
	base, cases := os.Getenv("DONGHUANG_NATIVE_PROTOCOL_BASE"), os.Getenv("DONGHUANG_NATIVE_REASONING_CASES")
	if base == "" || cases == "" {
		t.Skip("no real reasoning probes requested")
	}
	var selected []struct {
		Protocol, Model, Effort string
		Adaptive                bool
	}
	if json.Unmarshal([]byte(cases), &selected) != nil || len(selected) == 0 || len(selected) > 3 {
		t.Fatal("expected 1–3 model selections")
	}
	for _, tc := range selected {
		t.Run(tc.Protocol, func(t *testing.T) {
			p := Provider{Protocol: tc.Protocol, Endpoint: base, Model: tc.Model, Secret: os.Getenv("DONGHUANG_NATIVE_PROTOCOL_KEY"), TimeoutMS: 90000, Reasoning: ReasoningSettings{tc.Effort, tc.Adaptive}}
			extra := 1
			p.Retry = &RetryBudget{Reserve: func() bool {
				if extra == 0 {
					return false
				}
				extra--
				return true
			}}
			client := NewHTTPClient()
			defer client.CloseIdleConnections()
			catalog, err := ListModelCatalog(context.Background(), client, p)
			if err != nil {
				t.Logf("catalog unavailable: %v", err)
			}
			cap := catalog.Reasoning[tc.Model]
			result := ProbeReasoning(context.Background(), client, p)
			b, _ := json.Marshal(map[string]any{"model": p.Model, "protocol": p.Protocol, "settings": p.Reasoning, "catalog_levels": cap.Levels, "probe": result})
			t.Log(string(b))
			if result.State != "accepted" {
				t.Error("selected setting did not complete")
			}
		})
	}
}

// Opt-in only: real configured gateway, harmless input, no host evidence. The
// credential is inherited in memory and is never written to the evidence file.
func TestNativeModelProtocols(t *testing.T) {
	key, base := os.Getenv("DONGHUANG_NATIVE_PROTOCOL_KEY"), os.Getenv("DONGHUANG_NATIVE_PROTOCOL_BASE")
	if key == "" || base == "" {
		t.Skip("explicit real-gateway credentials not supplied")
	}
	var models map[string]string
	if err := json.Unmarshal([]byte(os.Getenv("DONGHUANG_NATIVE_PROTOCOL_MODELS")), &models); err != nil {
		t.Fatal("invalid model selection")
	}
	results := []map[string]any{}
	for _, protocol := range []string{ProtocolChat, ProtocolAnthropic, ProtocolResponses} {
		model := models[protocol]
		if model == "" {
			continue
		}
		t.Run(protocol, func(t *testing.T) {
			meter, budget := NewMeter(), &Budget{}
			p := Provider{Protocol: protocol, Endpoint: base, Model: model, Secret: key, TimeoutMS: 120000, PerMinute: 12, Profile: "real-connectivity", Meter: meter, Budget: budget}
			budget.Reserve(p.BudgetName(), p.PerMinute)
			var out struct {
				Reply string `json:"reply"`
			}
			started := time.Now()
			err := ChatJSON(context.Background(), NewHTTPClient(), p, `Connectivity check. Return exactly {"reply":"ready"}.`, map[string]string{"check": "connectivity-only"}, &out, 2048)
			_, calls, _ := meter.Snapshot()
			row := map[string]any{"protocol": protocol, "model": model, "ok": err == nil && out.Reply == "ready", "latency_ms": time.Since(started).Milliseconds(), "failure_kind": FailureKind(err)}
			if len(calls) > 0 {
				row["attempts"] = calls[0].Attempts
				row["tokens_in"] = calls[0].TokensIn
				row["tokens_out"] = calls[0].TokensOut
				row["usage_reported"] = calls[0].UsageReported
			}
			if err != nil {
				row["error"] = errorText(err)
			}
			results = append(results, row)
			if row["ok"] != true {
				t.Errorf("real gateway %s failed: %v", protocol, err)
			}
		})
	}
	if destination := os.Getenv("DONGHUANG_NATIVE_PROTOCOL_EVIDENCE"); destination != "" {
		if err := os.MkdirAll(filepath.Dir(destination), 0700); err != nil {
			t.Fatal(err)
		}
		b, _ := json.MarshalIndent(map[string]any{"at": time.Now().UTC(), "execution_host": runtime.GOOS, "real_gateway": true, "host_evidence_sent": false, "endpoint": base, "results": results, "scope": "Real calls through the supplied compatibility gateway; not independent certification of every vendor endpoint."}, "", "  ")
		if err := os.WriteFile(destination, append(b, '\n'), 0600); err != nil {
			t.Fatal(err)
		}
	}
}

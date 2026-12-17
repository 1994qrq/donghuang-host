package hostagent

import (
	"context"
	"donghuang/internal/intelligence"
	"donghuang/internal/inventory"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestProfileProviderFailureDoesNotConsumeEverySharedSlot(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(403) }))
	defer server.Close()
	a, _ := newConfiguredAgent(t)
	t.Setenv("DONGHUANG_PROFILE_FAILURE_TEST", "fixture")
	a.config.AI.AllowEvidenceExport = true
	a.config.AI.LLM = intelligence.Provider{Enabled: true, Endpoint: server.URL, Model: "fixture", KeyEnv: "DONGHUANG_PROFILE_FAILURE_TEST", TimeoutMS: 1000, PerMinute: 6}
	for i := 0; i < 17; i++ {
		a.inventory.Assets = append(a.inventory.Assets, inventory.Asset{ID: fmt.Sprint(i)})
	}
	a.profileInventory(context.Background(), server.Client(), a.inventory)
	if a.aiStatus.Calls != 1 || a.aiStatus.Errors != 1 || !strings.Contains(a.aiStatus.Detail, "provider status 403") {
		t.Fatal("failure hidden by repeated budget consumption", a.aiStatus)
	}
	for i := 0; i < 5; i++ {
		if !a.providerBudget.Reserve("llm", 6) {
			t.Fatal("unrelated model work was starved")
		}
	}
}

func TestProfileCacheBoundToConfigurationAndAge(t *testing.T) {
	a, path := newConfiguredAgent(t)
	c, _ := a.ConfigSnapshot()
	hash := aiDigest(c.AI)
	snapshot := inventory.Snapshot{ProfileConfigHash: hash, Assets: []inventory.Asset{{ID: "fresh", Profile: inventory.Profile{Status: "ready", Time: time.Now()}}, {ID: "old", Profile: inventory.Profile{Status: "ready", Time: time.Now().Add(-25 * time.Hour)}}}}
	if err := a.saveInventory(snapshot); err != nil {
		t.Fatal(err)
	}
	b, err := NewWithConfig(c, filepath.Dir(a.path), false, path)
	if err != nil {
		t.Fatal(err)
	}
	if b.aiProfileConfig != hash || b.inventory.Assets[0].Profile.Status != "ready" || b.inventory.Assets[1].Profile.Status != "stale" {
		t.Fatal("cache configuration or age not checked")
	}
	c.AI.LLM.Model = "different-model"
	b, err = NewWithConfig(c, filepath.Dir(a.path), false, path)
	if err != nil {
		t.Fatal(err)
	}
	if b.inventory.Assets[0].Profile.Status != "stale" || b.aiProfileConfig != "" {
		t.Fatal("model configuration change reused cached inference")
	}
}
func TestPendingActionRestartIsUncertain(t *testing.T) {
	a, path := newConfiguredAgent(t)
	a.state.Actions = []ActionReceipt{{ID: "pending", Status: "pending"}}
	if err := a.persist(a.state); err != nil {
		t.Fatal(err)
	}
	b, err := NewWithConfig(a.config, filepath.Dir(a.path), false, path)
	if err != nil || b.state.Actions[0].Status != "uncertain" {
		t.Fatal("interrupted operation not flagged", err)
	}
}

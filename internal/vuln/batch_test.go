package vuln

import (
	"context"
	"donghuang/internal/intelligence"
	"donghuang/internal/inventory"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestAdvisoryBatchReservesPriorityAndBounds(t *testing.T) {
	ads := []Advisory{}
	for i := 0; i < 20; i++ {
		ads = append(ads, Advisory{ID: fmt.Sprint(i), Component: "bulk", Ecosystem: "ubuntu"})
	}
	ads = append(ads, Advisory{ID: "kev", Component: "ssh", KEV: true}, Advisory{ID: "exposed", Component: "nodejs", AssetIDs: []string{"a"}}, Advisory{ID: "core", Component: "nginx"})
	batches := advisoryBatches(ads, inventory.Snapshot{Assets: []inventory.Asset{{ID: "a", Protocol: "tcp", BindScope: "all_interfaces"}}})
	if batches[0][0].ID != "kev" || batches[1][0].ID != "exposed" || batches[2][0].ID != "core" {
		t.Fatal("reserved scheduling lost", batches)
	}
	seen := map[string]bool{}
	for _, batch := range batches {
		if len(batch) > 4 {
			t.Fatal("unbounded")
		}
		for _, ad := range batch {
			if seen[ad.ID] || ad.Component != batch[0].Component {
				t.Fatal("duplicate/mixed batch")
			}
			seen[ad.ID] = true
		}
	}
	if len(seen) != len(ads) {
		t.Fatal("lost queue members")
	}
}
func TestAIQueueEstimateUsesActualRetryCadence(t *testing.T) {
	if got := estimateAIMinutes(30, 360, 6, 90*time.Second); got != 35 {
		t.Fatal("normal feed interval leaked into queue ETA", got)
	}
	if got := estimateAIMinutes(10, 360, 2, 10*time.Second); got != 30 {
		t.Fatal("configured provider rate ignored", got)
	}
}
func TestBatchVerifiesEachCitationAndRechecksCache(t *testing.T) {
	ads := []Advisory{}
	verdicts := []aiVerdict{}
	for i := 0; i < 2; i++ {
		id := fmt.Sprint(i)
		u := "https://example.org/" + id
		ads = append(ads, Advisory{ID: id, Component: "nginx", EvidenceIDs: []string{"e" + id}, References: []Reference{{URL: u, Retrieved: time.Now(), SHA256: "fixture", Excerpt: "versions before 1.0"}}})
		verdicts = append(verdicts, aiVerdict{ID: id, Status: "affected", Summary: "fixture explanation", EvidenceIDs: []string{"e" + id}, URLs: []string{u}})
	}
	var calls atomic.Int32
	var poisoned atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		v := append([]aiVerdict{}, verdicts...)
		if poisoned.Load() {
			v[1].URLs = v[0].URLs
		}
		content, _ := json.Marshal(map[string]any{"items": v})
		json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{"message": map[string]string{"content": string(content)}}}})
	}))
	defer server.Close()
	t.Setenv("DONGHUANG_TEST_BATCH_KEY", "fixture-only")
	p := intelligence.Provider{Enabled: true, Endpoint: server.URL + "/v1", Model: "fixture", KeyEnv: "DONGHUANG_TEST_BATCH_KEY", TimeoutMS: 2000, PerMinute: 6}
	e := &Engine{Dir: t.TempDir()}
	budget := &intelligence.Budget{}
	out, called, errs := e.analyseBatch(context.Background(), ads, p, budget, true)
	if !called || errs[0] != nil || errs[1] != nil || out[0].Status == "affected" {
		t.Fatal(out, errs)
	}
	_, called, errs = e.analyseBatch(context.Background(), ads, p, budget, false)
	if called || errs[0] != nil || calls.Load() != 1 {
		t.Fatal("cache charged budget", errs)
	}
	poisoned.Store(true)
	e.Dir = t.TempDir()
	out, called, errs = e.analyseBatch(context.Background(), ads, p, budget, true)
	if !called || errs[0] != nil || errs[1] == nil || out[0].Model != p.Model || out[1].Model != "" {
		t.Fatal("invalid citation was accepted or poisoned a valid sibling", out, errs)
	}
	_, called, _ = e.analyseBatch(context.Background(), ads, p, budget, true)
	if called {
		t.Fatal("backoff ignored")
	}
}

func TestBatchRejectsInvalidItemsWithoutDiscardingValidSiblings(t *testing.T) {
	for _, name := range []string{"foreign_quote", "missing_condition_quote", "unknown_field", "wrong_field_type", "duplicate_id", "foreign_id", "missing_item", "wrong_envelope", "reordered"} {
		t.Run(name, func(t *testing.T) {
			ads := []Advisory{}
			items := []map[string]any{}
			for _, id := range []string{"first", "second"} {
				u := "https://example.org/" + id
				ads = append(ads, Advisory{ID: id, Component: "nginx", EvidenceIDs: []string{"e-" + id}, References: []Reference{{URL: u, Retrieved: time.Now(), SHA256: "fixture", Excerpt: "versions before 1.0"}}})
				items = append(items, map[string]any{"advisory_id": id, "status": "unknown", "summary": "fixture explanation", "evidence_ids": []string{"e-" + id}, "source_urls": []string{u}})
			}
			globalFailure := false
			switch name {
			case "foreign_quote":
				items[1]["version_range"], items[1]["version_quote"] = "before 2.0", "versions before 2.0"
			case "missing_condition_quote":
				items[1]["conditions"] = []map[string]any{{"description": "unverified configuration", "status": "unknown", "source_quote": ""}}
			case "unknown_field":
				items[1]["execute"] = "untrusted extra field"
			case "wrong_field_type":
				items[1]["summary"] = []string{"not a string"}
			case "duplicate_id":
				items[1]["advisory_id"] = "first"
				globalFailure = true
			case "foreign_id":
				items[1]["advisory_id"] = "foreign"
				globalFailure = true
			case "missing_item":
				items = items[:1]
				globalFailure = true
			case "wrong_envelope":
				globalFailure = true
			case "reordered":
				items[0], items[1] = items[1], items[0]
			}
			var response any = map[string]any{"items": items}
			if name == "wrong_envelope" {
				response = items[0]
			}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				content, _ := json.Marshal(response)
				json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{"message": map[string]string{"content": string(content)}}}})
			}))
			defer server.Close()
			p := intelligence.Provider{Enabled: true, Endpoint: server.URL, Model: "fixture", KeyEnv: "DONGHUANG_TEST_BATCH_KEY", TimeoutMS: 2000, PerMinute: 6}
			e := &Engine{Dir: t.TempDir()}
			out, called, errs := e.analyseBatch(context.Background(), ads, p, &intelligence.Budget{}, true)
			if !called || (errs[0] != nil) != globalFailure {
				t.Fatal("valid sibling lost or envelope identity not enforced", errs)
			}
			if (errs[1] == nil) != (name == "reordered") {
				t.Fatal("invalid verdict accepted or valid reordered verdict lost", errs)
			}
			for i, err := range errs {
				if err != nil && out[i].Model != "" {
					t.Fatal("invalid result was applied")
				}
				if err == nil && (out[i].Model != p.Model || out[i].Status == "affected") {
					t.Fatal("valid explanation missing or model granted affected status")
				}
			}
		})
	}
}
func TestVerdictCacheTracksPrimaryAndStandbyReasoning(t *testing.T) {
	e := &Engine{Dir: t.TempDir()}
	p := intelligence.Provider{Model: "main", Endpoint: "https://provider.invalid", Fallback: &intelligence.Provider{Model: "standby"}}
	a := Advisory{ID: "fixture"}
	baseline := e.verdictCachePath(a, p)
	p.Fallback.Reasoning.Effort = "low"
	withStandby := e.verdictCachePath(a, p)
	p.Reasoning.Effort = "high"
	withPrimary := e.verdictCachePath(a, p)
	if baseline == withStandby || withStandby == withPrimary {
		t.Fatal("different effort reused a verdict")
	}
	p.Reasoning, p.Fallback.Reasoning = intelligence.ReasoningSettings{}, intelligence.ReasoningSettings{}
	if e.verdictCachePath(a, p) != baseline {
		t.Fatal("default profile lost its cache")
	}
}

package vuln

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"time"

	"donghuang/internal/intelligence"
	"donghuang/internal/inventory"
)

type batchCache struct {
	Time    time.Time `json:"time"`
	Finding Finding   `json:"finding"`
	Verdict aiVerdict `json:"verdict"`
}

// Keep existing default caches valid. A non-default setting on any model
// that could have answered is part of the identity of the verdict/retry.
type reasoningMember struct {
	Position                  int
	Model, Endpoint, Protocol string
	Settings                  intelligence.ReasoningSettings
}

func reasoningRoute(p intelligence.Provider) (route []reasoningMember) {
	for n, at := 0, &p; at != nil && n < 8; n, at = n+1, at.Fallback {
		if at.Reasoning != (intelligence.ReasoningSettings{}) {
			route = append(route, reasoningMember{n, at.Model, at.Endpoint, at.Protocol, at.Reasoning})
		}
	}
	return route
}

func estimateAIMinutes(batches, interval, perMinute int, elapsed time.Duration) int {
	if batches <= 0 {
		return 0
	}
	return QueueEstimateMinutes(batches, min(interval, 5), perMinute, elapsed)
}

func QueueEstimateMinutes(batches, cadence, perMinute int, elapsed time.Duration) int {
	slots := max(1, min(6, perMinute))
	scanMinutes := max(1, int((elapsed+time.Minute-1)/time.Minute))
	return ((batches + slots - 1) / slots) * (cadence + scanMinutes)
}

func (e *Engine) verdictCachePath(a Advisory, p intelligence.Provider) string {
	a.References = append([]Reference{}, a.References...)
	for i := range a.References {
		a.References[i].Retrieved = time.Time{}
		a.References[i].SHA256 = hash([]byte(a.References[i].Excerpt))
	}
	b, _ := json.Marshal(struct {
		Advisory                Advisory
		Model, Endpoint, Policy string
		Reasoning               []reasoningMember `json:",omitempty"`
	}{a, p.Model, p.Endpoint, fmt.Sprintf("deterministic-window-batch-v4\nmax_tokens=%d\n%s", intelligence.MaxJSONOutputTokens, advisoryBatchPrompt), reasoningRoute(p)})
	return filepath.Join(e.Dir, "ai-"+hash(b)+".json")
}

// Batch only the same component/ecosystem, with independent validation against
// each original advisory. Neither a neighbouring CVE nor model output grants status.
func (e *Engine) analyseBatch(ctx context.Context, ads []Advisory, p intelligence.Provider, budget *intelligence.Budget, allowCall bool) ([]Finding, bool, []error) {
	return e.analyseBatchWithAge(ctx, ads, p, budget, allowCall, 48*time.Hour)
}

func (e *Engine) analyseBatchWithAge(ctx context.Context, ads []Advisory, p intelligence.Provider, budget *intelligence.Budget, allowCall bool, ttl time.Duration) ([]Finding, bool, []error) {
	out := make([]Finding, len(ads))
	errs := make([]error, len(ads))
	pending := []Advisory{}
	indices := []int{}
	for i, a := range ads {
		cache := e.verdictCachePath(a, p)
		var saved batchCache
		if b, err := os.ReadFile(cache); err == nil && len(b) < 128<<10 && json.Unmarshal(b, &saved) == nil && time.Since(saved.Time) >= 0 && time.Since(saved.Time) < ttl && validateVerdict(saved.Verdict, a) == nil {
			out[i] = applyVerdict(a, saved.Verdict, saved.Finding.Model)
			continue
		}
		errs[i] = errors.New("等待共享模型预算或下一轮扫描")
		var retry struct {
			After time.Time `json:"after"`
		}
		if b, err := os.ReadFile(cache + ".batch-retry"); err == nil && len(b) < 4096 && json.Unmarshal(b, &retry) == nil && time.Now().Before(retry.After) {
			errs[i] = errors.New("本公告上次研判失败，15 分钟后重试")
			continue
		}
		pending = append(pending, a)
		indices = append(indices, i)
	}
	if len(pending) == 0 || !allowCall || ctx.Err() != nil {
		return out, false, errs
	}
	if len(pending) > 4 {
		return out, false, errs
	}
	payload, _ := json.Marshal(pending)
	if len(payload) > 96<<10 {
		return out, false, errs
	}
	if !budget.Reserve(p.BudgetName(), p.PerMinute) {
		return out, false, errs
	}
	var response struct {
		Items []json.RawMessage `json:"items"`
	}
	client := intelligence.NewHTTPClient()
	defer client.CloseIdleConnections()
	model, err := intelligence.ChatJSONModel(ctx, client, p, advisoryBatchPrompt, pending, &response, intelligence.MaxJSONOutputTokens)
	byID := map[string]json.RawMessage{}
	if err == nil {
		expected := map[string]bool{}
		for _, a := range pending {
			expected[a.ID] = true
		}
		if len(response.Items) != len(pending) {
			err = errors.New("AI 批次条数不完整")
		}
		for _, raw := range response.Items {
			// Read only the routing ID first. Full strict decoding and citation
			// validation remain mandatory for each independently accepted verdict.
			var id struct {
				ID string `json:"advisory_id"`
			}
			if json.Unmarshal(raw, &id) != nil || !expected[id.ID] {
				err = errors.New("AI 批次标识不属于本次公告")
				continue
			}
			if _, ok := byID[id.ID]; ok {
				err = errors.New("AI 批次标识重复")
			}
			byID[id.ID] = raw
		}
	}
	for j, a := range pending {
		i := indices[j]
		itemErr := err
		var v aiVerdict
		if itemErr == nil {
			decoder := json.NewDecoder(bytes.NewReader(byID[a.ID]))
			decoder.DisallowUnknownFields()
			if decoder.Decode(&v) != nil {
				itemErr = errors.New("AI verdict schema invalid")
			} else {
				itemErr = validateVerdict(v, a)
			}
		}
		errs[i] = itemErr
		cache := e.verdictCachePath(a, p)
		if itemErr != nil {
			// Errors are local validation codes, never provider response bodies.
			// Emit one bounded diagnostic per rejected item, without host evidence.
			log.Printf("donghuang-ai-batch rejected component=%q error=%q", a.Component, itemErr.Error())
			if ctx.Err() == nil {
				_ = writeJSON(cache+".batch-retry", map[string]time.Time{"after": time.Now().Add(15 * time.Minute)})
			}
			continue
		}
		out[i] = applyVerdict(a, v, model)
		if saveErr := writeJSON(cache, batchCache{Time: time.Now().UTC(), Finding: out[i], Verdict: v}); saveErr != nil {
			errs[i] = saveErr
		}
		_ = os.Remove(cache + ".batch-retry")
	}
	return out, true, errs
}

func advisoryBatches(ads []Advisory, s inventory.Snapshot) [][]Advisory {
	groups := [][]Advisory{}
	used := make([]bool, len(ads))
	exposed := map[string]bool{}
	for _, a := range s.Assets {
		exposed[a.ID] = a.BindScope != "loopback" && a.Protocol != "unix"
	}
	add := func(i int) {
		if i < 0 || used[i] {
			return
		}
		group := []Advisory{ads[i]}
		used[i] = true
		size, _ := json.Marshal(group)
		n := len(size)
		for j, a := range ads {
			if used[j] || a.Component != ads[i].Component || a.Ecosystem != ads[i].Ecosystem || len(group) >= 4 {
				continue
			}
			b, _ := json.Marshal(a)
			if n+len(b) > 90<<10 {
				continue
			}
			n += len(b)
			group = append(group, a)
			used[j] = true
		}
		groups = append(groups, group)
	}
	// Reserve the first three opportunities for KEV, exposed and core services.
	for category := 0; category < 3; category++ {
		for i, a := range ads {
			if used[i] || a.KnownStatus == "not_affected" {
				continue
			}
			hit := category == 0 && a.KEV || category == 2 && (a.Component == "ssh" || a.Component == "php_fpm" || a.Component == "nginx" || a.Component == "apache")
			if category == 1 {
				for _, id := range a.AssetIDs {
					hit = hit || exposed[id]
				}
			}
			if hit {
				add(i)
				break
			}
		}
	}
	for i := range ads {
		add(i)
	}
	return groups
}

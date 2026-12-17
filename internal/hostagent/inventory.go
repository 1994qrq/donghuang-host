package hostagent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"donghuang/internal/intelligence"
	"donghuang/internal/inventory"
	"donghuang/internal/storage"
	"donghuang/internal/workload"
)

type AIStatus struct {
	State        string    `json:"state"`
	Detail       string    `json:"detail"`
	Calls        uint64    `json:"calls"`
	Errors       uint64    `json:"errors"`
	QueueDropped uint64    `json:"queue_dropped"`
	LastAttempt  time.Time `json:"last_attempt,omitempty"`
	LastSuccess  time.Time `json:"last_success,omitempty"`
	Model        string    `json:"model,omitempty"`
}

// aiDigest identifies the configuration asset profiles were produced under:
// export consent and the configured asset chain, not which member happened to
// answer. A fallback model's profiles stay valid, and editing the
// vulnerability chain does not repeat asset profiling.
func aiDigest(c AIConfig) string {
	models, routes, _ := c.effectiveModels()
	type member struct {
		Endpoint          string                         `json:"endpoint"`
		Model             string                         `json:"model"`
		Enabled           bool                           `json:"enabled"`
		Reasoning         intelligence.ReasoningSettings `json:"reasoning,omitzero"`
		ReasoningProtocol string                         `json:"reasoning_protocol,omitempty"`
	}
	chain := []member{}
	for _, id := range routes.Assets {
		for _, m := range models {
			if m.ID == id {
				entry := member{Endpoint: m.Endpoint, Model: m.Model, Enabled: m.Enabled, Reasoning: m.reasoning()}
				if entry.Reasoning != (intelligence.ReasoningSettings{}) {
					entry.ReasoningProtocol = m.Protocol
				}
				chain = append(chain, entry)
			}
		}
	}
	b, _ := json.Marshal(struct {
		Export bool     `json:"export"`
		Chain  []member `json:"chain"`
	}{c.AllowEvidenceExport, chain})
	s := sha256.Sum256(append([]byte("host-profile-v4\x00"), b...))
	return hex.EncodeToString(s[:])
}
func (a *Agent) ProviderBudget() *intelligence.Budget { return &a.providerBudget }

func (a *Agent) assetKeyPresentLocked() bool {
	for _, p := range a.chainLocked(purposeAssets) {
		if p.HasKey() {
			return true
		}
	}
	return false
}
func (a *Agent) InventorySnapshot() map[string]any {
	a.mu.Lock()
	defer a.mu.Unlock()
	return map[string]any{"inventory": a.inventory, "state": a.inventoryState, "detail": a.inventoryDetail, "ai": a.aiStatus, "key_present": a.assetKeyPresentLocked(), "web_sensor": a.webSensor, "web_queue_dropped": a.webDropped}
}
func (a *Agent) saveInventory(snapshot inventory.Snapshot) error {
	return a.saveInventoryAt(snapshot, time.Now())
}

func (a *Agent) saveInventoryAt(snapshot inventory.Snapshot, now time.Time) error {
	a.inventoryPersistMu.Lock()
	defer a.inventoryPersistMu.Unlock()
	b, err := json.Marshal(snapshot)
	if err != nil {
		return err
	}
	if len(b) > 16<<20 {
		return fmt.Errorf("资产快照超过容量限制")
	}
	digest, err := inventoryPersistenceDigest(b)
	if err != nil {
		return err
	}
	path := filepath.Join(filepath.Dir(a.path), "inventory.json")
	if path == a.inventorySavedPath && digest == a.inventorySavedHash && !evidenceCheckpointDue(now, a.inventorySavedAt, 30*time.Minute) {
		info, err := os.Stat(path)
		if err == nil && a.inventorySavedInfo != nil && os.SameFile(info, a.inventorySavedInfo) && info.Size() == a.inventorySavedInfo.Size() && info.ModTime() == a.inventorySavedInfo.ModTime() {
			a.persistence.inventory.Skipped.Add(1)
			return nil
		}
	}
	var encoded bytes.Buffer
	if len(b) >= 1<<20 {
		release, err := storage.Reserve(filepath.Dir(path), int64(len(b)))
		if err != nil {
			a.persistence.inventory.Failures.Add(1)
			return err
		}
		defer release()
	}
	if err := storage.WriteStateGzip(&encoded, b); err != nil {
		return err
	}
	if err := a.writeConfigBytes(path, encoded.Bytes()); err != nil {
		a.inventorySavedPath = "" // retry the destination after every failure
		return err
	}
	a.inventorySavedHash, a.inventorySavedAt, a.inventorySavedPath = digest, now, path
	a.inventorySavedInfo, _ = os.Stat(path)
	return nil
}
func (a *Agent) collectInventory(ctx context.Context, root string) (inventory.Snapshot, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	ctx, done := a.budget.Task(ctx, "资产采集")
	defer done()
	if err := workload.Checkpoint(ctx, "等待采集预算"); err != nil {
		return inventory.Snapshot{}, err
	}
	snapshot, err := a.inventoryCollector.Scan(ctx, root)
	if ctx.Err() != nil {
		err = ctx.Err()
	}
	if err != nil {
		a.mu.Lock()
		a.inventoryState = "error"
		a.inventoryDetail = "资产采集失败；保留上次结果并标为过期"
		a.assetRevision++
		a.touchReadModelLocked()
		a.mu.Unlock()
		return snapshot, err
	}
	a.mu.Lock()
	noProbes := a.config.Sensors.NoLocalProbes || a.status.Replay
	a.mu.Unlock()
	if root == "/" {
		a.inventoryCollector.ProbeListeners(ctx, &snapshot, noProbes)
	}
	a.inventoryMu.Lock()
	defer a.inventoryMu.Unlock()
	a.mu.Lock()
	config := a.config.AI
	old := a.inventory
	oldConfig := a.aiProfileConfig
	a.mu.Unlock()
	if old.CollectedAt.After(snapshot.CollectedAt) {
		return old, nil
	}
	if oldConfig == aiDigest(config) {
		profiles := map[string]inventory.Asset{}
		for _, asset := range old.Assets {
			profiles[asset.ID] = asset
		}
		for i := range snapshot.Assets {
			if oldAsset, ok := profiles[snapshot.Assets[i].ID]; ok && oldAsset.Profile.Status == "ready" && time.Since(oldAsset.Profile.Time) < 24*time.Hour && inventory.EvidenceHash(oldAsset) == inventory.EvidenceHash(snapshot.Assets[i]) {
				snapshot.Assets[i].Profile = oldAsset.Profile
			}
		}
		snapshot.ProfileConfigHash = oldConfig
	}
	readPart, prepareErr := prepareGroupInventory(snapshot)
	if prepareErr != nil {
		return snapshot, prepareErr
	}
	if err = a.saveInventory(snapshot); err != nil {
		a.mu.Lock()
		a.inventoryState = "error"
		a.inventoryDetail = "资产证据保存失败"
		a.assetRevision++
		a.touchReadModelLocked()
		a.mu.Unlock()
		return snapshot, err
	}
	newVulnerabilityTargets := vulnerabilityTargetsAdded(old, snapshot)
	a.mu.Lock()
	if newVulnerabilityTargets {
		a.vulnInventoryPending = true
	}
	a.publishInventoryReadLocked(snapshot, readPart)
	// Which listening services can be guessed at from off this host, and what
	// program holds each (session_ports.go). It is derived here, on the
	// inventory beat, so the event path pays one map lookup — and it does not
	// depend on the website sensors being switched on.
	ports := a.sessionPortsLocked()
	a.webSessionPorts.Store(&ports)
	a.budget.InventoryCompleted(snapshot.CollectedAt)
	a.inventoryState = snapshot.Status
	a.inventoryDetail = fmt.Sprintf("读取 %d 个监听套接字、%d 个安装包；%d 毫秒", len(snapshot.Assets), len(snapshot.Packages), snapshot.DurationMS)
	a.assetRevision++
	a.touchReadModelLocked()
	a.mu.Unlock()
	return snapshot, nil
}

func (a *Agent) MonitorInventory(ctx context.Context, root string) {
	client := intelligence.NewHTTPClient()
	defer client.CloseIdleConnections()
	jobs := intelligence.NewQueue[inventory.Snapshot](1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-ctx.Done():
				return
			case snapshot := <-jobs:
				a.profileInventory(ctx, client, snapshot)
			}
		}
	}()
	defer func() { <-done }()
	for {
		if snapshot, err := a.collectInventory(ctx, root); err == nil {
			// Listener exposure is compared here, after the collect path has
			// released its locks: the comparison writes evidence.
			a.CheckExposure(ctx, snapshot)
			if !jobs.TryPush(snapshot) {
				a.mu.Lock()
				a.aiStatus.QueueDropped++
				a.mu.Unlock()
			}
		}
		// The checks judge the listeners just collected, so they follow them.
		a.CollectPosture(time.Now())
		interval := time.Duration(a.budget.Snapshot().InventorySeconds) * time.Second
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}
func (a *Agent) profileInventory(ctx context.Context, client *http.Client, snapshot inventory.Snapshot) {
	if a.pauseProfileForUpgrade() {
		return
	}
	a.mu.Lock()
	// A queued scan can be older than results produced by the preceding batch.
	// Always analyse the current immutable snapshot, never pay to repeat stale work.
	snapshot = a.inventory
	config := a.config.AI
	key := aiDigest(config)
	provider, reason := a.providerLocked(purposeAssets)
	if reason == "not_configured" {
		a.aiStatus.State = "not_configured"
		a.aiStatus.Detail = "未给资产画像指定模型"
		a.assetRevision++
		a.touchReadModelLocked()
		a.mu.Unlock()
		return
	}
	if !config.AllowEvidenceExport {
		a.aiStatus.State = "awaiting_consent"
		a.aiStatus.Detail = "等待脱敏证据外发授权"
		a.assetRevision++
		a.touchReadModelLocked()
		a.mu.Unlock()
		return
	}
	if reason == "key_missing" {
		a.aiStatus.State = "key_missing"
		a.aiStatus.Detail = "模型密钥尚未设置：在 AI 模型页填写，或由 systemd 注入环境变量"
		a.assetRevision++
		a.touchReadModelLocked()
		a.mu.Unlock()
		return
	}
	if reason == "cooling" {
		a.aiStatus.State = "cooling"
		a.aiStatus.Detail = "资产画像链上的模型都在熔断冷却中，冷却结束后自动重试"
		a.assetRevision++
		a.touchReadModelLocked()
		a.mu.Unlock()
		return
	}
	complete := key == a.aiProfileConfig
	for _, asset := range snapshot.Assets {
		complete = complete && asset.Profile.Status == "ready"
	}
	if complete {
		a.aiStatus.State = "ready"
		a.aiStatus.Model = provider.Model
		a.aiStatus.Detail = "已复用证据未变化、24 小时内的有效画像"
		for _, asset := range snapshot.Assets {
			if asset.Profile.Time.After(a.aiStatus.LastSuccess) {
				a.aiStatus.LastSuccess = asset.Profile.Time
			}
		}
		a.assetRevision++
		a.touchReadModelLocked()
		a.mu.Unlock()
		return
	}
	a.aiStatus.State = "running"
	a.aiStatus.Model = provider.Model
	a.aiStatus.Detail = "正在按受限结构分析脱敏资产证据"
	a.aiStatus.LastAttempt = time.Now().UTC()
	a.assetRevision++
	a.touchReadModelLocked()
	a.mu.Unlock()
	failures := 0
	ctx, finish := a.budget.Task(ctx, "资产 AI 画像")
	defer finish()
	for start := 0; start < len(snapshot.Assets); start += 8 {
		if ctx.Err() != nil || a.pauseProfileForUpgrade() {
			return
		}
		end := start + 8
		if end > len(snapshot.Assets) {
			end = len(snapshot.Assets)
		}
		batch := snapshot.Assets[start:end]
		pending := []inventory.Asset{}
		for _, asset := range batch {
			if asset.Profile.Status != "ready" || key != a.aiProfileConfig {
				pending = append(pending, asset)
			}
		}
		if len(pending) == 0 {
			continue
		}
		if err := workload.Checkpoint(ctx, "资产画像请求"); err != nil {
			return
		}
		a.mu.Lock()
		current := aiDigest(a.config.AI) == key
		a.mu.Unlock()
		if !current {
			return
		}
		if !a.providerBudget.Reserve(provider.BudgetName(), provider.PerMinute) {
			failures++
			a.mu.Lock()
			a.aiStatus.Detail = "本分钟模型预算已用尽，下次采集继续"
			a.mu.Unlock()
			break
		}
		a.mu.Lock()
		a.aiStatus.Calls++
		a.mu.Unlock()
		workload.Release(ctx, true)
		profiles, err := inventory.ProfileBatch(ctx, client, provider, pending)
		if err != nil {
			failures++
			a.mu.Lock()
			a.aiStatus.Errors++
			a.aiStatus.Detail = "模型返回未通过结构或证据校验：" + err.Error()
			a.assetRevision++
			a.touchReadModelLocked()
			a.mu.Unlock()
			// A transport/account failure affects every batch. Preserve its cause
			// and leave the shared budget available to other work instead of
			// issuing identical failing calls until the budget message hides it.
			if strings.HasPrefix(err.Error(), "provider ") {
				break
			}
			continue
		}
		a.inventoryMu.Lock()
		a.mu.Lock()
		if aiDigest(a.config.AI) != key {
			a.mu.Unlock()
			a.inventoryMu.Unlock()
			return
		}
		updated := a.inventory
		updated.Assets = append([]inventory.Asset{}, updated.Assets...)
		expected := map[string]string{}
		for _, asset := range pending {
			expected[asset.ID] = inventory.EvidenceHash(asset)
		}
		for i := range updated.Assets {
			if profile, ok := profiles[updated.Assets[i].ID]; ok && expected[updated.Assets[i].ID] == inventory.EvidenceHash(updated.Assets[i]) {
				updated.Assets[i].Profile = profile
			}
		}
		updated.ProfileConfigHash = key
		a.mu.Unlock()
		err = a.saveInventory(updated)
		a.mu.Lock()
		if err == nil {
			a.inventory = updated
			a.aiProfileConfig = key
			a.assetRevision++
			a.touchReadModelLocked()
		} else {
			failures++
			a.aiStatus.Errors++
			a.aiStatus.Detail = "AI 画像证据保存失败"
		}
		a.mu.Unlock()
		a.inventoryMu.Unlock()
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if aiDigest(a.config.AI) != key {
		return
	}
	complete = failures == 0
	for _, asset := range a.inventory.Assets {
		complete = complete && asset.Profile.Status == "ready"
	}
	if !complete {
		a.aiStatus.State = "partial"
		if failures == 0 {
			a.aiStatus.Detail = "部分资产证据已更新，等待下一轮画像"
		}
	} else {
		a.aiStatus.State = "ready"
		a.aiStatus.Detail = "AI 画像已通过结构和证据引用校验"
		a.aiStatus.LastSuccess = time.Now().UTC()
	}
	a.assetRevision++
	a.touchReadModelLocked()
}

func (a *Agent) listAssets(r *http.Request) (map[string]any, error) {
	page, limit, err := pagination(r)
	if err != nil {
		return nil, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	items := []inventory.Asset{}
	q := strings.ToLower(r.URL.Query().Get("q"))
	profiled, network := 0, 0
	for _, asset := range a.inventory.Assets {
		if asset.Profile.Status == "ready" {
			profiled++
		}
		if asset.Protocol != "unix" {
			network++
		}
		if p := r.URL.Query().Get("protocol"); p != "" && p != asset.Protocol {
			continue
		}
		if asset.Port > 0 && asset.ListenerEvidence == nil {
			id := asset.Listener()
			asset.ListenerEvidence = &id
		}
		if q != "" {
			encoded, _ := json.Marshal(asset)
			if !strings.Contains(strings.ToLower(string(encoded)), q) {
				continue
			}
		}
		items = append(items, asset)
	}
	start, end := pageBounds(len(items), page, limit)
	uses := map[string]int{}
	for _, use := range a.inventory.RuntimeUses {
		uses[use.State]++
	}
	return map[string]any{"items": items[start:end], "total": len(items), "page": page, "limit": limit, "state": a.inventoryState, "detail": a.inventoryDetail, "collected_at": a.inventory.CollectedAt, "warnings": a.inventory.Warnings, "asset_count": len(a.inventory.Assets), "network_count": network, "profiled_count": profiled, "package_count": len(a.inventory.Packages), "os": a.inventory.OS, "ai": a.aiStatus, "key_present": os.Getenv(a.config.AI.LLM.KeyEnv) != "", "collection_status": a.inventory.CollectionStatus, "listener_sources": a.inventory.ListenerSources, "process_sweep": a.inventory.ProcessSweep, "runtime_use_counts": uses}, nil
}
func (a *Agent) assetDetail(id string) (map[string]any, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, asset := range a.inventory.Assets {
		if asset.ID == id {
			if asset.Port > 0 && asset.ListenerEvidence == nil {
				li := asset.Listener()
				asset.ListenerEvidence = &li
			}
			events := []Event{}
			for i := len(a.state.Events) - 1; i >= 0 && len(events) < 30; i-- {
				event := a.state.Events[i]
				if asset.Port > 0 && event.Port == asset.Port && strings.EqualFold(event.Protocol, asset.Protocol) {
					events = append(events, event)
				}
			}
			unit := stoppableUnit(asset)
			scoped := len(asset.Processes) > 0
			for _, p := range asset.Processes {
				scoped = scoped && p.ExecutionScope.HostDerived()
			}
			stopPreview := scoped && unit != "" && !protectedUnit(unit) && a.services != nil && a.services.Available() && !a.status.Replay
			return map[string]any{"asset": asset, "same_port_samples": events, "collected_at": a.inventory.CollectedAt, "state": a.inventoryState, "stop_preview_available": stopPreview}, true
		}
	}
	return nil, false
}

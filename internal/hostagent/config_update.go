package hostagent

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"slices"
	"time"
)

var ErrHostConfigConflict = errors.New("主机配置版本已变化，请重新读取；若配置由系统文件改动，请重启服务载入")

// Operational errors carry a bounded public message, while internal details
// remain in the service log instead of leaking paths through an API response.
type ConfigOperationError struct {
	Message string
	Cause   error
	Applied bool
}

func (e *ConfigOperationError) Error() string { return e.Message }
func (e *ConfigOperationError) Unwrap() error { return e.Cause }
func configOperation(message string, cause error, applied bool) error {
	log.Printf("host configuration: %s: %v", message, cause)
	return &ConfigOperationError{Message: message, Cause: cause, Applied: applied}
}

func permittedBlocks(c Config, blocks map[string]time.Time, now time.Time) map[string]time.Time {
	result := map[string]time.Time{}
	if c.Mode != "enforce" || !c.NetworkMonitor {
		return result
	}
	for source, expires := range blocks {
		ip, err := netip.ParseAddr(source)
		// The ceiling is the ladder's top rung, not one hour: a 24h block saved
		// here must survive a config save and a restart instead of being
		// silently dropped as "no longer permitted".
		if err != nil || c.Protected(ip) || !expires.After(now.Add(time.Second)) || expires.After(now.Add(maxBlockSeconds*time.Second)) {
			continue
		}
		result[ip.Unmap().String()] = expires
	}
	return result
}

func (a *Agent) setNetworkLocked(f *Firewall) {
	defer a.touchReadModelLocked()
	if f.Config.NetworkMonitor {
		a.firewall = f
		a.status.Network = "active"
		a.status.NetworkDetail = "已提交 INPUT 链规则；探测日志限速采样"
		if f.Config.ForwardMonitor {
			a.status.NetworkDetail += "，并启用 FORWARD 链；具体转发路径需在目标主机实测"
		}
	} else {
		a.firewall = nil
		a.status.Network = "disabled"
		a.status.NetworkDetail = "已确认专用规则表移除，网络监测关闭"
	}
}

func releaseWithdrawnAlerts(state *State, blocks map[string]time.Time, now time.Time) {
	for i := range state.Alerts {
		alert := &state.Alerts[i]
		if alert.Action == "blocked" && alert.Expires.After(now) {
			if _, ok := blocks[alert.Source]; !ok {
				alert.Action = "released"
				alert.ActionDetail += "；后续规则变更已撤销该临时封禁"
			}
		}
	}
}

// withdrawFalsePositiveBan removes a permanent ban the automation placed on an
// address the owner has since declared benign. The flag on the ban is the
// automation's own note ("the owner marked this source's records benign"), so
// the ban it chose is withdrawn with it; a ban the owner placed by hand stays.
func withdrawFalsePositiveBan(state *State, reviews map[string]AlertReview, now time.Time) {
	for i := range state.Alerts {
		alert := &state.Alerts[i]
		if !alert.PermanentBan || alert.Source == "" {
			continue
		}
		review, ok := reviews[alert.ID]
		if !ok || review.Status != "false_positive" || !review.Time.After(alert.Time) {
			continue
		}
		until, exists := state.ManualBlocks[alert.Source]
		if !exists || !until.IsZero() {
			continue
		}
		delete(state.ManualBlocks, alert.Source)
		alert.Action, alert.ActionDetail = "released", "管理员已把该来源标为误报，自动永久封禁随之撤销"
	}
}

func (a *Agent) UpdateConfig(ctx context.Context, next Config, expected uint64, runner CommandRunner) error {
	return a.UpdateConfigReviewed(ctx, next, expected, runner, false)
}

// UpdateConfigReviewed is UpdateConfig with the operator's answer to the one
// guard that protects them from themselves: removing a management address that
// a live port restriction still depends on. The caller sets reviewed only after
// showing that exact consequence.
func (a *Agent) UpdateConfigReviewed(ctx context.Context, next Config, expected uint64, runner CommandRunner, reviewed bool) error {
	if err := waitForLock(ctx, 2*time.Second, a.processMu.TryLock); err != nil {
		return err
	}
	defer a.processMu.Unlock()
	return a.updateConfigLocked(ctx, next, expected, runner, reviewed)
}

func (a *Agent) updateConfigLocked(ctx context.Context, next Config, expected uint64, runner CommandRunner, reviewed bool) error {
	if err := ctx.Err(); err != nil {
		return errors.Join(ErrHostBusy, err)
	}
	next = next.Clone()
	if err := a.mu.LockContext(ctx, time.Second); err != nil {
		return err
	}
	replay, path, healthy := a.status.Replay, a.configPath, a.status.StorageOK
	old, revision := a.config.Clone(), a.revision
	previous := a.stateCopyLocked(a.effectiveCursorLocked())
	a.mu.Unlock()
	if replay {
		return errors.New("离线回放不允许修改主机配置")
	}
	if path == "" {
		return errors.New("当前进程未配置可写的主机配置路径")
	}
	if !healthy {
		return ErrStorageUnavailable
	}
	if expected == 0 || expected != revision {
		return ErrHostConfigConflict
	}
	if revision == ^uint64(0) {
		return errors.New("配置版本超限")
	}
	// Identify stale editors before validating combinations that only became
	// invalid because an old client dropped a field (e.g. adaptive + no protocol).
	if err := validateModelProtocolUpdate(old.AI, next.AI); err != nil {
		return err
	}
	if err := next.Validate(); err != nil {
		return err
	}
	if next.NetworkMonitor && !managementRetained(old.ManagementAllowlist, next.ManagementAllowlist) {
		active := permittedPortRestrictions(old, previous.PortRestrictions, time.Now())
		if entry, port, proto := managementLoss(active, old.ManagementAllowlist, next.ManagementAllowlist); entry != "" && !reviewed {
			return fmt.Errorf("移除 %s 后，这个地址就无法再访问受限端口 %d/%s（端口限制没有单独放行它）。如果它已经是旧地址，可以确认后仍然移除；否则请先在防护页回滚这条端口限制", entry, port, proto)
		}
	}
	disk, err := LoadConfig(path)
	if err != nil {
		return configOperation("无法读取现有配置，未提交变更", err, false)
	}
	if hostConfigDigest(disk) != hostConfigDigest(old) {
		return ErrHostConfigConflict
	}
	if runner == nil {
		runner = NFTRunner{Path: "/usr/sbin/nft"}
	}
	manual := permittedManualBlocks(next, previous.ManualBlocks, time.Now())
	portPolicies := permittedPortRestrictions(next, previous.PortRestrictions, time.Now())
	firewall := &Firewall{Config: next, Runner: runner, ManualBlocks: manual, PortRestrictions: portPolicies}
	blocks := permittedBlocks(next, previous.Blocks, time.Now())
	rules, err := firewall.Prepare(ctx, blocks)
	if err != nil {
		return configOperation("网络规则预检失败，配置未更改", err, false)
	}
	if err = SaveConfig(path, next); err != nil {
		// Save may have renamed the file before directory Sync failed.
		restoreErr := restoreConfig(path, old)
		if restoreErr != nil {
			a.mu.Lock()
			a.status.StorageOK = false
			a.touchReadModelLocked()
			a.mu.Unlock()
			return configOperation("配置文件写入及恢复失败；暂停处置，请核对文件后重启", errors.Join(err, restoreErr), false)
		}
		return configOperation("配置文件保存失败，已恢复原配置", err, false)
	}
	if applyErr := firewall.Apply(ctx, rules); applyErr != nil {
		// A cancelled request must not cancel recovery; a timeout can occur after
		// the kernel accepted a transaction, so verify every recovery operation.
		recovery, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		restoreErr := restoreConfig(path, old)
		oldFirewall := &Firewall{Config: old, Runner: runner, ManualBlocks: permittedManualBlocks(old, previous.ManualBlocks, time.Now()), PortRestrictions: permittedPortRestrictions(old, previous.PortRestrictions, time.Now())}
		oldBlocks := permittedBlocks(old, previous.Blocks, time.Now())
		oldRules, networkErr := oldFirewall.Prepare(recovery, oldBlocks)
		if networkErr == nil {
			networkErr = oldFirewall.Apply(recovery, oldRules)
		}
		a.mu.Lock()
		if restoreErr != nil || networkErr != nil {
			a.firewall = nil
			a.status.Network = "error"
			a.status.NetworkDetail = "配置回滚未能全部确认，自动处置已暂停"
			if restoreErr != nil {
				a.status.StorageOK = false
			}
			a.touchReadModelLocked()
		} else {
			a.setNetworkLocked(oldFirewall)
		}
		a.mu.Unlock()
		if restoreErr != nil || networkErr != nil {
			return configOperation("新配置执行失败且回滚未能确认；请核对存储与网络规则", errors.Join(applyErr, restoreErr, networkErr), true)
		}
		return configOperation("新配置未生效，已恢复原配置及临时封禁", applyErr, false)
	}
	a.mu.Lock()
	a.config = next
	scanChanged := old.Vulnerabilities != next.Vulnerabilities || hostConfigDigest(Config{AI: old.AI}) != hostConfigDigest(Config{AI: next.AI})
	if scanChanged {
		if a.vulnCancel != nil {
			a.vulnCancel()
		}
		a.vulnAttempt.Failures, a.vulnAttempt.RetryAt = 0, time.Time{}
		a.vulnQueues = scanQueues{}
	}
	a.revision = revision + 1
	a.detector = NewDetector(next)
	a.status.Mode = next.Mode
	a.setNetworkLocked(firewall)
	state := a.stateCopyLocked(previous.Cursor)
	state.Blocks = blocks
	state.ManualBlocks = manual
	state.PortRestrictions = portPolicies
	if !slices.Equal(old.ManagementAllowlist, next.ManagementAllowlist) {
		// A new policy must not use the previous policy's request counts to
		// justify a response. Keep evidence and unrelated client windows.
		for key, client := range state.Sensors.Clients {
			if ip, err := netip.ParseAddr(client.Source); err == nil && old.managementSource(ip) != next.managementSource(ip) {
				delete(state.Sensors.Clients, key)
			}
		}
	}
	releaseWithdrawnAlerts(&state, blocks, time.Now())
	a.mu.Unlock()
	if err = a.commitEvidenceFor(saveConfigChange, state, time.Now()); err != nil {
		return configOperation("配置已生效，但版本和处置回执保存失败；停止新处置，请修复存储后重启", err, true)
	}
	if scanChanged {
		a.queueVulnerabilityScan(false)
	}
	return nil
}

func (a *Agent) initializeNetwork(ctx context.Context, runner CommandRunner) error {
	a.mu.Lock()
	c := a.config.Clone()
	state := a.stateCopyLocked(a.effectiveCursorLocked())
	a.mu.Unlock()
	manual := permittedManualBlocks(c, state.ManualBlocks, time.Now())
	portPolicies := permittedPortRestrictions(c, state.PortRestrictions, time.Now())
	firewall := &Firewall{Config: c, Runner: runner, ManualBlocks: manual, PortRestrictions: portPolicies}
	blocks := permittedBlocks(c, state.Blocks, time.Now())
	rules, err := firewall.Prepare(ctx, blocks)
	if err == nil {
		err = firewall.Apply(ctx, rules)
	}
	if err != nil {
		a.mu.Lock()
		a.firewall = nil
		a.status.Network = "error"
		a.status.NetworkDetail = "网络初始化失败，未确认规则或临时封禁生效"
		a.touchReadModelLocked()
		a.mu.Unlock()
		return err
	}
	state.Blocks = blocks
	state.ManualBlocks = manual
	state.PortRestrictions = portPolicies
	releaseWithdrawnAlerts(&state, blocks, time.Now())
	if err = a.commitEvidenceFor(saveConfigChange, state, time.Now()); err != nil {
		return fmt.Errorf("网络规则已提交，但回执保存失败: %w", err)
	}
	a.mu.Lock()
	a.setNetworkLocked(firewall)
	a.mu.Unlock()
	return nil
}

package vuln

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"donghuang/internal/intelligence"
	"donghuang/internal/inventory"
	"donghuang/internal/storage"
	"donghuang/internal/workload"
)

type Options struct {
	Enabled         bool `json:"enabled"`
	Online          bool `json:"online"`
	RecentAI        bool `json:"recent_ai"`
	FeedDoHFallback bool `json:"feed_doh_fallback"`
	IntervalMinutes int  `json:"interval_minutes"`
}

func DefaultOptions() Options {
	return Options{Enabled: true, Online: true, RecentAI: true, IntervalMinutes: 360}
}
func (o Options) Validate() error {
	if o.IntervalMinutes < 5 || o.IntervalMinutes > 10080 {
		return errors.New("漏洞复扫间隔必须为 5～10080 分钟")
	}
	return nil
}

type Engine struct {
	capacity       atomic.Pointer[SnapshotCapacity]
	snapshotWrites storage.WriteMetrics
	stateMu        sync.Mutex
	proof          snapshotProof
	historyReadErr error
	Dir            string
	Fetcher        *Fetcher
	dohFallback    bool
}

func (e *Engine) PersistenceStatus() map[string]uint64 { return e.snapshotWrites.Snapshot() }

func (e *Engine) FeedPersistenceStatus() map[string]uint64 { return e.Fetcher.persistence.Snapshot() }

func New(dir string) *Engine {
	return &Engine{Dir: dir, Fetcher: &Fetcher{Dir: filepath.Join(dir, "feeds"), Client: NewFeedClient()}}
}
func (e *Engine) Close()                  { e.Fetcher.Client.CloseIdleConnections() }
func (e *Engine) Load() (Snapshot, error) { return e.load(nil) }

// LoadWithDigest binds the returned evidence to the bytes actually decoded.
func (e *Engine) LoadWithDigest() (Snapshot, string, error) {
	var digest string
	snapshot, err := e.load(&digest)
	return snapshot, digest, err
}

func (e *Engine) load(digest *string) (_ Snapshot, loadErr error) {
	e.stateMu.Lock()
	defer e.stateMu.Unlock()
	e.proof = snapshotProof{}
	defer func() {
		if loadErr != nil {
			e.historyReadErr = loadErr
			e.snapshotProblem("unreadable", "history_read")
		}
	}()
	s := Empty()
	if err := recoverSnapshotStage(e.Dir); err != nil {
		log.Printf("漏洞临时快照未回收：%v", err)
	}
	f, er := os.Open(filepath.Join(e.Dir, "snapshot.json"))
	if os.IsNotExist(er) {
		if e.historyReadErr != nil {
			return s, fmt.Errorf("历史漏洞状态仍未恢复，拒绝将缺失文件当作首次启动：%w", e.historyReadErr)
		}
		e.capacity.Store(nil)
		return e.restoreScanReceipt(s), nil
	}
	if er != nil {
		return s, er
	}
	defer f.Close()
	info, er := f.Stat()
	if er != nil {
		return s, fmt.Errorf("无法读取漏洞状态文件属性：%w", er)
	}
	if !info.Mode().IsRegular() {
		return s, errors.New("漏洞状态不是普通文件，未读取或覆盖")
	}
	if info.Size() < 0 || info.Size() > SnapshotReadLimit() {
		return s, errors.New("漏洞状态读取超过预算")
	}
	input, er := openSnapshotInput(io.LimitReader(f, info.Size()+1), SnapshotReadLimit())
	if er != nil {
		return Empty(), er
	}
	defer input.Close()
	s, sum, er := loadSnapshotFile(f, input, info.Size(), digest != nil)
	if er != nil {
		return Empty(), er
	}
	if s.State == "running" {
		s.State = "interrupted"
		s.Detail = "上轮扫描被重启打断，等待重新核验"
	}
	if e.historyReadErr != nil {
		// Explicit same-process recovery must establish a new durable commit,
		// not merely reread page cache after a failed directory sync.
		// A successful sync of the validated inode and directory confirms the
		// history already on disk without a second, potentially larger write.
		if er := syncRecoveredSnapshot(f, e.Dir); er != nil {
			return s, er
		}
	}
	e.historyReadErr = nil
	e.publication(s, info.Size(), input.logical, input.gz != nil)
	if digest != nil {
		*digest = sum
	}
	return e.restoreScanReceipt(s), nil
}
func (e *Engine) Save(s Snapshot) error {
	return e.SaveContext(context.Background(), s)
}

func (e *Engine) SaveContext(ctx context.Context, s Snapshot) error {
	return e.saveContext(ctx, s, nil)
}

// SaveContextWithDigest returns the exact published bytes' digest only when
// publication has completed durably. It does not reread or encode the snapshot.
func (e *Engine) SaveContextWithDigest(ctx context.Context, s Snapshot) (string, error) {
	digest := sha256.New()
	if err := e.saveContext(ctx, s, digest); err != nil {
		return "", err
	}
	return hex.EncodeToString(digest.Sum(nil)), nil
}

func (e *Engine) saveContext(ctx context.Context, s Snapshot, digest io.Writer) error {
	e.stateMu.Lock()
	defer e.stateMu.Unlock()
	return e.saveLocked(ctx, s, digest, false)
}

func (e *Engine) saveLocked(ctx context.Context, s Snapshot, digest io.Writer, compress bool) error {
	e.proof = snapshotProof{}
	if e.historyReadErr != nil {
		return fmt.Errorf("历史漏洞状态不可读，拒绝覆盖原文件；请恢复原文件或备份并重启代理：%w", e.historyReadErr)
	}
	if er := os.MkdirAll(e.Dir, 0700); er != nil {
		e.snapshotWrites.Failures.Add(1)
		e.snapshotProblem("write_failed", "directory")
		return er
	}
	path := filepath.Join(e.Dir, "snapshot.json")
	size := snapshotSize{gzip: compress}
	if err := saveSnapshotStream(ctx, path, s, snapshotWriteLimit(), digest, &size); err != nil {
		e.snapshotWrites.Failures.Add(1)
		var capacity *snapshotCapacityError
		if errors.As(err, &capacity) {
			e.snapshotProblem("write_failed", "capacity")
		} else {
			e.snapshotProblem("write_failed", "publish")
		}
		var published *SnapshotPublishedError
		if errors.As(err, &published) {
			if info, statErr := os.Stat(path); statErr == nil {
				e.snapshotWrites.Record(info.Size())
			}
			e.historyReadErr = err
			e.snapshotProblem("unreadable", "sync")
		}
		return err
	}
	if s.State != "running" {
		if err := e.clearScanReceipt(); err != nil {
			log.Printf("清理旧扫描回执失败，已发布的漏洞证据保留：%v", err)
		}
	}
	if info, err := os.Stat(path); err == nil {
		e.snapshotWrites.Record(info.Size())
		e.publication(s, info.Size(), size.logical, size.gzip)
		if size.logical > legacySnapshotBytes {
			log.Printf("vulnerability snapshot exceeds legacy reader: used_bytes=%d; rollback to a 48 MiB reader must preserve this history separately", size.logical)
		}
		if size.logical*10 >= size.limit*9 {
			log.Printf("vulnerability snapshot capacity warning: used_bytes=%d limit_bytes=%d stored_bytes=%d", size.logical, size.limit, info.Size())
		} else {
			log.Printf("vulnerability snapshot capacity: used_bytes=%d limit_bytes=%d stored_bytes=%d", size.logical, size.limit, info.Size())
		}
	} else {
		e.snapshotProblem("unreadable", "history_stat")
	}
	return nil
}
func (e *Engine) source(ctx context.Context, id, raw string, max int64, online bool) (string, Source, error) {
	if online {
		return e.Fetcher.Get(ctx, id, raw, max, 6*time.Hour)
	}
	path := filepath.Join(e.Dir, "offline-"+id+".feed")
	b, er := os.ReadFile(path + ".json")
	var src Source
	if er == nil && json.Unmarshal(b, &src) == nil && src.URL == raw {
		if sum, err := fileHashContext(ctx, path); err != nil || sum != src.SHA256 {
			return "", Source{ID: id, URL: raw, State: "error", Detail: "离线文件校验和不匹配"}, errors.New("offline checksum mismatch")
		}
		src.State = "imported"
		src.Checked = time.Now().UTC()
		if time.Since(src.Retrieved) > 7*24*time.Hour {
			src.State = "stale"
			src.Detail = "离线情报导入时间超过 7 天"
		}
		return path, src, nil
	}
	return "", Source{ID: id, URL: raw, State: "missing", Detail: "离线模式尚未导入此来源"}, errors.New("offline source missing")
}
func distroURL(s inventory.Snapshot) (string, string, error) {
	if s.OS["ID"] == "ubuntu" {
		release := map[string]string{"24.04": "noble", "22.04": "jammy"}[s.OS["VERSION_ID"]]
		if release == "" {
			return "", "", errors.New("该 Ubuntu 发行版暂未列入匹配支持范围")
		}
		return "ubuntu-" + release, "https://security-metadata.canonical.com/oval/com.ubuntu." + release + ".cve.oval.xml.bz2", nil
	}
	if s.OS["ID"] == "debian" {
		return "debian", "https://security-tracker.debian.org/tracker/data/json", nil
	}
	return "", "", errors.New("尚未接入该发行版的安全回补匹配源，系统包漏洞状态未知；仍可核对已采集的 npm / PyPI 依赖")
}
func (e *Engine) Scan(ctx context.Context, s inventory.Snapshot, previous Snapshot, o Options, p intelligence.Provider, export bool, budget *intelligence.Budget, progress func(string)) Snapshot {
	original := previous
	interrupted := func() Snapshot {
		old := original
		old.State, old.Detail = "interrupted", "本轮扫描已中断；保留上次证据与完成时间"
		return old
	}
	if ctx.Err() != nil {
		return interrupted()
	}
	// Scans are serialized by the host agent. Replace the transport and resolver
	// together, so disabling DoH cannot reuse an old DoH connection or DNS cache.
	if e.dohFallback != o.FeedDoHFallback {
		e.Fetcher.Client.CloseIdleConnections()
		e.Fetcher.Client = NewFeedClient(o.FeedDoHFallback)
		e.dohFallback = o.FeedDoHFallback
	}
	e.prune()
	out := Empty()
	out.State = "running"
	out.Started = time.Now().UTC()
	unscanned := func(state, detail string) Snapshot {
		kept := previous
		kept.Version, kept.State, kept.Detail = 1, state, detail
		kept.Started, kept.Completed = out.Started, time.Now().UTC()
		kept.Findings = append([]Finding{}, previous.Findings...)
		return kept
	}
	out.InventoryTime = s.CollectedAt
	out.Fingerprint = s.Fingerprint
	out.Kernel = s.Kernel
	out.CollectionStatus = s.CollectionStatus
	out.AssetEvidence = map[string]string{}
	for _, asset := range s.Assets {
		out.AssetEvidence[asset.ID] = inventory.EvidenceHash(asset)
	}
	out.Packages = len(s.Packages)
	if !o.Enabled {
		return unscanned("disabled", "漏洞扫描已停用；保留旧线索及原证据时间")
	}
	if s.CollectedAt.IsZero() || time.Since(s.CollectedAt) > 5*time.Minute || s.Status == "error" {
		return unscanned("error", "缺少新鲜资产证据，未执行匹配")
	}
	if s.Status != "ready" {
		out.Warnings = append(out.Warnings, "资产采集不完整；本轮仅对已读取证据匹配")
	}
	previous = BindPreviousTargets(previous, s)
	uncovered := 0
	for _, asset := range s.Assets {
		// Local Unix sockets are still shown in the asset inventory, but they are
		// not network-exposed targets for this warning. Counting them here made a
		// Docker/Postfix/systemd host look as if it had many unknown public services.
		if asset.Protocol == "unix" || asset.Reachability == "local_only" {
			continue
		}
		if asset.ObservedType == "unknown" && len(asset.Packages) == 0 && len(asset.Dependencies) == 0 {
			uncovered++
		}
	}
	if uncovered > 0 {
		out.Warnings = append(out.Warnings, fmt.Sprintf("%d 个监听资产尚无可确定的软件版本，不能完成漏洞适用性判断", uncovered))
	}
	if er := os.MkdirAll(e.Dir, 0700); er != nil {
		return unscanned("error", er.Error())
	}
	progress("正在核对发行版安全回补版本")
	if ctx.Err() != nil {
		return interrupted()
	}
	out.Coverage = append(out.Coverage, uncheckedPrograms(s)...)
	distroReady := false
	var distro *DistroMatch
	if s.OS["ID"] == "alinux" {
		if distro, distroReady = e.scanAlinux(ctx, s, o, previous.Findings, &out, progress); distro == nil {
			out.Settled = retainSettled(previous.Settled)
		}
	} else {
		if id := s.OS["ID"]; id == "debian" || id == "ubuntu" {
			out.Coverage = append(out.Coverage, uncheckedKernel(id))
		}
		id, raw, er := distroURL(s)
		if er == nil {
			path, src, err := e.source(ctx, id, raw, 128<<20, o.Online)
			if err == nil {
				err = workload.Checkpoint(ctx, "匹配发行版漏洞证据")
				if err != nil {
					src.State, src.Detail = "error", "资源等待或扫描被中断"
				} else if s.OS["ID"] == "ubuntu" {
					src.Published = ovalTimestamp(path)
					distro, err = Ubuntu(ctx, path, src, s, previous.Findings)
				} else {
					distro, err = Debian(ctx, path, src, s, previous.Findings)
				}
				workload.Release(ctx)
				if err == nil && distro != nil {
					if !src.Published.IsZero() && time.Since(src.Published) > 7*24*time.Hour {
						src.State = "stale"
						src.Detail = "Canonical 情报生成时间已超过 7 天"
					}
					src.Records = distro.Records
					out.Findings = append(out.Findings, distro.Findings...)
					distroReady = src.State == "ready" || src.State == "imported"
				} else {
					if o.Online {
						e.Fetcher.invalidate(raw)
					}
					src.State = "error"
					src.Detail = "发行版情报解析失败：" + err.Error()
				}
			}
			out.Sources = append(out.Sources, src)
			if src.State == "error" || src.State == "missing" {
				out.Warnings = append(out.Warnings, "发行版情报不可用，本轮不能确认系统包安全")
				out.Settled = retainSettled(previous.Settled)
				for _, v := range previous.Findings {
					if v.Path == "ubuntu" || v.Path == "debian" {
						v.Status = "unknown"
						v.ReasonCode = "feed_unavailable"
						v.Reason = "本轮发行版情报更新或解析失败，保留上轮线索"
						out.Findings = append(out.Findings, v)
					}
				}
			}
		} else {
			out.Warnings = append(out.Warnings, er.Error())
			out.Coverage = append(out.Coverage, Coverage{Component: "系统安装包", State: "unchecked", Detail: er.Error(), Records: len(s.Packages)})
		}
	}
	if o.Online {
		progress("正在核对 PHP、Node.js、Python 运行组件的历史上游漏洞范围")
		if ctx.Err() != nil {
			return interrupted()
		}
		runtimeFindings, runtimeSources, coverage := e.Fetcher.RuntimeUpstreams(ctx, s, previous.Findings)
		if ctx.Err() != nil {
			return interrupted()
		}
		previous = canonicalRuntimeAliasHistory(previous, runtimeFindings, runtimeSources)
		out.Findings = append(out.Findings, runtimeFindings...)
		out.Sources = append(out.Sources, runtimeSources...)
		out.Coverage = append(out.Coverage, coverage...)
		for _, c := range coverage {
			if c.State != "checked" {
				out.Warnings = append(out.Warnings, c.Component+"："+c.Detail)
			}
		}
		// A temporary source/version failure must not silently resolve a prior
		// runtime finding. Retain it as an unverified lead for a still-present asset.
		current, checked, reported := map[string]bool{}, map[string]bool{}, map[string]bool{}
		runtimeReported := map[string]bool{}
		uncheckedPHP := false
		for _, a := range s.Assets {
			current[a.ID] = true
		}
		for _, c := range coverage {
			uncheckedPHP = uncheckedPHP || c.Component == "php" && c.State != "checked" && !completeRuntimeQuery(c)
			for _, id := range c.AssetIDs {
				value, seen := checked[id]
				checked[id] = (!seen || value) && (c.State == "checked" || completeRuntimeQuery(c))
			}
		}
		for _, finding := range runtimeFindings {
			reported[finding.ID] = true
			if finding.RuntimeSubjectKey != "" {
				runtimeReported[MemberKey(finding)] = true
			}
		}
		for _, finding := range previous.Findings {
			if finding.Path != "upstream_runtime" || reported[finding.ID] {
				continue
			}
			if len(finding.RuntimeComponentIDs) > 0 {
				// One installation's gap must not resurrect superseded versions of
				// another installation. finish still checks its original obligations.
				if runtimeReported[MemberKey(finding)] && finding.RuntimeHostKey == s.RuntimeHostKey {
					continue
				}
				finding.ReasonCode, finding.Reason = runtimeAbsenceReason(s, finding)
				if finding.Status == "not_affected" && (finding.ReasonCode == "runtime_target_absent" || finding.ReasonCode == "runtime_host_identity_changed") {
					// Retest receipts preserve the original positive proof. A verified
					// installation later leaving scope does not create a new risk.
					continue
				}
				finding.Status = "unknown"
				out.Findings = append(out.Findings, finding)
				continue
			}
			retain := finding.Component == "php" && uncheckedPHP
			for _, id := range finding.AssetIDs {
				retain = retain || current[id] && !checked[id]
			}
			if retain {
				finding.Status, finding.ReasonCode, finding.Reason = "unknown", "feed_unavailable", "本轮运行版本或历史情报未核对完成，保留上次线索，不能据此认定已修复"
				out.Findings = append(out.Findings, finding)
			}
		}
		if s.OS["ID"] == "ubuntu" && distroReady {
			progress("正在区分发行版待修复、延期和不修复状态")
			statusSources, _ := e.Fetcher.ubuntuStatuses(ctx, s, out.Findings, o.IntervalMinutes)
			out.Sources = append(out.Sources, statusSources...)
			out.Findings = distro.settleFindings(out.Findings)
		}
		progress("正在批量核对实际安装的应用依赖")
		if ctx.Err() != nil {
			return interrupted()
		}
		var findings []Finding
		var sources []Source
		var n int
		var warnings []string
		if s.AppCollection != nil {
			var appCoverage []Coverage
			findings, sources, appCoverage, n, warnings = e.Fetcher.OSVApplications(ctx, s, previous.Findings)
			out.Coverage = append(out.Coverage, appCoverage...)
		} else {
			findings, sources, n, warnings = e.Fetcher.OSV(ctx, s, previous.Findings)
		}
		out.Dependencies = n
		out.Findings = append(out.Findings, findings...)
		out.Sources = append(out.Sources, sources...)
		out.Warnings = append(out.Warnings, warnings...)
		if o.RecentAI {
			progress("正在检索新公告与上游修复说明")
			if ctx.Err() != nil {
				return interrupted()
			}
			ads, sources, warnings := e.Fetcher.Recent(ctx, s, out.Findings)
			ads = distro.unanswered(withoutRuntimeDuplicates(ads, runtimeFindings))
			out.Sources = append(out.Sources, sources...)
			out.Warnings = append(out.Warnings, warnings...)
			// Pull the public exploitation signals before scheduling the limited
			// model budget; queue order must not be publication-time-only.
			queue := make([]Finding, len(ads))
			for i := range ads {
				attachDistro(&ads[i], out.Findings, distroReady, distro)
				queue[i] = recentFinding(ads[i])
			}
			queueSources, queueWarnings := e.Fetcher.Enrich(ctx, queue)
			out.Sources = append(out.Sources, queueSources...)
			out.Warnings = append(out.Warnings, queueWarnings...)
			for i := range ads {
				ads[i].KEV = queue[i].KEV
			}
			sortAdvisories(ads, s)
			out.AIState = "ready"
			if !p.Enabled || !export || !p.HasKey() {
				out.AIState = "not_configured"
			}
			for index, ad := range ads {
				if ctx.Err() != nil {
					return interrupted()
				}
				if index < 8 {
					// Retrieved vendor text belongs to this advisory, never to a
					// borrowed original/history reference with the same URL.
					ad.References = append([]Reference{}, ad.References...)
				}
				for j := range ad.References {
					ref := &ad.References[j]
					if ctx.Err() == nil && ref.Retrieved.IsZero() && AllowedURL(ref.URL) && index < 8 {
						path, src, err := e.Fetcher.Get(ctx, "vendor", ref.URL, 2<<20, 24*time.Hour)
						out.Sources = append(out.Sources, src)
						if err == nil {
							b, _ := workload.ReadFile(ctx, path, 2<<20)
							ref.Excerpt = htmlText(b)
							ref.Retrieved = src.Retrieved
							ref.SHA256 = src.SHA256
							ref.Title = "本轮检索的上游公告"
						}
					}
				}
				// Drop uncollected URLs: a cited link is not evidence until retrieved.
				refs := []Reference{}
				for _, ref := range ad.References {
					if !ref.Retrieved.IsZero() {
						refs = append(refs, ref)
					}
				}
				ad.References = refs
				ads[index] = ad
			}
			providerUnavailable := false
			batches := advisoryBatches(ads, s)
			cacheAge := queueCacheAge(len(batches), min(6, max(1, p.PerMinute)), o.IntervalMinutes)
			for index, batch := range batches {
				if ctx.Err() != nil {
					return interrupted()
				}
				progress(fmt.Sprintf("正在按组件研判第 %d 批公告（每批最多 4 条）", index+1))
				findings, called, errs := e.analyseBatchWithAge(ctx, batch, p, budget, out.AIState != "not_configured" && !providerUnavailable && out.AICalls < 6, cacheAge)
				if called {
					out.AICalls++
					for _, modelErr := range errs {
						if modelErr != nil && strings.HasPrefix(modelErr.Error(), "provider ") {
							providerUnavailable = true
							out.AIState = "unavailable"
							out.Warnings = append(out.Warnings, "模型服务调用失败，已暂停本轮新请求："+modelErr.Error())
							break
						}
					}
				}
				pendingBatch := false
				for i, ad := range batch {
					finding := findings[i]
					if errs[i] != nil {
						out.AIPending++
						pendingBatch = true
						finding = recentFinding(ad)
						finding.Conditions = append(finding.Conditions, Condition{Description: "AI 解释待补充：" + errs[i].Error(), Status: "unknown", EvidenceIDs: []string{}})
						if finding.Status == "unknown" && finding.ReasonCode == "range_unverified" {
							finding.ReasonCode = "ai_pending"
						}
					}
					out.Findings = append(out.Findings, finding)
				}
				if pendingBatch {
					out.AIPendingBatches++
				}
			}
			if out.AIPendingBatches > 0 && out.AIState != "not_configured" && !providerUnavailable {
				out.AIEstimatedMinutes = estimateAIMinutes(out.AIPendingBatches, o.IntervalMinutes, p.PerMinute, time.Since(out.Started))
			}
			if out.AIPending > 0 && out.AIState == "ready" {
				out.AIState = "partial"
			}
		} else {
			out.AIState = "disabled"
		}
		progress("正在叠加已利用目录与利用概率")
		if ctx.Err() != nil {
			return interrupted()
		}
		sources, warnings = e.Fetcher.Enrich(ctx, out.Findings)
		out.Sources = append(out.Sources, sources...)
		out.Warnings = append(out.Warnings, warnings...)
	} else {
		out.AIState = "offline"
		if s.RuntimeCollection != nil || s.RuntimeComponents != nil {
			for _, component := range s.RuntimeComponents {
				if runtimeProducts[component.Component] != "" && component.Ownership != "package" {
					out.Coverage = append(out.Coverage, Coverage{Kind: "runtime_component", Component: component.Component, RuntimeComponentIDs: []string{component.ID}, TargetKeys: []string{component.SubjectKey}, AssetIDs: append([]string{}, component.AssetIDs...), State: "unchecked", ReasonCode: "feed_unavailable", Detail: "离线模式未执行独立运行组件的上游历史核对，不能排除漏洞"})
				}
			}
		} else {
			for _, asset := range s.Assets {
				for _, process := range asset.Processes {
					if r := process.SourceRuntime; r != nil && r.Component == "php" {
						out.Coverage = append(out.Coverage, Coverage{Component: "php", Version: r.Version, AssetIDs: []string{asset.ID}, State: "unchecked", Detail: "离线模式未执行 PHP 上游历史查询，不能排除漏洞"})
						break
					}
				}
			}
		}
		for _, f := range previous.Findings {
			if f.Path == "osv" || f.Path == "recent_ai" || f.Path == "upstream_runtime" {
				f.Status = "unknown"
				f.ReasonCode = "feed_unavailable"
				f.Reason = "离线模式未更新此来源，保留上次发现等待联网复核"
				out.Findings = append(out.Findings, f)
			}
		}
		out.Warnings = append(out.Warnings, "离线模式：OSV 精确查询、新公告检索和 EPSS 暂停；只对导入的发行版情报匹配")
	}
	if distro != nil {
		out.Findings = distro.settleNotices(distro.settleFindings(out.Findings))
		out.Settled = distro.Settled()
		if stale := out.Settled.Summary(); stale != nil && stale.Stale > 0 {
			out.Warnings = append(out.Warnings, fmt.Sprintf("%d 个软件包已经升级，但仍有进程在使用旧文件；请在维护窗口重启相关服务后复扫", stale.Stale))
		}
		previous.Findings = distro.settleNotices(distro.unsettled(previous.Findings))
	}
	if err := finishContext(ctx, &out, previous, s); err != nil {
		return interrupted()
	}
	if err := validateSnapshotItems(out); err != nil {
		e.rejectOversizedScan()
		kept := original
		kept.State, kept.Detail = "error", err.Error()
		return kept
	}
	return out
}
func finish(out *Snapshot, previous Snapshot, s inventory.Snapshot) {
	_ = finishContext(context.Background(), out, previous, s)
}

func finishContext(ctx context.Context, out *Snapshot, previous Snapshot, s inventory.Snapshot) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	previous = foldedHistory(canonicalRuntimeAliasHistory(previous, out.Findings, out.Sources), out.Findings)
	if err := ctx.Err(); err != nil {
		return err
	}
	previous = BindPreviousTargets(previous, s)
	if err := ctx.Err(); err != nil {
		return err
	}
	guardRunningInstances(out, previous, s)
	if err := ctx.Err(); err != nil {
		return err
	}
	retainMissing(out, previous, s)
	if err := ctx.Err(); err != nil {
		return err
	}
	assessKernelRemovals(out, previous, s)
	assessPackageRemovals(out, s)
	if err := ctx.Err(); err != nil {
		return err
	}
	carryComponentAbsorption(out, previous)
	if err := ctx.Err(); err != nil {
		return err
	}
	guardRuntimePackageFindings(out, s)
	for i := range out.Coverage {
		if err := ctx.Err(); err != nil {
			return err
		}
		c := &out.Coverage[i]
		if len(c.AbsorbedIDs) > 0 {
			sort.Strings(c.AbsorbedIDs)
			c.AbsorbedDigest = hash([]byte(strings.Join(c.AbsorbedIDs, "\n")))
		}
	}
	now := time.Now().UTC()
	old := map[string]*Finding{}
	for i := range previous.Findings {
		old[previous.Findings[i].ID] = &previous.Findings[i]
	}
	asset := map[string]inventory.Asset{}
	for _, a := range s.Assets {
		asset[a.ID] = a
	}
	unique := make(map[string]int, len(out.Findings))
	kept := make([]Finding, 0, len(out.Findings))
	for _, f := range out.Findings {
		if err := ctx.Err(); err != nil {
			return err
		}
		switch f.Status {
		case "affected", "suspected", "unknown", "not_affected", "removed":
		default:
			f.Status, f.ReasonCode, f.Reason = "unknown", "unsupported_status", "来源或历史包含无法识别的结论状态，保留为待核验"
		}
		if f.ReasonCode == "" && f.Status == "unknown" {
			f.ReasonCode = "condition_unverified"
			if f.RuntimeStale {
				f.ReasonCode = "runtime_stale"
			}
		}
		f.LastSeen = now
		if was, ok := old[f.ID]; ok {
			f.FirstSeen = was.FirstSeen
			if was.Status != f.Status {
				f.PreviousStatus = was.Status
			}
		}
		if f.FirstSeen.IsZero() {
			f.FirstSeen = now
		}
		score := severityScore(f.Severity)
		if f.KEV {
			score += 25
		}
		if f.EPSS != nil {
			score += int(*f.EPSS * 15)
		}
		weighted := f.AssetIDs
		if DistroPath(f.Path) {
			weighted = f.DirectAssetIDs
		}
		for _, id := range weighted {
			if a, ok := asset[id]; ok && a.BindScope == "all_interfaces" {
				score += 10
				break
			}
		}
		if f.RuntimeStale {
			score += 5
		}
		if f.Status == "suspected" || f.ReasonCode == "advisory_conflict" || f.SourceConflictKind != "" {
			score += 10
		}
		f.Priority = workPriority(&f, score)
		position, repeated := unique[f.ID]
		if repeated {
			prior := kept[position]
			if statusRank(prior.Status) > statusRank(f.Status) {
				prior, f = f, prior
			}
			// A copy at a version the advisory does not cover says nothing
			// about the services running a vulnerable copy: keep its
			// services and version out of the finding.
			if prior.Status != "not_affected" || f.Status == "not_affected" {
				for _, id := range prior.AssetIDs {
					f.AssetIDs = appendUnique(f.AssetIDs, id)
				}
				for _, id := range prior.EvidenceIDs {
					f.EvidenceIDs = appendUnique(f.EvidenceIDs, id)
				}
				for _, id := range prior.RuntimeComponentIDs {
					f.RuntimeComponentIDs = appendUnique(f.RuntimeComponentIDs, id)
				}
				if len(f.RuntimeComponentIDs) > 0 && prior.RuntimeHostKey != "" && f.RuntimeHostKey != prior.RuntimeHostKey {
					f.RuntimeScopeUnknown = true
				}
				for _, id := range prior.RuntimeProcesses {
					f.RuntimeProcesses = appendUnique(f.RuntimeProcesses, id)
				}
				for _, id := range prior.PendingRuntimeProcesses {
					f.PendingRuntimeProcesses = appendRuntimeObservation(f.PendingRuntimeProcesses, id)
				}
				f.RuntimeStale = f.RuntimeStale || prior.RuntimeStale
				f.RuntimeScopeUnknown = f.RuntimeScopeUnknown || prior.RuntimeScopeUnknown
				for _, key := range prior.RuntimeTargetKeys {
					f.RuntimeTargetKeys = appendUnique(f.RuntimeTargetKeys, key)
				}
				f.Priority = max(f.Priority, prior.Priority)
				if f.Installed != prior.Installed {
					f.Installed += " / " + prior.Installed
				}
			}
		}
		if repeated {
			kept[position] = f
			continue
		}
		unique[f.ID] = len(kept)
		kept = append(kept, f)
	}
	out.Findings = kept
	attachCoverage(out, s)
	if err := ctx.Err(); err != nil {
		return err
	}
	retainRuntimeEvidence(out, previous, s)
	if err := ctx.Err(); err != nil {
		return err
	}
	carryConfirmedHistory(out, previous, now)
	if err := ctx.Err(); err != nil {
		return err
	}
	sort.Slice(out.Findings, func(i, j int) bool {
		a, b := out.Findings[i], out.Findings[j]
		if a.Priority != b.Priority {
			return a.Priority > b.Priority
		}
		if a.Vulnerability != b.Vulnerability {
			return a.Vulnerability > b.Vulnerability
		}
		return a.ID < b.ID
	})
	out.State = "ready"
	for _, c := range out.Coverage {
		if c.State != "checked" {
			out.State = "partial"
			break
		}
	}
	for _, src := range out.Sources {
		if src.State != "ready" && src.State != "imported" {
			out.State = "partial"
		}
	}
	if len(out.Warnings) > 0 || out.AIPending > 0 || out.AIState == "not_configured" {
		out.State = "partial"
	}
	out.Completed = now
	out.Detail = fmt.Sprintf("已核对 %d 个系统包、%d 项精确依赖；保留 %d 条可追溯记录", out.Packages, out.Dependencies, len(out.Findings))
	if settled := out.Settled.Summary(); settled != nil {
		out.Detail += fmt.Sprintf("；另有 %d 个公告编号按软件包归并", settled.Advisories)
		if settled.Fixed > 0 {
			out.Detail += fmt.Sprintf("；%d 个的修复已包含在安装版本中", settled.Fixed)
		}
		if settled.Minor > 0 {
			out.Detail += fmt.Sprintf("；%d 个被发行版评为影响轻微", settled.Minor)
		}
		if settled.Headers > 0 {
			out.Detail += fmt.Sprintf("；%d 个只涉及内核头文件", settled.Headers)
		}
	}
	return ctx.Err()
}

package hostagent

import (
	"bufio"
	"context"
	"io"
	"os"
	"path"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"time"

	"donghuang/internal/inventory"
)

const webReadBytes = 4 << 20
const webReadLines = 8000

func (a *Agent) readWebLogsAt(ctx context.Context, root string, now time.Time) {
	a.webReadMu.Lock()
	defer a.webReadMu.Unlock()
	if ctx.Err() != nil {
		return
	}
	a.processMu.Lock()
	a.mu.Lock()
	options, snapshot := a.config.Sensors, a.inventory
	sensorBootID := a.sensorBootID
	revision, inventoryGeneration := a.revision, a.inventoryEvidenceGeneration
	base := a.state
	if a.pendingState != nil {
		base = *a.pendingState
	}
	before := make(map[string]LogCursor, len(base.Sensors.Logs))
	for k, v := range base.Sensors.Logs {
		before[k] = v
	}
	ok := (options.WebLogs || options.ServiceLogs) && a.status.StorageOK
	a.mu.Unlock()
	a.processMu.Unlock()
	if !ok {
		return
	}
	// File discovery, open/stat, rotation reads and parsing do not hold either
	// the state lock or the transaction lock. Each source gets both quotas.
	var sources []discoveredLog
	var serviceStats *serviceScanStats
	if options.WebLogs {
		sources = discoverLogs(root, snapshot, options.ManualLogs)
	}
	// Non-HTTP service logs are found by what is inside them, which means
	// reading each candidate's tail. That is a slow scan, not a per-poll one;
	// once a file is recognised it is read on every poll like any other source.
	if options.ServiceLogs {
		if time.Since(a.serviceSourcesChecked) > time.Minute {
			a.serviceSourcesChecked = now
			// Two places, because a service log lives in one of two places in
			// practice: the log directory, or wherever the process itself was
			// told to write. The second pass reads the descriptors the running
			// services hold, which is the only pointer to a panel host's
			// database error log.
			a.serviceSources = discoverServiceLogs(root, now)
			byProcess, stats := discoverServiceLogsByProcess(root, now)
			serviceStats = &stats
			a.serviceSources = mergeServiceSources(a.serviceSources, byProcess)
			// A file already recognised stays followed while it still exists;
			// one quiet minute must not close a log that is being written.
			a.serviceSources = retainServiceSources(root, a.previousServiceSources, a.serviceSources, now)
			a.previousServiceSources = append([]discoveredLog{}, a.serviceSources...)
		}
		sources = mergeServiceSources(sources, a.serviceSources)
	}
	// Document roots named by the running services' own configs. This is what
	// makes the script-write sensor cover panel layouts like /www/wwwroot
	// without the owner having to list them. Refresh when a new inventory is
	// published; also check once a minute for edits within the same listeners.
	var scannedSites []webSurface
	var scannedGaps []string
	rediscover := now.Sub(a.webRootsChecked) >= time.Minute || a.webRootsInventoryGeneration != inventoryGeneration
	if rediscover {
		roots, gaps := discoverWebRoots(ctx, root, snapshot, options.WebRoots)
		// The site map is rebuilt on the same beat because a site added, moved
		// or removed in a panel rewrites one vhost file; waiting for a restart
		// would leave the new site unwatched exactly when it is first attacked.
		surfaces, surfaceGaps := discoverWebSurfaces(ctx, root, snapshot)
		scannedSites = surfaces
		for _, s := range surfaces {
			if s.Root != "" && !stringIn(options.WebRoots, s.Root) && len(roots) < 64 {
				roots = appendString(roots, s.Root)
			}
		}
		sort.Strings(roots)
		a.webRoots.Store(&roots)
		if root == "/" && sensorBootID != "" {
			if err := a.publishAuditCandidates(now, sensorBootID, roots); err != nil {
				gaps = append(gaps, "未能提交站点目录候选，内核覆盖待核验")
			}
		}
		a.webRootGaps.Store(&gaps)
		scannedGaps = surfaceGaps
	}
	health := readAuditHealth(root, now)
	batches := make([]webLogBatch, 0, len(sources))
	if len(sources) > 0 {
		start := int(a.webReadNext % uint64(len(sources)))
		a.webReadNext++
		for i := range sources {
			source := sources[(i+start)%len(sources)]
			cursor, known := before[source.Path]
			batches = append(batches, a.readWebBatch(ctx, root, source, cursor, known, snapshot, now,
				min(1<<20, int64(webReadBytes/len(sources))), min(2000, webReadLines/len(sources))))
			if ctx.Err() != nil {
				return
			}
		}
	}
	// Return idle/error sources' unused allowance to busy ones. The first pass
	// reserves a fair share for everyone; the second still respects global and
	// per-source byte AND line ceilings.
	leftBytes, leftLines := int64(webReadBytes), webReadLines
	for _, b := range batches {
		leftBytes -= b.readBytes
		leftLines -= b.readLines
	}
	for i := range batches {
		b := &batches[i]
		if !b.readable || b.status.State != "backlog" || leftBytes < 16386 || leftLines <= 0 || b.readBytes >= 1<<20 || b.readLines >= 2000 {
			continue
		}
		extra := a.readWebBatch(ctx, root, b.source, b.cursor, true, snapshot, now, min(leftBytes, (1<<20)-b.readBytes), min(leftLines, 2000-b.readLines))
		if ctx.Err() != nil {
			return
		}
		leftBytes -= extra.readBytes
		leftLines -= extra.readLines
		if !extra.readable {
			continue
		}
		b.cursor = extra.cursor
		b.status.Lines += extra.status.Lines
		b.status.Unparsed += extra.status.Unparsed
		b.status.State, b.status.Detail = extra.status.State, extra.status.Detail
		b.events = append(b.events, extra.events...)
		b.oversize += extra.oversize
		b.gaps += extra.gaps
		b.urgent = b.urgent || extra.urgent
		b.readBytes += extra.readBytes
		b.readLines += extra.readLines
	}
	a.processMu.Lock()
	defer a.processMu.Unlock()
	a.mu.Lock()
	base = a.state
	if a.pendingState != nil {
		base = *a.pendingState
	}
	if !a.status.StorageOK || ctx.Err() != nil {
		a.mu.Unlock()
		return
	}
	if a.revision != revision || a.inventoryEvidenceGeneration != inventoryGeneration || !reflect.DeepEqual(before, base.Sensors.Logs) {
		a.mu.Unlock()
		a.webReadConflict(batches)
		return
	}
	lastPersist, hadPending := a.lastCursorPersist, a.pendingState != nil || a.pendingCursor != ""
	state := base
	owned := false // pending input is borrowed too; an aborted batch must not mutate it
	state.Cursor = a.effectiveCursorLocked()
	state.Sensors.Logs = make(map[string]LogCursor, len(before))
	for k, v := range before {
		state.Sensors.Logs[k] = v
	}
	state.Sensors.Clients = make(map[string]ClientObservation, len(base.Sensors.Clients))
	for k, v := range base.Sensors.Clients {
		state.Sensors.Clients[k] = v
	}
	// Recon is a shared map in every copy; a batch that aborts must not have
	// advanced another snapshot's counters.
	state.Sensors.Recon = cloneRecon(base.Sensors.Recon)
	a.mu.Unlock()
	prepare := func() {
		if owned {
			return
		}
		a.mu.Lock()
		full := a.stateCopyLocked(state.Cursor)
		a.mu.Unlock()
		full.Sensors.Logs, full.Sensors.Clients = state.Sensors.Logs, state.Sensors.Clients
		// Recon is advanced in this batch; a rebuilt snapshot that kept only the
		// published map would erase this round's probes and re-alert next round.
		full.Sensors.Recon, full.Sensors.ReconOverflow = state.Sensors.Recon, state.Sensors.ReconOverflow
		full.Sensors.AuditHealth, full.Sensors.AuditLoss = state.Sensors.AuditHealth, state.Sensors.AuditLoss
		full.Sensors.Oversize, full.Sensors.RotationGaps = state.Sensors.Oversize, state.Sensors.RotationGaps
		full.Sensors.CursorEvictions = state.Sensors.CursorEvictions
		full.Sensors.StaleWeb = state.Sensors.StaleWeb
		full.Sensors.WebClientOverflow = state.Sensors.WebClientOverflow
		state, owned = full, true
	}
	urgent := false
	securityEvidence := func() { prepare(); urgent = true }
	if health.State != "active" || !health.Updated.Before(base.Sensors.AuditHealth.Updated) {
		state.Sensors.AuditHealth = health
		if health.Lost != nil {
			state.Sensors.AuditLoss = *health.Lost
		}
	}
	statuses := make([]SensorSourceStatus, 0, len(batches))
	scanners := map[string]bool{}
	var exposureChecks []exposureCheck
	events := []Event{}
	serviceEvents := []Event{}
	for _, b := range batches {
		if ctx.Err() != nil {
			return
		}
		if b.readable {
			state.Sensors.Logs[b.source.Path] = b.cursor
		}
		state.Sensors.Oversize += b.oversize
		state.Sensors.RotationGaps += b.gaps
		urgent = urgent || b.urgent || b.oversize > 0 || b.gaps > 0
		if b.source.Service != "" {
			serviceEvents = append(serviceEvents, b.events...)
		} else {
			events = append(events, b.events...)
		}
		statuses = append(statuses, b.status)
	}
	sort.SliceStable(events, func(i, j int) bool { return events[i].Time.Before(events[j].Time) })
	sites := scannedSites
	if !rediscover {
		if view := a.webSurfaces.Load(); view != nil {
			sites = *view
		}
	}
	siteByLog := map[string]HTTPRequestFacts{}
	correlationEvidence := false
	for _, ev := range events {
		if f := ev.Request; f != nil {
			facts, ok := siteByLog[f.LogPath]
			if !ok {
				facts.LogPath = f.LogPath
				setLogSite(&facts, sites, false)
				siteByLog[f.LogPath] = facts
			}
			f.Site, f.SiteBasis, f.SitePorts = facts.Site, facts.SiteBasis, facts.SitePorts
		}
		if (ev.Category == "untrusted_error_log" || ev.Kind == "web_error_hint") && ev.Pattern != "" {
			// Own the event slice before adding a clue, without marking it urgent.
			// Otherwise the deferred prepare() would discard this batch's clue.
			prepare()
			correlationEvidence = true
		}
		if check := a.applyWebObservation(ev, &state, now, scanners, securityEvidence); check != nil {
			exposureChecks = append(exposureChecks, *check)
		}
	}
	sort.SliceStable(serviceEvents, func(i, j int) bool { return serviceEvents[i].Time.Before(serviceEvents[j].Time) })
	for _, ev := range serviceEvents {
		a.applyServiceObservation(ev, &state, now, securityEvidence)
	}
	sort.Slice(statuses, func(i, j int) bool { return statuses[i].Path < statuses[j].Path })
	for key, client := range state.Sensors.Clients {
		if now.Sub(client.LastSeen) > 30*time.Minute {
			delete(state.Sensors.Clients, key)
		}
	}
	for key, w := range state.Sensors.WebErrors {
		if now.Sub(w.LastSeen) > 30*time.Minute {
			delete(state.Sensors.WebErrors, key)
		}
	}
	// Recon keeps its own, longer window; a source that stops is forgotten so
	// memory returns to baseline instead of growing with the host's uptime.
	pruneRecon(&state.Sensors, now)
	a.detector.pruneReplies(now)
	activePaths := map[string]bool{}
	for _, source := range sources {
		activePaths[source.Path] = true
	}
	trimLogCursors(&state.Sensors, activePaths)
	a.mu.Lock()
	changedInputs := a.revision != revision || a.inventoryEvidenceGeneration != inventoryGeneration
	a.mu.Unlock()
	if ctx.Err() != nil {
		return
	}
	if changedInputs {
		a.webReadConflict(batches)
		return
	}
	urgent = urgent || len(scanners) > 0 || state.Sensors.CursorEvictions != base.Sensors.CursorEvictions || state.Sensors.AuditLoss != base.Sensors.AuditLoss || webAuditHealthChanged(base.Sensors.AuditHealth, state.Sensors.AuditHealth)
	changed := urgent || correlationEvidence || state.Sensors.WebClientOverflow != base.Sensors.WebClientOverflow || webSemanticChanged(base.Sensors, state.Sensors) || !reflect.DeepEqual(state.Sensors.AuditHealth, base.Sensors.AuditHealth)
	due := evidenceCheckpointDue(now, lastPersist, a.bulkCheckpointInterval())
	if changed {
		prepare()
		if urgent || due {
			reason := saveWebBatchCheckpoint
			if urgent {
				reason = saveWebBatchUrgent
			}
			if a.commitEvidenceFor(reason, state, now) != nil {
				return
			}
			for _, check := range exposureChecks {
				a.queueExposureCheck(check)
			}
		} else {
			a.mu.Lock()
			a.pendingState, a.pendingCursor = &state, state.Cursor
			a.mu.Unlock()
		}
	} else if due && hadPending {
		prepare()
		if a.commitEvidenceFor(saveWebBatchCheckpoint, state, now) != nil {
			return
		}
	}
	a.mu.Lock()
	if serviceStats != nil {
		a.serviceScan = *serviceStats
	}
	a.publishWebSourcesLocked(statuses, scannedSites, scannedGaps, rediscover)
	a.mu.Unlock()
	// Any candidate forces a successful durable commit above, even if its
	// threshold was reached using an earlier pending client window.
	a.autoBlockWebSources(ctx, scanners, now)
	if rediscover {
		a.webRootsChecked = now
		a.webRootsInventoryGeneration = inventoryGeneration
		a.lookAtNewSites(now)
	}
}

func (a *Agent) publishWebSourcesLocked(statuses []SensorSourceStatus, sites []webSurface, gaps []string, rediscover bool) {
	changed := webSourcesChanged(a.sensorSources, statuses)
	a.sensorSources = statuses
	previous := a.webSurfaces.Load()
	if rediscover || changed && previous != nil {
		if !rediscover {
			sites = *previous
		}
		view := coverageOf(sites, statuses)
		if previous == nil || !reflect.DeepEqual(*previous, view) {
			a.webSurfaces.Store(&view)
			changed = true
		}
	}
	if rediscover {
		priorGaps := a.webSurfaceGaps.Load()
		if priorGaps == nil || !reflect.DeepEqual(*priorGaps, gaps) {
			a.webSurfaceGaps.Store(&gaps)
			changed = true
		}
	}
	if changed {
		a.assetRevision++
		a.touchReadModelLocked()
	}
}

func (a *Agent) webReadConflict(batches []webLogBatch) {
	statuses := make([]SensorSourceStatus, 0, len(batches))
	for _, b := range batches {
		s := b.status
		s.State, s.Detail = "backlog", "读取期间配置、资产或日志水位变化；本批未提交，下轮从有效水位重读"
		statuses = append(statuses, s)
	}
	sort.Slice(statuses, func(i, j int) bool { return statuses[i].Path < statuses[j].Path })
	a.mu.Lock()
	a.publishWebSourcesLocked(statuses, nil, nil, false)
	a.mu.Unlock()
}

func (a *Agent) applyWebObservation(ev Event, state *State, now time.Time, scanners map[string]bool, securityEvidence func()) *exposureCheck {
	if ev.Category == "untrusted_error_log" || ev.Kind == "web_error_hint" {
		// Suspicious error text is a correlation clue, never urgent evidence.
		// Ordinary business errors do not enter the retained event stream.
		if ev.Pattern != "" {
			a.mu.Lock()
			a.addObservationLocked(state, ev, "")
			a.mu.Unlock()
		}
		return nil
	}
	// Do not compress old backlog into a fresh one-minute blocking window.
	if ev.Time.After(now.Add(time.Minute)) || now.Sub(ev.Time) > 5*time.Minute {
		state.Sensors.StaleWeb++
		a.recordDelayedWeb(ev, state, securityEvidence)
		return nil
	}
	key := sensorID(ev.Source, strings.Join(ev.AssetIDs, ","), strconv.Itoa(int(ev.Port)))
	client := state.Sensors.Clients[key]
	if ev.Time.Before(client.Window) {
		state.Sensors.StaleWeb++
		a.recordDelayedWeb(ev, state, securityEvidence)
		return nil
	}
	if ev.Time.Sub(client.Window) > time.Minute {
		client.Window = ev.Time
		client.Requests, client.Errors, client.Probes = 0, 0, 0
		client.LoginFailures, client.LoginAlerted = 0, false
		client.ErrorAlerted = false
	}
	client.Source, client.Port, client.AssetIDs, client.LastSeen, client.LastStatus = ev.Source, ev.Port, ev.AssetIDs, now, ev.HTTPStatus
	client.Requests++
	family, errorRaised := observeWebErrorWindow(&state.Sensors, ev, now)
	if ev.HTTPStatus >= 400 {
		client.Errors++
	}
	if ev.Kind == "web_probe" {
		client.Probes++
	}
	if (ev.HTTPStatus == 401 || ev.HTTPStatus == 403) && loginPath.MatchString(ev.Path) {
		client.LoginFailures++
	}
	if len(state.Sensors.Clients) < 1024 || state.Sensors.Clients[key].Source != "" {
		state.Sensors.Clients[key] = client
	} else {
		state.Sensors.WebClientOverflow++
	}
	level := ""
	if u, ok := uploadRequestEvidence(ev); ok {
		securityEvidence()
		a.mu.Lock()
		a.addObservationLocked(state, u, "")
		a.correlateUploadLocked(state, u, now)
		a.mu.Unlock()
	}
	if ev.Kind == "web_probe" {
		level = "medium"
	} else if (ev.HTTPStatus == 401 || ev.HTTPStatus == 403) && loginPath.MatchString(ev.Path) && client.LoginFailures >= loginFailureBurst && !client.LoginAlerted {
		ev.Kind, ev.Pattern, ev.Summary = "web_login_failure", "login_failure_burst", "同一来源一分钟内多次登录失败；像程序在猜密码，不是人输错了几次"
		level = "medium"
		client.LoginAlerted = true
		if stored := state.Sensors.Clients[key]; stored.Source != "" {
			stored.LoginAlerted = true
			state.Sensors.Clients[key] = stored
		}
	} else if errorRaised {
		ev.Kind, ev.Pattern, ev.Summary = "web_error_burst", family, webErrorSummary(family)
		level = "medium"
		client.ErrorAlerted = true
		if stored := state.Sensors.Clients[key]; stored.Source != "" {
			stored.ErrorAlerted = true
			state.Sensors.Clients[key] = stored
		}
	}
	if level != "" {
		securityEvidence()
		a.mu.Lock()
		previousUrgent := a.urgentEvidence
		a.addObservationLocked(state, ev, level)
		a.urgentEvidence = previousUrgent
		a.mu.Unlock()
	}
	// A bounded response-size observation is informational, never attack proof.
	if probe, raised := a.detector.observeReply(ev, now); raised {
		securityEvidence()
		a.mu.Lock()
		previousUrgent := a.urgentEvidence
		a.addObservationLocked(state, probe, "low")
		a.urgentEvidence = previousUrgent
		a.mu.Unlock()
	}
	// The long window runs on every line, not only on lines that already look
	// bad. A slow scanner never sends one that does.
	if recon, raised := a.observeRecon(ev, state, now); raised {
		securityEvidence()
		a.mu.Lock()
		previousUrgent := a.urgentEvidence
		if ev.Sensor == "web_log" && ev.ID != "" && ev.HTTPStatus >= 100 && ev.HTTPStatus <= 599 {
			recon.CausalIDs = []string{ev.ID}
			if level == "" {
				sample := ev
				sample.Kind = "web_access"
				sample.Category = "recon_sample"
				sample.Summary = "触发本次汇总的访问日志样本，不代表整个窗口"
				a.addObservationLocked(state, sample, "")
			}
		}
		severity := "high"
		if recon.Pattern == "recon_slow" || recon.Pattern == "recon_sustained" {
			severity = "medium"
		}
		a.addObservationLocked(state, recon, severity)
		a.urgentEvidence = previousUrgent
		a.mu.Unlock()
		if recon.Kind == "web_honeypot" || webReconBlockable(&Alert{Kind: recon.Kind, Pattern: recon.Pattern}) {
			scanners[recon.Source] = true
		}
	}
	// A decoy hit needs no share-of-traffic check: the path itself only exists
	// in attack wordlists, so there is no ordinary visitor to protect from
	// blocking. It is still subject to the same protected-source and
	// enforce-mode gates as every other automatic block.
	if ev.Kind == "web_honeypot" || ev.Kind == "web_probe" && webProbeBlockable(client) {
		scanners[ev.Source] = true
	}
	// A request for a sensitive path that the site did not refuse is a
	// question worth answering properly. The answer decides whether this is a
	// scanner being turned away or data leaving the host, and the two need
	// completely different responses. Queued, never done inline: the site may
	// be slow, and the log reader must not wait on it.
	if level != "" && ev.Kind == "web_probe" && ev.Pattern == "sensitive_probe_path" && ev.Method == "GET" && ev.Category == "" {
		if ev.HTTPStatus >= 200 && ev.HTTPStatus < 300 && len(ev.AssetIDs) == 1 && ev.Port != 0 && ev.ID != "" {
			return &exposureCheck{EventID: ev.ID, AssetID: ev.AssetIDs[0], Port: ev.Port, Host: ev.VHost, Path: ev.Path, Source: ev.Source, Seen: ev.Time}
		}
	}
	return nil
}

func (a *Agent) recordDelayedWeb(ev Event, state *State, securityEvidence func()) {
	if ev.Kind != "web_probe" && ev.Kind != "web_honeypot" {
		return
	}
	securityEvidence()
	ev.Category = "delayed_log"
	ev.Summary = "延迟日志包含 Web 探测特征，未参与实时速率判定或自动封禁"
	if ev.Kind == "web_honeypot" {
		// Still not an enforcement trigger: the request happened outside the
		// window this agent can judge, and acting now would punish whoever
		// holds that address today for traffic that may be hours old.
		ev.Summary = "延迟日志里有请求碰了攻击专用路径，未参与实时判定或自动封禁"
	}
	ev.Detail += "；日志时间超出当前检测窗口，保留历史证据，不能据此确认当前入侵"
	a.mu.Lock()
	previousUrgent := a.urgentEvidence
	a.addObservationLocked(state, ev, "info")
	a.urgentEvidence = previousUrgent
	a.mu.Unlock()
}

// Only source-local data is staged. Events are parsed outside processMu; client
// windows, alerts and enforcement are evaluated against the latest state later.
type webLogBatch struct {
	source    discoveredLog
	before    LogCursor
	known     bool
	cursor    LogCursor
	status    SensorSourceStatus
	events    []Event
	oversize  uint64
	gaps      uint64
	urgent    bool
	readable  bool
	readBytes int64
	readLines int
}

func (a *Agent) readWebBatch(ctx context.Context, root string, source discoveredLog, cursor LogCursor, known bool, snapshot inventory.Snapshot, now time.Time, byteLimit int64, lineLimit int) webLogBatch {
	b := webLogBatch{source: source, before: cursor, known: known, cursor: cursor,
		status: SensorSourceStatus{Path: source.Path, State: "active", AssetIDs: source.Assets, Service: source.Service, LastRead: now}}
	if source.Error != "" {
		b.status.State, b.status.Detail = "error", source.Error
		return b
	}
	if ctx.Err() != nil {
		return b
	}
	if a.webReadProbe != nil {
		a.webReadProbe()
	}
	fs, err := os.OpenRoot(root)
	if err != nil {
		b.status.State, b.status.Detail = "error", err.Error()
		return b
	}
	defer fs.Close()
	file, err := fs.OpenFile(strings.TrimPrefix(source.Path, "/"), behaviorReadFlags, 0)
	if err != nil {
		b.status.State, b.status.Detail = "error", err.Error()
		return b
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		b.status.State, b.status.Detail = "error", "日志来源不是可读普通文件"
		return b
	}
	b.readable = true
	identity := sensorFileIdentity(info)
	if !known {
		b.urgent = true
		b.cursor = LogCursor{Identity: identity, Offset: info.Size()}
		b.status.Detail = "首次发现，从当前文件末尾建立基线"
		if b.source.Service != "" && b.source.SampleOffset > 0 {
			// The lines that identified this file as a service log are the ones
			// that matter. Starting at EOF would throw away the burst that made
			// the file recognisable in the first place.
			offset := b.source.SampleOffset
			if offset > info.Size() {
				offset = info.Size()
			}
			b.cursor.Offset = offset
			b.status.Detail = "首次发现，从识别出该服务日志的那段内容开始读取"
		}
	}
	remaining, lines := byteLimit, lineLimit
	if known && b.cursor.Identity != identity {
		b.urgent = true
		// A previous generation owns the source allowance until it is drained.
		found, drained := false, false
		folder, e := fs.Open(strings.TrimPrefix(path.Dir(source.Path), "/"))
		if e == nil {
			entries, _ := folder.ReadDir(128)
			folder.Close()
			for _, entry := range entries {
				if ctx.Err() != nil {
					return b
				}
				if (!strings.HasPrefix(entry.Name(), path.Base(source.Path)+".") && !strings.HasPrefix(entry.Name(), path.Base(source.Path)+"-")) || entry.Type()&os.ModeSymlink != 0 {
					continue
				}
				prior, e := fs.OpenFile(strings.TrimPrefix(path.Join(path.Dir(source.Path), entry.Name()), "/"), behaviorReadFlags, 0)
				if e != nil {
					continue
				}
				st, e := prior.Stat()
				if e == nil && st.Mode().IsRegular() && sensorFileIdentity(st) == b.cursor.Identity {
					found = true
					b.readChunk(ctx, prior, snapshot, now, &remaining, &lines, true)
					latest, statErr := prior.Stat()
					drained = statErr == nil && b.cursor.Offset >= latest.Size()
				}
				prior.Close()
				if found {
					break
				}
			}
		}
		if found && !drained {
			b.status.State, b.status.Detail = "backlog", "先续读轮转前文件，下轮继续"
			return b
		}
		if !found {
			b.gaps++
			b.status.Detail = "旧轮转文件未能完整续读，请核对日志保留"
		}
		b.cursor = LogCursor{Identity: identity, Generation: b.cursor.Generation + 1}
	}
	if b.cursor.PrefixLength > 0 {
		prefix := make([]byte, b.cursor.PrefixLength)
		n, _ := file.ReadAt(prefix, 0)
		if n != b.cursor.PrefixLength || sensorID(string(prefix)) != b.cursor.Prefix {
			b.urgent = true
			b.gaps++
			b.cursor = LogCursor{Identity: identity, Generation: b.cursor.Generation + 1}
			b.status.Detail = "检测到截断或重写，从新内容继续"
		}
	}
	if info.Size() < b.cursor.Offset {
		b.urgent = true
		b.gaps++
		b.cursor = LogCursor{Identity: identity, Generation: b.cursor.Generation + 1}
		b.status.Detail = "检测到日志截断"
	}
	b.readChunk(ctx, file, snapshot, now, &remaining, &lines, false)
	if b.cursor.PrefixLength == 0 && info.Size() > 0 {
		prefix := make([]byte, min(info.Size(), 128))
		n, _ := file.ReadAt(prefix, 0)
		b.cursor.PrefixLength, b.cursor.Prefix = n, sensorID(string(prefix[:n]))
	}
	if st, e := file.Stat(); e == nil && b.cursor.Offset < st.Size() && b.status.State == "active" {
		b.status.State, b.status.Detail = "backlog", "达到本来源读取额度，下轮从已检查水位继续"
	}
	return b
}

func (b *webLogBatch) readChunk(ctx context.Context, file *os.File, snapshot inventory.Snapshot, now time.Time, remaining *int64, lines *int, retired bool) {
	if *remaining <= 0 || *lines <= 0 {
		return
	}
	allowance := *remaining
	counted := &webCountedReader{reader: io.NewSectionReader(file, b.cursor.Offset, allowance)}
	defer func() {
		b.readBytes += counted.bytes
		*remaining = allowance - counted.bytes
	}()
	reader := bufio.NewReader(counted)
	for *lines > 0 && ctx.Err() == nil {
		start := b.cursor.Offset
		raw, err := reader.ReadBytes('\n')
		if len(raw) == 0 {
			break
		}
		if raw[len(raw)-1] != '\n' && len(raw) <= 16384 && !b.cursor.Dropping {
			if st, e := file.Stat(); retired && err == io.EOF && e == nil && b.cursor.Offset+int64(len(raw)) >= st.Size() {
				// A retired generation's short unterminated tail cannot keep the
				// live file blind forever. Do not parse it as a verified record.
				b.cursor.Offset += int64(len(raw))
				*remaining -= int64(len(raw))
				b.gaps++
				b.urgent = true
				b.status.Detail = "旧轮转文件残行不完整，已记录覆盖缺口"
			}
			break // incomplete line: the next batch starts at this same offset
		}
		b.cursor.Offset += int64(len(raw))
		*remaining -= int64(len(raw))
		*lines--
		b.readLines++
		if len(raw) > 16384 || b.cursor.Dropping {
			if !b.cursor.Dropping {
				b.oversize++
			}
			b.cursor.Dropping = raw[len(raw)-1] != '\n'
			if err != nil {
				break
			}
			continue
		}
		if b.source.Service != "" {
			// A service log holds far more than authentication: startup banners,
			// query noise, mail queue churn. Only the lines a parser recognises
			// become evidence; everything else is counted as unparsed and
			// dropped, which is the honest reading of "this file is mostly not
			// about who logged in".
			parsed, ok := parseServiceLine(raw, b.source.Service, now)
			if !ok {
				b.status.Unparsed++
			} else {
				b.status.Lines++
				ev := serviceEvent(parsed, b.source.Path)
				ev.AssetIDs = append([]string{}, b.source.Assets...)
				ev.ID = sensorID("svc", b.source.Path, b.cursor.Identity, strconv.Itoa(b.cursor.Generation), strconv.FormatInt(start, 10), ev.ID)
				ev.Detail += "；日志：" + b.source.Path
				b.events = append(b.events, ev)
			}
			if err != nil {
				break
			}
			continue
		}
		ev, ok := parseWebLine(raw, b.source.Format, now)
		if !ok {
			b.status.Unparsed++
			if b.source.Format != "error" && b.status.Lines == 0 {
				b.status.State, b.status.Detail = "format_unrecognized", "日志行不符合 common/combined 或支持的 JSON 字段，请核对格式"
			}
		} else {
			b.status.Lines++
			if ev.Category != "self_check" {
				ev.AssetIDs = resolveLogAssets(b.source, ev, snapshot)
				if len(ev.AssetIDs) == 0 {
					b.status.State, b.status.Detail = "ambiguous", "无法从当前日志确定唯一监听端口；请核对日志映射"
				} else if ev.Port == 0 {
					for _, asset := range snapshot.Assets {
						if asset.ID == ev.AssetIDs[0] {
							ev.Port = asset.Port
							break
						}
					}
				}
				ev.ID = sensorID("web", b.source.Path, b.cursor.Identity, strconv.Itoa(b.cursor.Generation), strconv.FormatInt(start, 10), ev.Hash)
				ev.Detail += "；日志：" + b.source.Path + "；源地址来自服务日志，未采信转发头"
				if ev.Request != nil {
					ev.Request.LogPath = b.source.Path
				}
				b.events = append(b.events, ev)
			}
		}
		if err != nil {
			break
		}
	}
}

type webCountedReader struct {
	reader io.Reader
	bytes  int64
}

func (r *webCountedReader) Read(p []byte) (int, error) {
	n, err := r.reader.Read(p)
	r.bytes += int64(n)
	return n, err
}

package hostagent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"donghuang/internal/inventory"
)

func sensorID(parts ...string) string {
	s := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(s[:16])
}
func appendString(v []string, s string) []string {
	if s != "" && !stringIn(v, s) {
		return append(v, s)
	}
	return v
}

// auditRecordMetadataRow reads the record already decoded by parseJournal.
// The same bytes used to be decoded here and again in the audit observer, so
// every audit line was unmarshalled into a map three times.
func auditRecordMetadataRow(row map[string]json.RawMessage) (bool, time.Time) {
	field := func(key string) string { var s string; _ = json.Unmarshal(row[key], &s); return s }
	us, _ := strconv.ParseInt(field("__REALTIME_TIMESTAMP"), 10, 64)
	var at time.Time
	if us > 0 {
		at = time.UnixMicro(us)
	}
	if field("_TRANSPORT") != "audit" {
		return false, at
	}
	switch field("_AUDIT_TYPE_NAME") {
	case "SYSCALL", "PATH", "CWD", "EXECVE", "SOCKADDR", "PROCTITLE":
		return true, at
	}
	return false, at
}

func auditRecordMetadata(line []byte) (bool, time.Time) {
	var row map[string]json.RawMessage
	if json.Unmarshal(line, &row) != nil {
		return false, time.Time{}
	}
	return auditRecordMetadataRow(row)
}

func (a *Agent) InitSensors(root string) error {
	a.processMu.Lock()
	defer a.processMu.Unlock()
	a.mu.Lock()
	previousRoot, previousLocal := a.sensorRoot, a.localProbes
	previousBootID, previousBootTime := a.sensorBootID, a.sensorBootTime
	a.sensorRoot = root
	// Only the real host has services worth asking; a test or a fixture has
	// a directory standing in for one.
	a.localProbes = root == "/"
	if b, e := sensorRead(root, "/proc/sys/kernel/random/boot_id", 128); e == nil {
		a.sensorBootID = strings.ReplaceAll(strings.TrimSpace(string(b)), "-", "")
	}
	if b, e := sensorRead(root, "/proc/stat", 128<<10); e == nil {
		for _, line := range strings.Split(string(b), "\n") {
			f := strings.Fields(line)
			if len(f) == 2 && f[0] == "btime" {
				v, e := strconv.ParseInt(f[1], 10, 64)
				if e == nil {
					a.sensorBootTime = time.Unix(v, 0)
				}
			}
		}
	}
	now := time.Now().UTC()
	if persistedAt, unchanged := a.consumeSensorInitializationProofLocked(now); unchanged {
		if a.sensorRoot != previousRoot || a.localProbes != previousLocal || a.sensorBootID != previousBootID || !a.sensorBootTime.Equal(previousBootTime) {
			a.touchReadModelLocked()
		}
		// This is the actual earlier durable checkpoint, not a newly claimed write.
		a.lastCursorPersist = persistedAt
		a.mu.Unlock()
		// Keep the original current-time attention/correlation side effects without
		// cloning or rewriting the already-durable unchanged State.
		a.refreshAttentionClock(context.Background(), now)
		a.requestCorrelationRefresh()
		return nil
	}
	state := a.stateCopyLocked(a.effectiveCursorLocked())
	if !state.Sensors.Initialized {
		state.Sensors.Initialized = true
		if a.config.Sensors.LearningSeconds > 0 {
			state.Sensors.LearningUntil = time.Now().UTC().Add(time.Duration(a.config.Sensors.LearningSeconds) * time.Second)
		}
	}
	a.mu.Unlock()
	return a.commitEvidenceFor(saveAuditSensor, state, time.Now())
}

// Only native audit transport is accepted. Payload strings cannot claim kernel
// provenance. argv is discarded except for a bounded script filename.
func (a *Agent) observeAuditLocked(line []byte, state *State, now time.Time) bool {
	var row map[string]json.RawMessage
	if json.Unmarshal(line, &row) != nil {
		return false
	}
	return a.observeAuditRowLocked(row, line, state, now)
}

// observeAuditRowLocked takes the record parseJournal already decoded. The raw
// bytes come along only for the per-record digest.
func (a *Agent) observeAuditRowLocked(row map[string]json.RawMessage, line []byte, state *State, now time.Time) bool {
	if !state.Sensors.Initialized {
		return false
	}
	value := func(key string) string { var s string; _ = json.Unmarshal(row[key], &s); return s }
	if value("_TRANSPORT") != "audit" {
		return false
	}
	kind, id, boot := value("_AUDIT_TYPE_NAME"), value("_AUDIT_ID"), value("_BOOT_ID")
	if id == "" || len(id) > 128 || len(boot) != 32 {
		return false
	}
	if a.sensorBootID != "" && boot != a.sensorBootID {
		return false
	}
	switch kind {
	case "SYSCALL", "PATH", "CWD", "SOCKADDR", "EXECVE", "PROCTITLE":
	default:
		return false
	}
	// The sweep is per-record-group bookkeeping, not per line: walking up to
	// 1024 assemblies on every audit line was pure overhead, and the ten
	// second expiry is unaffected by checking it once a second.
	if now.Sub(a.auditPrunedAt) >= time.Second {
		a.auditPrunedAt = now
		for k, v := range state.Sensors.Audit {
			if now.Sub(v.Updated) > 10*time.Second {
				a.reportLateShellLocked(state, k, &v, now)
				delete(state.Sensors.Audit, k)
			}
		}
	}
	key := sensorID(boot, id)
	r, exists := state.Sensors.Audit[key]
	// PROCTITLE marks the end of the kernel syscall record group. Its command
	// bytes are never read or retained. Completed assemblies may leave the
	// bounded parent cache without discarding their already-recorded evidence.
	if kind == "PROCTITLE" {
		if exists {
			a.reportLateShellLocked(state, key, &r, now)
			r.Complete = true
			r.Updated = now
			state.Sensors.Audit[key] = r
		}
		return exists
	}
	if !exists && len(state.Sensors.Audit) >= 1024 {
		oldestKey := ""
		var oldest time.Time
		for candidate, record := range state.Sensors.Audit {
			if record.Complete && (oldestKey == "" || record.Updated.Before(oldest)) {
				oldestKey = candidate
				oldest = record.Updated
			}
		}
		if oldestKey != "" {
			delete(state.Sensors.Audit, oldestKey)
		} else {
			state.Sensors.Incomplete++
			return true
		}
	}
	if !exists {
		r.BootID = boot
		us, _ := strconv.ParseInt(value("__REALTIME_TIMESTAMP"), 10, 64)
		r.Time = time.UnixMicro(us).UTC()
		if us <= 0 || now.Sub(r.Time) > 5*time.Minute || r.Time.After(now.Add(time.Minute)) {
			state.Sensors.StaleAudit++
			return true
		}
	}
	msg := value("MESSAGE")
	if len(msg) > 16384 {
		return false
	}
	// The kernel writes a plain string in quotes and any other in hexadecimal
	// without them. A file that is merely named 2F746D70 is not /tmp.
	fields, literal := map[string]string{}, map[string]bool{}
	for _, m := range auditField.FindAllStringSubmatch(msg, -1) {
		fields[m[1]], literal[m[1]] = m[2], true
	}
	for _, m := range auditBareField.FindAllStringSubmatch(msg, -1) {
		if _, ok := fields[m[1]]; !ok {
			literal[m[1]] = strings.HasPrefix(m[2], `"`)
			fields[m[1]] = strings.Trim(m[2], `"`)
		}
	}
	field := func(k string) string {
		v := value("_AUDIT_FIELD_" + strings.ToUpper(k))
		if v == "" {
			v = fields[k]
		}
		plain := literal[k] || strings.HasPrefix(v, `"`)
		if strings.HasPrefix(v, `"`) {
			if decoded, e := strconv.Unquote(v); e == nil {
				v = decoded
			}
		}
		switch k {
		case "name", "cwd", "exe", "a1", "a2", "a3":
			if b, e := hex.DecodeString(v); !plain && e == nil && len(b) > 0 && b[0] == '/' {
				v = string(b)
			}
		}
		return v
	}
	switch kind {
	case "SYSCALL":
		r.Key = field("key")
		if !strings.HasPrefix(r.Key, "donghuang_") {
			delete(state.Sensors.Audit, key)
			return true
		}
		r.PID, _ = strconv.Atoi(value("_PID"))
		r.PPID, _ = strconv.Atoi(value("_PPID"))
		r.UID = value("_UID")
		r.LoginUID = value("_AUDIT_LOGINUID")
		r.Exe = value("_EXE")
		if r.Exe == "" {
			r.Exe = field("exe")
		}
		r.Success = field("success") == "yes"
		arch, syscall := field("arch"), field("syscall")
		r.Type = "unknown"
		if r.Key == "donghuang_identity" || r.Key == "donghuang_privilege" || r.Key == "donghuang_remote_access" || r.Key == "donghuang_persistence" || r.Key == "donghuang_web_write" {
			r.Type = "write"
		}
		if arch == "c000003e" && (syscall == "59" || syscall == "322") || arch == "c00000b7" && (syscall == "221" || syscall == "281") {
			r.Type = "exec"
		}
		if arch == "c000003e" && syscall == "42" || arch == "c00000b7" && syscall == "203" {
			r.Type = "connect"
		}
		r.Chain = processChain(a.sensorRoot, r.PPID)
		if len(r.Chain) == 0 {
			var parent AuditRecord
			for _, candidate := range state.Sensors.Audit {
				if candidate.BootID == boot && candidate.PID == r.PPID && candidate.Type == "exec" && candidate.Success && !candidate.Time.After(r.Time) && candidate.Time.After(parent.Time) {
					parent = candidate
				}
			}
			r.Chain = append([]ProcessEvidence{}, parent.Chain...)
		}
		self := ProcessEvidence{PID: r.PID, PPID: r.PPID, UID: r.UID, Executable: r.Exe}
		if live, e := readProcessEvidence(a.sensorRoot, r.PID); e == nil && strings.TrimSuffix(live.Executable, " (deleted)") == strings.TrimSuffix(r.Exe, " (deleted)") && live.UID == r.UID {
			self.StartTicks, self.Unit, self.Tool = live.StartTicks, live.Unit, live.Tool
		}
		r.Chain = append([]ProcessEvidence{self}, r.Chain...)
		for k, proof := range state.Sensors.Tools {
			if proof.BootID != boot || now.Sub(proof.Updated) > 24*time.Hour || r.Type == "exec" && r.Success && proof.Process.PID == r.PID {
				delete(state.Sensors.Tools, k)
			}
		}
		enrichProcessTools(state.Sensors, r.Chain, boot)
		r.Operation = maintenanceOperation(r.Chain, r.LoginUID)
		if !scriptInterpreter(r.Exe) {
			r.Script = ""
		}
		terminal := value("_TTY")
		a.observePaceLocked(state, r, key, value("_AUDIT_SESSION"), terminal != "" && terminal != "(none)", now)
	case "PATH":
		name := field("name")
		if name != "" && len(name) < 1024 && name != "(null)" && len(r.Paths) < 16 {
			r.Paths = appendString(r.Paths, name)
		}
	case "CWD":
		r.CWD = field("cwd")
	case "EXECVE":
		candidate := field("a1")
		if (r.Exe == "" || scriptInterpreter(r.Exe)) && strings.HasPrefix(candidate, "/") && len(candidate) < 1024 && !strings.ContainsAny(candidate, "\x00\r\n") {
			r.Script = candidate
		}
		r.Mail = mailCommand(field("argc"), candidate, field("a2"), field("a3"))
	case "SOCKADDR":
		r.Address, r.Port = parseAuditSocket(field("saddr"))
	}
	if r.Type == "exec" && r.Success && (r.Exe == "/usr/bin/node" || r.Exe == "/usr/local/bin/node") && trustedNPMCLI(a.sensorRoot, r.Script) && len(r.Chain) > 0 && r.Chain[0].StartTicks != "" {
		pr := r.Chain[0]
		pr.Tool = "npm"
		pr.ToolEvidence = key
		r.Chain[0] = pr
		if len(state.Sensors.Tools) >= 256 {
			oldKey := ""
			var at time.Time
			for k, v := range state.Sensors.Tools {
				if oldKey == "" || v.Updated.Before(at) {
					oldKey = k
					at = v.Updated
				}
			}
			delete(state.Sensors.Tools, oldKey)
		}
		state.Sensors.Tools[strconv.Itoa(pr.PID)+":"+pr.StartTicks] = ToolEvidence{Process: pr, BootID: boot, Updated: now}
		r.Operation = maintenanceOperation(r.Chain, r.LoginUID)
	}
	if r.Type == "exec" && r.Success && r.Operation == "" {
		r.Operation = buildOperation(a.sensorRoot, r.Chain)
	}
	if r.PID > 0 && len(r.Exe) < 1024 {
		assets := a.chainAssetsLocked(r.Chain, r.Time)
		if len(assets) > 0 {
			r.Operation = ""
		}
		if kind == "SYSCALL" {
			a.addObservationLocked(state, Event{ID: key, AuditID: boot + ":" + id, Time: r.Time, Kind: "audit_record", Sensor: "auditd", Source: "local", PID: r.PID, PPID: r.PPID, UID: r.UID, Path: r.Exe, Hash: sensorID(string(line)), ProcessChain: r.Chain, Summary: "内核审计系统调用元数据", Detail: "系统调用类别：" + r.Type}, "")
		}
		found := auditFinding{a: a, state: state, record: &r, key: key, auditID: boot + ":" + id, assets: assets, now: now}
		emit := found.emit
		if r.Type == "exec" && r.Success {
			if kind != "SYSCALL" {
				// What the shell was started for comes with the next record.
				found.shell()
			}
			if r.Script != "" && (strings.HasPrefix(r.Script, "/tmp/") || strings.HasPrefix(r.Script, "/var/tmp/") || strings.HasPrefix(r.Script, "/dev/shm/")) {
				if selfUpdateTree(r.Script) {
					emit("self-update-script", "maintenance_change", "东皇钟更新程序在解压目录里执行安装脚本", "info", r.Script)
				} else if packageScriptlet(r.Script) {
					emit("package-script", "maintenance_change", "软件包安装脚本在临时目录里运行", "info", r.Script)
				} else {
					emit("script", "temporary_script", "进程执行了临时目录中的脚本", "high", r.Script)
				}
			}
			if strings.HasPrefix(r.Exe, "/tmp/") || strings.HasPrefix(r.Exe, "/var/tmp/") || strings.HasPrefix(r.Exe, "/dev/shm/") {
				if selfUpdatePath(r.Exe) {
					// Our own updater runs the unpacked binary from its private
					// temp directory to check it. Recorded, but as what it is.
					emit("self-update", "maintenance_change", "东皇钟更新程序在执行新版本做启动检查", "info", r.Exe)
				} else {
					emit("temporary", "suspicious_process", "进程执行了临时目录中的程序", "high", r.Exe)
				}
			}
			if r.Operation != "" {
				emit("operation", "maintenance_change", "检测到有父进程证据的包管理或服务维护操作", "info", r.Exe)
			}
		}
		if r.Type == "connect" && r.Address != "" && len(assets) > 0 {
			ip, err := netip.ParseAddr(r.Address)
			if err == nil && !ip.IsLoopback() && !ip.IsUnspecified() {
				emit("connect", "web_egress", "Web 服务向非回环目标发起连接；需核对预期依赖，连接尝试不等于成功", a.egressSeverityLocked(r.Chain, assets, ip, r.Port), r.Exe)
			}
		}
		if r.Type == "write" && r.Success {
			for _, p := range r.Paths {
				if !strings.HasPrefix(p, "/") {
					if r.CWD == "" {
						continue
					}
					p = path.Join(r.CWD, p)
				}
				p = path.Clean(p)
				if strings.HasPrefix(p, "/etc/") || strings.HasPrefix(p, "/var/spool/cron/") || strings.HasSuffix(p, "/authorized_keys") {
					if len(state.Sensors.PathActors) < 4096 {
						op := r.Operation
						if op == "" && len(assets) == 0 {
							op = deploymentOperation(state.Sensors, r.Chain, p, now)
						}
						if strings.HasSuffix(p, "/authorized_keys") {
							op = ""
						}
						state.Sensors.PathActors[p] = PathActor{Time: r.Time, Operation: op, EvidenceID: sensorID("audit", key, "path:"+p), PID: r.PID, Exe: r.Exe, Chain: r.Chain}
					}
					emit("path:"+p, "audit_path", "审计记录了持久化路径写入或属性变化", "", p)
				}
				if a.webScriptPathLocked(p) || (isSiteScript(p) && auditCoversRoot(state.Sensors.AuditHealth, p)) {
					emit("web:"+p, "web_script_write", "Web 目录内脚本新增、修改或权限发生变化", "high", p)
				}
			}
		}
	}
	for p, v := range state.Sensors.PathActors {
		if now.Sub(v.Time) > 5*time.Minute {
			delete(state.Sensors.PathActors, p)
		}
	}
	r.Updated = now
	state.Sensors.Audit[key] = r
	return true
}
// packageScriptlet is the file a package manager writes its own install script
// to: rpm runs %post and friends from /var/tmp/rpm-tmp.XXXXXX. It is a script in
// a temp directory, but nobody but the package manager put it there.
func packageScriptlet(p string) bool {
	dir, base := path.Split(p)
	return (dir == "/var/tmp/" || dir == "/tmp/") && strings.HasPrefix(base, "rpm-tmp.")
}

func scriptInterpreter(exe string) bool {
	base := path.Base(strings.TrimSuffix(exe, " (deleted)"))
	return base == "sh" || base == "bash" || base == "dash" || base == "node" || base == "nodejs" || base == "perl" || base == "ruby" || strings.HasPrefix(base, "python") || base == "php" || strings.HasPrefix(base, "php8.")
}
func parseAuditSocket(raw string) (string, uint16) {
	b, err := hex.DecodeString(raw)
	if err != nil || len(b) < 8 {
		return "", 0
	}
	family := int(b[0]) | int(b[1])<<8
	port := uint16(b[2])<<8 | uint16(b[3])
	if family == 2 {
		ip := netip.AddrFrom4([4]byte{b[4], b[5], b[6], b[7]})
		return ip.String(), port
	}
	if family == 10 && len(b) >= 24 {
		var v [16]byte
		copy(v[:], b[8:24])
		return netip.AddrFrom16(v).Unmap().String(), port
	}
	return "", 0
}
func (a *Agent) chainAssetsLocked(chain []ProcessEvidence, at time.Time) []string {
	out := []string{}
	for _, asset := range a.inventory.Assets {
		if asset.ObservedType != "nginx" && asset.ObservedType != "apache" && asset.ObservedType != "php_fpm" && asset.ObservedType != "nodejs" && asset.ObservedType != "python" {
			continue
		}
		for _, p := range asset.Processes {
			for _, pr := range chain {
				ticks, e := strconv.ParseUint(pr.StartTicks, 10, 64)
				if e != nil || a.sensorBootTime.IsZero() || at.Before(a.sensorBootTime.Add(time.Duration(ticks)*10*time.Millisecond-time.Second)) {
					continue
				}
				if pr.PID == p.PID && pr.StartTicks != "" && pr.StartTicks == p.StartTicks && strings.TrimSuffix(pr.Executable, " (deleted)") == strings.TrimSuffix(p.Executable, " (deleted)") {
					out = appendString(out, asset.ID)
				}
			}
		}
	}
	if len(out) == 0 {
		return a.restartedServiceLocked(chain, at)
	}
	return out
}

// restartedServiceLocked finds the service of a web server that started after
// the last inventory. Reloading PHP is enough for that, and what a site did in
// the minutes until the next inventory used to go unreported. The program file
// says which service it is, unless two running copies use the same file.
func (a *Agent) restartedServiceLocked(chain []ProcessEvidence, at time.Time) []string {
	out := []string{}
	var first []inventory.Process
	for _, pr := range chain {
		ticks, err := strconv.ParseUint(pr.StartTicks, 10, 64)
		started := a.sensorBootTime.Add(time.Duration(ticks) * 10 * time.Millisecond)
		if err != nil || pr.Executable == "" || a.sensorBootTime.IsZero() || a.inventory.CollectedAt.IsZero() || started.Before(a.inventory.CollectedAt) || at.Before(started.Add(-time.Second)) {
			continue
		}
		for _, asset := range a.inventory.Assets {
			if asset.ObservedType != "nginx" && asset.ObservedType != "apache" && asset.ObservedType != "php_fpm" || !slices.ContainsFunc(asset.Processes, func(p inventory.Process) bool {
				return strings.TrimSuffix(p.Executable, " (deleted)") == strings.TrimSuffix(pr.Executable, " (deleted)")
			}) {
				continue
			}
			if first == nil {
				first = asset.Processes
			} else if !slices.ContainsFunc(asset.Processes, func(p inventory.Process) bool {
				return slices.ContainsFunc(first, func(q inventory.Process) bool { return p.PID == q.PID && p.StartTicks == q.StartTicks })
			}) {
				return []string{}
			}
			out = appendString(out, asset.ID)
		}
	}
	return out
}

func (a *Agent) webScriptPathLocked(p string) bool {
	if !isSiteScript(p) {
		return false
	}
	for _, root := range a.config.Sensors.WebRoots {
		if strings.HasPrefix(p, root+"/") {
			return true
		}
	}
	// Roots named by the running service's own config cover panel layouts such
	// as /www/wwwroot, which the default configuration does not list. This is a
	// lock-free read of a value computed off the state lock.
	if roots := a.webRoots.Load(); roots != nil {
		for _, root := range *roots {
			if root != "" && strings.HasPrefix(p, root+"/") {
				return true
			}
		}
	}
	return false
}

func isSiteScript(p string) bool {
	switch strings.ToLower(path.Ext(p)) {
	case ".php", ".phtml", ".py", ".js", ".sh":
		return true
	}
	return false
}

func (a *Agent) addObservationLocked(state *State, ev Event, severity string) bool {
	if ev.ID == "" {
		// Two events without an id are not the same event. Comparing the empty ids
		// would keep the first of them for ever and drop every later one.
		ev.ID = sensorID("unnamed", ev.Kind, ev.Time.UTC().Format(time.RFC3339Nano), ev.Source, ev.Path, ev.Summary)
	}
	for _, have := range state.Events {
		if have.ID == ev.ID {
			return false
		}
	}
	state.Events = append(state.Events, ev)
	// Trim only after the alert below references this event; trimming first
	// would treat a new critical observation's only evidence as unreferenced.
	defer trimEvents(state)
	if severity == "" || ev.Time.Before(state.Sensors.LearningUntil) && ev.Category != "delayed_log" && learningSuppressesAlert(ev.Kind) {
		return true
	}
	if severity != "info" && ev.Category != "maintenance" {
		a.urgentEvidence = true
	}
	// An event that names what caused it keeps those references on the alert.
	// The service-log alerts are the case that needs this: one alert stands for
	// a run of refusals, and the run is the evidence.
	evidence := append([]string{ev.ID}, ev.CausalIDs...)
	alert := Alert{ID: ev.ID + "-alert", Time: ev.Time, FirstSeen: ev.Time, Kind: ev.Kind, Pattern: ev.Pattern, Transport: ev.Transport, Source: ev.Source, AssetIDs: ev.AssetIDs, Severity: severity, Summary: ev.Summary, Evidence: evidence, Action: "observe", ActionDetail: "记录证据，管理员核对后处置", Count: 1, Compromise: "unconfirmed", Places: placesOf(ev)}
	if ev.Kind == "web_error_burst" && webErrorFamily(ev.HTTPStatus) != "" {
		alert.ObservationKey = webObservationScope(ev) + "|" + ev.Pattern
	}
	switch ev.Kind {
	case "web_probe", "web_login_failure", webLoginAfterGuesses, "web_error_burst", "web_recon", "web_honeypot", "web_blind_probe":
		ip, _ := netip.ParseAddr(ev.Source)
		switch {
		case ev.Category == "delayed_log":
			alert.Action, alert.ActionDetail = "observed_late", "日志超出实时检测窗口，仅保留证据；没有据此封禁，也不能追溯当时的白名单。"
		case !a.status.Replay && ev.Category != "self_check" && ev.Category != "maintenance" && a.config.managementSource(ip):
			alert.Action, alert.ActionDetail = "protected", "处理这条日志时，来源命中管理 IP 白名单；保留告警和证据，未封禁该来源。请核对目标服务是否受影响。"
		}
	}
	a.correlateObservationLocked(&alert, ev)
	for _, asset := range a.inventory.Assets {
		if stringIn(ev.AssetIDs, asset.ID) && len(alert.AssetContext) < 16 {
			c := listenerContext(asset, asset.Listener(), a.inventory.CollectedAt)
			c.ObservedAt = ev.Time
			alert.AssetContext = append(alert.AssetContext, c)
		}
	}
	if ev.Category == "maintenance" {
		alert.Kind = "maintenance_change"
		alert.Severity = "info"
		alert.ActionDetail = "维护归类由写入者或包记录支持；原始证据保留"
	}
	mergeObservationAlert(state, alert)
	return true
}

func mergeObservationAlert(state *State, alert Alert) {
	key := func(a Alert) string { return a.Kind + "|" + a.Source + "|" + strings.Join(a.AssetIDs, ",") }
	for i := len(state.Alerts) - 1; i >= 0; i-- {
		old := state.Alerts[i]
		window := 10 * time.Minute
		if operationalObservation(old) && operationalObservation(alert) && old.ObservationKey == alert.ObservationKey {
			window = time.Hour
		}
		if alert.Time.Sub(old.Time) > window || old.Time.Sub(alert.Time) > window {
			continue
		}
		if key(old) != key(alert) {
			continue
		}
		if old.Kind == "web_error_burst" && old.ObservationKey != alert.ObservationKey {
			continue
		}
		// Keep the actionable and observation-only series separate, including
		// legacy upload-count alerts saved by previous versions.
		if old.Kind == "web_recon" && old.Pattern != alert.Pattern {
			break
		}
		// A change in policy or timing starts a new series. Do not search past
		// it and attach a fresh observation to a receipt from an earlier series.
		if old.Action != alert.Action && (old.Action == "protected" || alert.Action == "protected" || old.Action == "observed_late" || alert.Action == "observed_late" || old.Action == "failed" || old.Action == "released") {
			break
		}
		if !mergeableCorrelation(old, alert) || !openReview(state, old.ID) && !(state.Reviews[old.ID].Status == "suppressed" && stillSuppressed(state, alert, time.Now())) {
			continue
		}
		// Keep the old automatic receipt and let genuinely post-expiry events
		// form a new actionable alert. Otherwise merging would retain "blocked"
		// forever and the next automatic response could never select the source.
		if old.Action == "blocked" && !old.Expires.IsZero() && alert.Time.After(old.Expires) {
			continue
		}
		old.Evidence = append([]string{}, old.Evidence...)
		old.MemberIDs = append([]string{}, old.MemberIDs...)
		old.MemberIDs = appendString(old.MemberIDs, alert.ID)
		for _, id := range alert.Evidence {
			old.Evidence = appendString(old.Evidence, id)
		}
		old.Places = addPlaces(old.Places, alert.Places, maxAlertPlaces)
		old.trimEvidence(128)
		if len(old.MemberIDs) > 128 {
			old.MemberIDs = old.MemberIDs[len(old.MemberIDs)-128:]
		}
		// A widening scan is the same series, but the wider sample is what
		// makes it actionable: keep the largest transport count seen.
		if alert.Transport > old.Transport {
			old.Transport = alert.Transport
		}
		if old.Count == 0 {
			old.Count = 1
		}
		old.Count += max(1, alert.Count)
		if old.FirstSeen.IsZero() {
			old.FirstSeen = old.Time
		}
		old.Time = alert.Time
		if len(alert.AssetContext) > 0 {
			old.AssetContext = append([]AssetContext{}, alert.AssetContext...)
		}
		if len(alert.RiskEvidence) > 0 {
			old.RiskEvidence = alert.RiskEvidence
			old.FindingIDs = append([]string{}, alert.FindingIDs...)
			old.Recommendation = alert.Recommendation
			old.Summary = alert.Summary
			if old.Action == alert.Action {
				old.ActionDetail = alert.ActionDetail
			}
		}
		if alertSeverity(alert.Severity) > alertSeverity(old.Severity) {
			old.Severity = alert.Severity
		}
		state.Alerts[i] = old
		return
	}
	state.Alerts = append(state.Alerts, alert)
	trimAlerts(state)
}
func alertSeverity(s string) int {
	return map[string]int{"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}[s]
}

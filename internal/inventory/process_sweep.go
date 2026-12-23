package inventory

import (
	"context"
	"donghuang/internal/workload"
	"encoding/json"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

// These counters describe two bounded /proc observation sets. They do not claim
// coverage of short-lived processes born and gone between those observations.
type ProcessSweep struct {
	Version         int          `json:"version"`
	StartedAt       time.Time    `json:"started_at"`
	EndedAt         time.Time    `json:"ended_at"`
	Enumerated      int          `json:"enumerated"`
	Inspected       int          `json:"inspected"`
	Vanished        int          `json:"vanished"`
	KernelThreads   int          `json:"kernel_threads"`
	Zombies         int          `json:"zombies"`
	Unreadable      int          `json:"unreadable"`
	MapsIncomplete  int          `json:"maps_incomplete"`
	UnknownScopes   int          `json:"unknown_scopes"`
	LateObserved    int          `json:"late_observed"`
	State           string       `json:"state"`
	PartialReasons  []string     `json:"partial_reasons,omitempty"`
	EvidenceID      string       `json:"evidence_id"`
	Clock           ProcessClock `json:"clock"`
	HostProcesses   int          `json:"host_processes"`
	OldestHostStart int64        `json:"oldest_host_start,omitempty"`
}

// Keep reasons explicit even when a partial branch does not increment a
// counter (for example, a second-pass stat read failure). Unknown future
// reasons are retained so consumers must decide whether they are acceptable.
func (s *ProcessSweep) markPartial(reason string) {
	s.State = "partial"
	for _, existing := range s.PartialReasons {
		if existing == reason {
			return
		}
	}
	s.PartialReasons = append(s.PartialReasons, reason)
	sort.Strings(s.PartialReasons)
}

type RuntimeUse struct {
	ScopeID      string   `json:"scope_id"`
	ScopeKind    string   `json:"scope_kind"`
	Package      string   `json:"package,omitempty"`
	Architecture string   `json:"architecture,omitempty"`
	Version      string   `json:"version,omitempty"`
	State        string   `json:"state"`
	Processes    []string `json:"processes,omitempty"`
	ProcessCount int      `json:"process_count"`
	Users        []string `json:"users,omitempty"` // what to restart: units or program names, for replaced files only
	EvidenceID   string   `json:"evidence_id"`
}

const runtimeUserNames = 8

type collectedProcess struct {
	Process           Process
	Matches           []int
	Deps              []Dependency
	listenerState     string
	runtimeCandidates []runtimeCandidate
}

type processBudgets struct {
	fds              int
	maps             int64
	dependencies     int64
	runtimes         *runtimeProbeContext
	networkNamespace string
}

func enumerateProcessIDs(root *os.Root, limit int) ([]int, bool, error) {
	f, err := root.Open("proc")
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	ids := []int{}
	for {
		entries, err := f.ReadDir(128)
		if err != nil && err != io.EOF {
			return ids, false, err
		}
		for _, e := range entries {
			pid, parseErr := strconv.Atoi(e.Name())
			if parseErr == nil && pid > 0 && e.IsDir() {
				if len(ids) == limit {
					return ids, true, nil
				}
				ids = append(ids, pid)
			}
		}
		if err == io.EOF {
			break
		}
	}
	sort.Ints(ids)
	return ids, false, nil
}

func inspectProcess(ctx context.Context, root *os.Root, native bool, pid int, hostNS string, hostRoot os.FileInfo, indexes map[string][]int, budgets *processBudgets, cache *scanCache, warn func(string, string)) (collectedProcess, string) {
	row := collectedProcess{}
	pd, err := openProcessDirectory(root, pid, native)
	if err != nil {
		if processGone(err) {
			return row, "vanished"
		}
		return row, "unreadable"
	}
	defer pd.close()
	before, statErr := pd.stat()
	if statErr != nil {
		if processGone(statErr) {
			return row, "vanished"
		}
		return row, "unreadable"
	}
	if before.State == "Z" || before.State == "X" {
		// A leader can exit via pthread_exit while other threads still execute.
		// Such a thread group must never become evidence of code absence.
		b, e := read(pd.root, "status", 64<<10)
		threads := 0
		if e == nil {
			for _, line := range strings.Split(string(b), "\n") {
				if strings.HasPrefix(line, "Threads:") {
					threads, _ = strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "Threads:")))
				}
			}
		}
		if e != nil || threads != 1 {
			return row, "unreadable"
		}
		return row, "zombie"
	}
	if before.Flags&0x00200000 != 0 { // PF_KTHREAD from Linux sched.h
		return row, "kernel"
	}
	exe, err := pd.root.Readlink("exe")
	if err != nil {
		if _, e := pd.stat(); processGone(e) {
			return row, "vanished"
		}
		return row, "unreadable"
	}
	exeBefore, exeStatErr := pd.statMagic("exe")
	if pd.native && exeStatErr != nil {
		return row, "unreadable"
	}
	scope := pd.executionScope(hostNS, hostRoot)
	p := Process{PID: pid, Executable: exe, StartTicks: before.Start, ExecutionScope: &scope}
	p.WorkingDirectory, _ = pd.root.Readlink("cwd")
	var appArgv []string
	p.NetNS, _ = pd.root.Readlink("ns/net")
	if !namespaceIdentity.MatchString(p.NetNS) {
		p.NetNS = ""
	}
	p.HostExecutable = scope.HostDerived() && pd.sameHostFile("exe", exe)
	collectRuntimeMappings(pd, &p, &budgets.maps)
	// FD exhaustion affects ownership of listeners, never process enumeration or
	// the old-library check for a process which does not listen on any socket.
	matches := map[int]bool{}
	row.listenerState = "complete"
	if p.NetNS == "" || budgets.networkNamespace == "" || p.NetNS != budgets.networkNamespace {
		// This round's socket tables describe the collector's network namespace.
		// Readable FDs in another namespace do not prove that it has no listeners.
		row.listenerState = "partial"
	}
	if budgets.fds <= 0 {
		row.listenerState = "partial"
		warn("listeners", "文件描述符读取达到本轮预算；进程枚举与映射采集继续")
	} else if fd, e := pd.root.Open("fd"); e == nil {
		entries, readErr := fd.ReadDir(min(4097, budgets.fds+1))
		fd.Close()
		if readErr != nil && readErr != io.EOF || len(entries) > min(4096, budgets.fds) {
			row.listenerState = "partial"
			warn("listeners", "部分进程文件描述符读取不完整或达到预算")
		}
		entries = entries[:min(len(entries), min(4096, budgets.fds))]
		for _, entry := range entries {
			budgets.fds--
			target, e := pd.root.Readlink("fd/" + entry.Name())
			if e != nil && !processGone(e) {
				row.listenerState = "partial"
			}
			if e == nil && strings.HasPrefix(target, "socket:[") && strings.HasSuffix(target, "]") {
				inode := strings.TrimSuffix(strings.TrimPrefix(target, "socket:["), "]")
				for _, index := range indexes[inode] {
					matches[index] = true
				}
			}
		}
	} else {
		row.listenerState = "partial"
		warn("listeners", "部分进程文件描述符无法读取，套接字归属不完整")
	}
	if len(matches) > 0 || runtimeCandidatePresent(p) {
		if b, e := read(pd.root, "status", 64<<10); e == nil {
			for _, line := range strings.Split(string(b), "\n") {
				if strings.HasPrefix(line, "Uid:") {
					f := strings.Fields(line)
					if len(f) > 1 {
						p.UID = f[1]
					}
				}
			}
		}
		p.Cgroup, p.Unit = processCgroup(pd.root)
		if b, e := read(pd.root, "cmdline", 8192); e == nil {
			appArgv = strings.Split(strings.TrimRight(string(b), "\x00"), "\x00")
			p.CommandHints = commandHints(exe, appArgv)
		}
	}
	// A service without a socket has to be named too when it needs a restart:
	// several services can share one program, such as an interpreter.
	if p.service = p.Unit; p.service == "" && p.RuntimeState == "stale" {
		_, p.service = processCgroup(pd.root)
	}
	if len(matches) > 0 {
		p.WorkingDirectory, _ = pd.root.Readlink("cwd")
		p.DependencyState = "unknown"
		// Read through the process's actual filesystem. Even a host-derived
		// systemd sandbox can bind a different node_modules below an identical cwd.
		if scope.Kind != "unknown" {
			fs, e := pd.filesystem()
			if e == nil {
				cwd, cwdErr := pd.statMagic("cwd")
				cwdPath := strings.TrimPrefix(p.WorkingDirectory, "/")
				if p.WorkingDirectory == "/" {
					cwdPath = "."
				}
				diskCWD, diskErr := fs.Stat(cwdPath)
				if cwdErr == nil && diskErr == nil && os.SameFile(cwd, diskCWD) {
					if strings.HasSuffix(exe, "/frps") {
						p.frpRoles = frpPorts(fs, p.WorkingDirectory, appArgv)
					}
					p.DependencyState = "complete"
					depWarn := func(scope, detail string) { p.DependencyState = "partial"; warn(scope, detail) }
					reader := dependencyReader(ctx, &budgets.dependencies, depWarn)
					p.AppManifest = manifestName(fs, p.WorkingDirectory)
					row.Deps = dependencies(fs, p.WorkingDirectory, reader)
					row.Deps = append(row.Deps, pythonDependencies(fs, p.WorkingDirectory, exe, reader)...)
					p.DependencySetID = dependencySetID(scope.ID, fileObjectIdentity(cwd), row.Deps)
					cwdAfter, cwdAfterErr := pd.statMagic("cwd")
					if cwdAfterErr != nil || !os.SameFile(cwd, cwdAfter) {
						row.Deps = nil
						p.frpRoles = nil
						p.AppManifest = ""
						p.DependencySetID = ""
						p.DependencyState = "partial"
						warn("dependencies", "采集期间进程工作目录改变，未使用混合依赖证据")
					}
				} else {
					warn("dependencies", "运行工作目录与根目录下同路径身份不一致")
				}
				if len(row.Deps) >= 256 {
					p.DependencyState = "partial"
					row.Deps = row.Deps[:256]
					warn("dependencies", "部分应用依赖达到 256 项预算，未覆盖部分需补充扫描")
				}
				fs.Close()
			} else {
				warn("dependencies", "部分运行范围的根目录不可读取，未借用主机同路径依赖")
			}
		}
	}
	if runtimeCandidatePresent(p) {
		if budgets.runtimes == nil {
			budgets.runtimes = newRuntimeProbeContext(ctx, root, cache.runtimes)
		}
		row.runtimeCandidates = budgets.runtimes.inspect(pd, &p)
	}
	after, afterErr := pd.stat()
	exeAfter, exeErr := pd.root.Readlink("exe")
	scopeAfter := pd.executionScope(hostNS, hostRoot)
	if afterErr != nil {
		if processGone(afterErr) {
			return collectedProcess{}, "vanished"
		}
		return collectedProcess{}, "unreadable"
	}
	netAfter, _ := pd.root.Readlink("ns/net")
	if !namespaceIdentity.MatchString(netAfter) {
		netAfter = ""
	}
	if after.Start != before.Start || exeErr != nil || exeAfter != exe || scopeAfter != scope || netAfter != p.NetNS {
		return collectedProcess{}, "changed"
	}
	if exeBefore != nil {
		exeFinal, err := pd.statMagic("exe")
		if err != nil || !sameRuntimeFile(exeBefore, exeFinal) {
			return collectedProcess{}, "changed"
		}
	}
	// An exec or filesystem replacement can happen without PID/starttime change.
	if p.HostExecutable && !pd.sameHostFile("exe", exe) {
		return collectedProcess{}, "changed"
	}
	for index := range matches {
		row.Matches = append(row.Matches, index)
	}
	sort.Ints(row.Matches)
	row.Process = p
	return row, "inspected"
}

// processCgroup returns the control group of a process and the service it
// belongs to, if any.
func processCgroup(root *os.Root) (cgroup, unit string) {
	b, err := read(root, "cgroup", 16<<10)
	if err != nil {
		return "", ""
	}
	for _, line := range strings.Split(string(b), "\n") {
		parts := strings.SplitN(line, ":", 3)
		if len(parts) != 3 {
			continue
		}
		cgroup = parts[2]
		for _, part := range strings.Split(cgroup, "/") {
			if strings.HasSuffix(part, ".service") {
				unit = part
			}
		}
		if unit != "" {
			break
		}
	}
	return cgroup, unit
}

func collectProcessSet(ctx context.Context, root *os.Root, native bool, indexes map[string][]int, cache *scanCache, warn func(string, string)) ([]collectedProcess, *ProcessSweep, error) {
	sweep := &ProcessSweep{Version: 1, StartedAt: time.Now().UTC(), State: "complete"}
	sweep.Clock = readProcessClock(root, native)
	rows := []collectedProcess{}
	seen := map[int]string{}
	rowKeys := map[string]bool{}
	hostNS, _ := root.Readlink("proc/1/ns/mnt")
	hostRoot, _ := root.Stat(".")
	budgets := processBudgets{fds: 131072, maps: 64 << 20, dependencies: 64 << 20}
	budgets.networkNamespace, _ = root.Readlink("proc/self/ns/net")
	if !namespaceIdentity.MatchString(budgets.networkNamespace) || !strings.HasPrefix(budgets.networkNamespace, "net:") {
		budgets.networkNamespace = ""
	}
	budgets.runtimes = newRuntimeProbeContext(ctx, root, cache.runtimes)
	budgets.runtimes.clock = sweep.Clock
	defer func() {
		cache.runtimes = nextRuntimeCache(budgets.runtimes)
	}()
	for pass := 0; pass < 2; pass++ {
		ids, truncated, err := enumerateProcessIDs(root, 8192)
		if err != nil {
			return rows, sweep, err
		}
		if truncated {
			sweep.markPartial("process_enumeration")
			warn("processes", "进程枚举达到 8192 项预算")
		}
		for _, pid := range ids {
			if err := workload.Checkpoint(ctx, "采集全进程范围与运行映射"); err != nil {
				return rows, sweep, err
			}
			if pass == 1 {
				if start, known := seen[pid]; known {
					b, e := read(root, "proc/"+strconv.Itoa(pid)+"/stat", 64<<10)
					st, parseErr := parseProcessStat(b)
					if e == nil && parseErr == nil && st.Start == start {
						continue
					}
					if processGone(e) {
						continue
					}
					if e != nil || parseErr != nil {
						sweep.markPartial("process_identity")
						warn("processes", "第二轮进程身份读取不完整")
						continue
					}
				}
			}
			if sweep.Enumerated >= 8192 {
				sweep.markPartial("process_enumeration")
				warn("processes", "两轮观测的进程实例达到预算")
				break
			}
			sweep.Enumerated++
			if pass == 1 {
				sweep.LateObserved++
			}
			row, state := inspectProcess(ctx, root, native, pid, hostNS, hostRoot, indexes, &budgets, cache, warn)
			if state == "changed" {
				row, state = inspectProcess(ctx, root, native, pid, hostNS, hostRoot, indexes, &budgets, cache, warn)
				if state == "changed" {
					state = "unreadable"
				}
			}
			switch state {
			case "kernel":
				sweep.KernelThreads++
			case "zombie":
				sweep.Zombies++
			case "vanished":
				sweep.Vanished++
			case "unreadable":
				sweep.Unreadable++
			case "inspected":
				key := RuntimeProcessKey(row.Process)
				if rowKeys[key] {
					sweep.Unreadable++
					warn("processes", "进程在两轮采集之间重复或改变，保留一次观测并等待复核")
					continue
				}
				rowKeys[key] = true
				sweep.Inspected++
				seen[pid] = row.Process.StartTicks
				if row.Process.MapsState != "complete" {
					sweep.MapsIncomplete++
				}
				if row.Process.ExecutionScope.Kind == "unknown" {
					sweep.UnknownScopes++
				}
				rows = append(rows, row)
				if row.Process.ExecutionScope.HostDerived() {
					sweep.HostProcesses++
					started := processStartUnix(sweep.Clock, row.Process.StartTicks)
					if started == 0 {
						sweep.Clock.Verified = false
					} else if sweep.OldestHostStart == 0 || started < sweep.OldestHostStart {
						sweep.OldestHostStart = started
					}
				}
			}
			if state != "inspected" {
				b, e := read(root, "proc/"+strconv.Itoa(pid)+"/stat", 64<<10)
				st, pe := parseProcessStat(b)
				if e == nil && pe == nil {
					seen[pid] = st.Start
				}
			}
		}
	}
	if sweep.Unreadable > 0 {
		warn("processes", "部分进程身份读取失败或采集期间改变")
		sweep.markPartial("process_identity")
	}
	if sweep.MapsIncomplete > 0 {
		warn("runtime_maps", "部分运行映射无法读取、解析或超过预算")
		sweep.markPartial("runtime_maps")
	}
	if sweep.UnknownScopes > 0 {
		warn("scope_identity", "部分进程执行范围无法核验，不能证明主机包已完成运行态修复")
		sweep.markPartial("scope_identity")
	}
	if sweep.State != "complete" {
		warn("runtime_maps", "全进程运行映射观测不完整")
		warn("source_runtime", "全进程或映射观测不完整，运行组件清单也不完整")
	}
	sweep.EndedAt = time.Now().UTC()
	if clock := readProcessClock(root, native); !clock.Verified || clock != sweep.Clock {
		sweep.Clock.Verified = false
	}
	sweep.EvidenceID = processSweepEvidenceID(sweep, rows)
	cache.runtimeCollection = RuntimeCollection{Method: "php-node-python-executables-v2; mapped-embedded-candidates-only", UniqueObjects: len(budgets.runtimes.objects), ReadObjects: len(budgets.runtimes.readObjects), BytesRead: sourceRuntimeByteBudget - budgets.runtimes.remaining}
	objectReads := map[string]RuntimeObjectRead{}
	for _, object := range budgets.runtimes.current.bytes {
		read, known := objectReads[object.build.FileIdentity]
		if !known {
			read = RuntimeObjectRead{ID: object.build.FileIdentity, CacheHit: true, ComponentIDs: []string{}}
		}
		read.BytesRead += object.bytesRead
		read.CacheHit = read.CacheHit && object.cacheHit
		if object.failureCode != "" {
			read.ReasonCode = object.failureCode
		}
		objectReads[read.ID] = read
	}
	for _, read := range objectReads {
		cache.runtimeCollection.Objects = append(cache.runtimeCollection.Objects, read)
	}
	sort.Slice(cache.runtimeCollection.Objects, func(i, j int) bool {
		return cache.runtimeCollection.Objects[i].ID < cache.runtimeCollection.Objects[j].ID
	})
	return rows, sweep, nil
}

func processSweepEvidenceID(sweep *ProcessSweep, rows []collectedProcess) string {
	reasons, _ := json.Marshal(sweep.PartialReasons)
	parts := []string{sweep.StartedAt.String(), sweep.EndedAt.String(), sweep.State, "partial-reasons", string(reasons)}
	parts = append(parts, sweep.Clock.BootID, strconv.FormatInt(sweep.Clock.BootUnix, 10), strconv.FormatUint(sweep.Clock.TickHz, 10), strconv.FormatBool(sweep.Clock.Verified), strconv.FormatInt(sweep.OldestHostStart, 10))
	for _, row := range rows {
		parts = append(parts, RuntimeProcessKey(row.Process), row.Process.ExecutionScope.ID, row.Process.RuntimeState, row.Process.MapsState)
	}
	return digest(append([]string{"process-sweep-v1"}, parts...)...)
}

func runtimeUses(rows []collectedProcess, owners map[string][]Package) []RuntimeUse {
	uses := map[string]*RuntimeUse{}
	processes := map[string]map[string]bool{}
	add := func(p Process, pkg Package, state string) {
		scope := p.ExecutionScope
		key := strings.Join([]string{scope.ID, scope.Kind, pkg.Name, pkg.Architecture, pkg.Version, state}, "\x00")
		if uses[key] == nil {
			uses[key] = &RuntimeUse{ScopeID: scope.ID, ScopeKind: scope.Kind, Package: pkg.Name, Architecture: pkg.Architecture, Version: pkg.Version, State: state}
			processes[key] = map[string]bool{}
		}
		processes[key][RuntimeProcessKey(p)] = true
		if name := processUser(p); strings.HasSuffix(state, "stale") && name != "" && !contains(uses[key].Users, name) {
			uses[key].Users = append(uses[key].Users, name)
		}
	}
	for _, row := range rows {
		p := row.Process
		if p.ExecutionScope == nil {
			continue
		}
		if p.ExecutionScope.Kind == "unknown" || p.MapsState != "complete" || p.RuntimeState == "unknown" && p.ExecutionScope.HostDerived() {
			add(p, Package{}, "unknown")
		}
		if p.ExecutionScope.Kind == "foreign" && p.MapsState == "complete" && p.RuntimeState == "unknown" {
			add(p, Package{}, "identity_unverified")
		}
		attributedExe := false
		for _, m := range p.mappings {
			// One replaced file sets the state to "stale", which would hide that
			// another file of the same process could not be checked.
			if m.Unverified && p.RuntimeState == "stale" && p.ExecutionScope.HostDerived() {
				add(p, Package{}, "unknown")
			}
			bound := m.HostMatch || m.HostStale
			ps := owners[m.Path]
			if m.Deleted && bound && len(ps) > 0 && m.Path == strings.TrimSuffix(p.Executable, " (deleted)") {
				attributedExe = true
			}
			if m.Deleted && (!bound || len(ps) == 0) {
				add(p, Package{}, "unattributed_stale")
			}
			if !bound {
				continue
			}
			state := "current"
			if m.Deleted {
				state = "stale"
			}
			for _, pkg := range ps {
				add(p, pkg, state)
			}
		}
		if strings.HasSuffix(p.Executable, " (deleted)") && !attributedExe {
			add(p, Package{}, "unattributed_stale")
		}
	}
	keys := []string{}
	for k := range uses {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := []RuntimeUse{}
	for _, k := range keys {
		u := uses[k]
		for key := range processes[k] {
			u.Processes = append(u.Processes, key)
		}
		sort.Strings(u.Processes)
		u.ProcessCount = len(u.Processes)
		u.EvidenceID = digest("runtime-use-v1", k, strings.Join(u.Processes, ","))
		if len(u.Processes) > 64 {
			u.Processes = u.Processes[:64]
		}
		sort.Strings(u.Users)
		u.Users = u.Users[:min(len(u.Users), runtimeUserNames)]
		out = append(out, *u)
	}
	return out
}

// PackageRuntimeComplete is a negative-evidence guard. It is not by itself a
// proof of repair, installation authenticity, or transient-process coverage.
func PackageRuntimeComplete(s Snapshot, name, arch string) bool {
	w := s.ProcessSweep
	if w == nil || w.Version != 1 || w.State != "complete" || w.EvidenceID == "" || w.StartedAt.IsZero() || w.EndedAt.Before(w.StartedAt) || w.Unreadable != 0 || w.UnknownScopes != 0 || w.MapsIncomplete != 0 || w.Enumerated != w.Inspected+w.Vanished+w.KernelThreads+w.Zombies || s.PackageDBIdentity == "" || s.CollectionStatus["runtime_maps"] != "complete" || s.CollectionStatus["scope_identity"] != "complete" {
		return false
	}
	for _, u := range s.RuntimeUses {
		if u.State == "unattributed_stale" || u.State == "unknown" {
			return false
		}
		if u.Package == name && (arch == "" || u.Architecture == arch) && u.State != "current" {
			return false
		}
	}
	if rpmDistribution(s.OS["ID"]) {
		found := false
		for _, pkg := range s.Packages {
			if pkg.Name == name && (arch == "" || pkg.Architecture == arch) {
				found = true
				if pkg.CodeKind != "elf_only" && (!w.Clock.Verified || w.HostProcesses == 0 || pkg.InstallTime <= 0 || w.OldestHostStart <= pkg.InstallTime+5) {
					return false
				}
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func PackageRuntimeProof(s Snapshot, name, arch string) string {
	if !PackageRuntimeComplete(s, name, arch) {
		return ""
	}
	ids := []string{}
	for _, use := range s.RuntimeUses {
		if use.EvidenceID == "" {
			return ""
		}
		ids = append(ids, use.EvidenceID)
	}
	sort.Strings(ids)
	return digest("runtime-proof-v1", s.ProcessSweep.EvidenceID, s.PackageDBIdentity, strings.Join(ids, ","), name, arch)
}

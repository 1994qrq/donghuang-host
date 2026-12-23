// Package inventory reads bounded Linux evidence without running discovered executables.
package inventory

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

type Package struct {
	Name          string `json:"name"`
	Version       string `json:"version"`
	Architecture  string `json:"architecture"`
	Source        string `json:"source,omitempty"`
	Vendor        string `json:"vendor,omitempty"`
	Signature     string `json:"signature,omitempty"`
	Module        string `json:"module,omitempty"`
	SourceRPM     string `json:"source_rpm,omitempty"`
	BuildTime     int64  `json:"build_time,omitempty"`
	InstalledSize int64  `json:"installed_size,omitempty"`
	InstallTime   int64  `json:"install_time,omitempty"`
	CodeKind      string `json:"code_kind,omitempty"`
}
type Dependency struct {
	Name        string `json:"name"`
	Version     string `json:"version"`
	Ecosystem   string `json:"ecosystem"`
	Evidence    string `json:"evidence"`
	VersionKind string `json:"version_kind"`
}
type Process struct {
	frpRoles         map[uint16]string // fixed role names only, collected through the process filesystem
	PID              int               `json:"pid"`
	UID              string            `json:"uid"`
	Executable       string            `json:"executable"`
	Unit             string            `json:"unit,omitempty"`
	Cgroup           string            `json:"cgroup,omitempty"`
	RuntimeState     string            `json:"runtime_state,omitempty"`
	RuntimeEvidence  []string          `json:"runtime_evidence,omitempty"`
	MappedFiles      []string          `json:"mapped_files,omitempty"`
	StaleMappedFiles []string          `json:"stale_mapped_files,omitempty"`
	StartTicks       string            `json:"start_ticks,omitempty"`
	CommandHints     []string          `json:"command_hints,omitempty"`
	AppManifest      string            `json:"app_manifest,omitempty"`
	SourceRuntime    *SourceRuntime    `json:"source_runtime,omitempty"`
	WorkingDirectory string            `json:"working_directory,omitempty"`
	ExecutionScope   *ExecutionScope   `json:"execution_scope,omitempty"`
	NetNS            string            `json:"net_ns,omitempty"`
	HostExecutable   bool              `json:"host_executable,omitempty"`
	MapsState        string            `json:"maps_state,omitempty"`
	DependencySetID  string            `json:"dependency_set_id,omitempty"`
	DependencyState  string            `json:"dependency_state,omitempty"`
	mappings         []runtimeMapping
	service          string // systemd unit, also read for a process without a socket when it maps replaced files
}
type Profile struct {
	Status      string     `json:"status"`
	ServiceType string     `json:"service_type"`
	Confidence  float64    `json:"confidence"`
	Summary     string     `json:"summary"`
	EvidenceIDs []string   `json:"evidence_ids"`
	Model       string     `json:"model,omitempty"`
	Time        time.Time  `json:"time,omitempty"`
	Inference   *Inference `json:"inference,omitempty"`
}

// Inference is the model's identification of a service the deterministic
// collector could not classify. It is labelled as an inference everywhere and
// never feeds version matching or enforcement.
type Inference struct {
	Service     string   `json:"service"`
	Category    string   `json:"category"`
	Confidence  float64  `json:"confidence"`
	EvidenceIDs []string `json:"evidence_ids"`
}
type Asset struct {
	ID                 string            `json:"id"`
	Protocol           string            `json:"protocol"`
	Address            string            `json:"address"`
	Port               uint16            `json:"port,omitempty"`
	BindScope          string            `json:"bind_scope"`
	Reachability       string            `json:"reachability"`
	Namespace          string            `json:"namespace"`
	Inode              string            `json:"inode"`
	Processes          []Process         `json:"processes"`
	Packages           []Package         `json:"packages"`
	RuntimePackages    []Package         `json:"runtime_packages,omitempty"`
	Dependencies       []Dependency      `json:"dependencies"`
	ObservedType       string            `json:"observed_type"`
	ListenerEvidence   *ListenerIdentity `json:"listener_identity,omitempty"`
	EvidenceIDs        []string          `json:"evidence_ids"`
	Profile            Profile           `json:"profile"`
	DependencyConflict bool              `json:"dependency_conflict,omitempty"`
}
type Snapshot struct {
	ProfileConfigHash string             `json:"profile_config_hash,omitempty"`
	CollectedAt       time.Time          `json:"collected_at"`
	DurationMS        int64              `json:"duration_ms"`
	Fingerprint       string             `json:"fingerprint"`
	Status            string             `json:"status"`
	OS                map[string]string  `json:"os"`
	Assets            []Asset            `json:"assets"`
	Packages          []Package          `json:"packages"`
	Warnings          []string           `json:"warnings"`
	CollectionStatus  map[string]string  `json:"collection_status,omitempty"`
	ListenerSources   map[string]string  `json:"listener_sources,omitempty"` // optional identification evidence, not required inventory coverage
	ProcessInstances  []string           `json:"process_instances,omitempty"`
	ProcessLiveness   []string           `json:"process_liveness,omitempty"`
	Kernel            *Kernel            `json:"kernel,omitempty"`
	ProcessSweep      *ProcessSweep      `json:"process_sweep,omitempty"`
	RuntimeUses       []RuntimeUse       `json:"runtime_uses,omitempty"`
	ExecutionScopes   []ExecutionScope   `json:"execution_scopes,omitempty"`
	PackageDBIdentity string             `json:"package_db_identity,omitempty"`
	DependencySets    []DependencySet    `json:"dependency_sets,omitempty"`
	RuntimeHostKey    string             `json:"runtime_host_key,omitempty"`
	RuntimeComponents []RuntimeComponent `json:"runtime_components,omitempty"`
	RuntimeCollection *RuntimeCollection `json:"runtime_collection,omitempty"`
	AppEnvironments   []AppEnvironment   `json:"app_environments,omitempty"`
	AppCollection     *AppCollection     `json:"app_collection,omitempty"`
}

// EvidenceHash excludes the model's interpretation and collection wall-clock.
func EvidenceHash(asset Asset) string {
	if asset.ListenerEvidence != nil {
		identity := *asset.ListenerEvidence
		identity.ApplicationObservedAt = time.Time{}
		asset.ListenerEvidence = &identity
	}
	b, _ := json.Marshal((Snapshot{Assets: []Asset{asset}}).OutboundAssets())
	return digest(string(b))
}

const maxAssets = 512

func digest(parts ...string) string {
	s := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(s[:16])
}
func read(root *os.Root, path string, max int64) ([]byte, error) {
	path = strings.TrimPrefix(filepath.ToSlash(path), "/")
	info, err := root.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("inventory source is not a regular file")
	}
	f, err := root.OpenFile(path, inventoryReadFlags, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	actual, err := f.Stat()
	if err != nil || !actual.Mode().IsRegular() || !os.SameFile(info, actual) {
		return nil, errors.New("inventory source changed during open")
	}
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil || int64(len(data)) > max {
		return nil, errors.New("bounded read failed")
	}
	return data, nil
}
func procAddress(text string) (netip.Addr, uint16, error) {
	raw, port, ok := strings.Cut(text, ":")
	if !ok || (len(raw) != 8 && len(raw) != 32) {
		return netip.Addr{}, 0, errors.New("invalid socket address")
	}
	b := make([]byte, len(raw)/2)
	for i := 0; i < len(raw); i += 8 {
		v, err := strconv.ParseUint(raw[i:i+8], 16, 32)
		if err != nil {
			return netip.Addr{}, 0, err
		}
		binary.NativeEndian.PutUint32(b[i/2:i/2+4], uint32(v))
	}
	ip, ok := netip.AddrFromSlice(b)
	p, err := strconv.ParseUint(port, 16, 16)
	if !ok || err != nil {
		return netip.Addr{}, 0, errors.New("invalid socket endpoint")
	}
	return ip, uint16(p), nil
}
func readInternet(root *os.Root, file, protocol string) ([]Asset, error) {
	b, err := read(root, file, 4<<20)
	if err != nil {
		return nil, err
	}
	out := []Asset{}
	scanner := bufio.NewScanner(strings.NewReader(string(b)))
	scanner.Scan()
	for scanner.Scan() {
		f := strings.Fields(scanner.Text())
		if len(f) < 10 {
			continue
		}
		if protocol == "tcp" && f[3] != "0A" {
			continue
		}
		if protocol == "udp" && f[3] != "07" {
			continue
		}
		ip, port, err := procAddress(f[1])
		if err != nil || port == 0 {
			continue
		}
		remote, remotePort, err := procAddress(f[2])
		if err != nil || !remote.IsUnspecified() || remotePort != 0 {
			continue
		}
		scope := "specific_address"
		if ip.IsLoopback() {
			scope = "loopback"
		} else if ip.IsUnspecified() {
			scope = "all_interfaces"
		}
		out = append(out, Asset{ID: digest(protocol, ip.String(), strconv.Itoa(int(port)), f[9]), Protocol: protocol, Address: ip.String(), Port: port, BindScope: scope, Reachability: "unverified", Namespace: "host", Inode: f[9], Processes: []Process{}, Packages: []Package{}, Dependencies: []Dependency{}, EvidenceIDs: []string{digest(file, f[1], f[9])}, ObservedType: "unknown", Profile: Profile{Status: "not_configured", ServiceType: "unknown", EvidenceIDs: []string{}}})
		if len(out) >= maxAssets {
			break
		}
	}
	return out, scanner.Err()
}
func readUnix(root *os.Root) ([]Asset, error) {
	b, err := read(root, "proc/net/unix", 4<<20)
	if err != nil {
		return nil, err
	}
	out := []Asset{}
	lines := strings.Split(string(b), "\n")
	for _, line := range lines[1:] {
		f := strings.Fields(line)
		if len(f) < 8 || f[3] != "00010000" {
			continue
		}
		address := strings.Join(f[7:], " ")
		out = append(out, Asset{ID: digest("unix", address, f[6]), Protocol: "unix", Address: address, BindScope: "local_socket", Reachability: "local_only", Namespace: "host", Inode: f[6], Processes: []Process{}, Packages: []Package{}, Dependencies: []Dependency{}, EvidenceIDs: []string{digest("proc/net/unix", address, f[6])}, ObservedType: "unknown", Profile: Profile{Status: "not_configured", ServiceType: "unknown", EvidenceIDs: []string{}}})
		if len(out) >= maxAssets {
			break
		}
	}
	return out, nil
}
func packageDB(root *os.Root) ([]Package, error) {
	b, err := read(root, "var/lib/dpkg/status", 32<<20)
	if err != nil {
		return nil, err
	}
	out := []Package{}
	for _, block := range strings.Split(string(b), "\n\n") {
		fields := map[string]string{}
		for _, line := range strings.Split(block, "\n") {
			if k, v, ok := strings.Cut(line, ": "); ok {
				fields[k] = v
			}
		}
		if fields["Status"] != "install ok installed" || fields["Package"] == "" {
			continue
		}
		out = append(out, Package{Name: fields["Package"], Version: fields["Version"], Architecture: fields["Architecture"], Source: fields["Source"]})
		if len(out) >= 8192 {
			return out, errors.New("package inventory reached limit")
		}
	}
	return out, nil
}
func identify(executable string, packages []Package, unit string) string {
	base := filepath.Base(strings.TrimSuffix(executable, " (deleted)"))
	for _, p := range packages {
		switch {
		case base == "nginx" && p.Name == "nginx":
			return "nginx"
		case (base == "apache2" && p.Name == "apache2-bin") || (base == "httpd" && p.Name == "httpd"):
			return "apache"
		case strings.HasPrefix(base, "php-fpm") && (strings.HasSuffix(p.Name, "-fpm") || p.Name == "php-fpm"):
			return "php_fpm"
		case (base == "node" || base == "nodejs") && p.Name == "nodejs":
			return "nodejs"
		case strings.HasPrefix(base, "python3") && strings.HasPrefix(p.Name, "python3"):
			return "python"
		case base == "mysqld" && strings.HasPrefix(p.Name, "mysql-server"):
			return "mysql"
		case base == "mariadbd" && strings.HasPrefix(p.Name, "mariadb-server"):
			return "mariadb"
		case base == "redis-server" && p.Name == "redis-server":
			return "redis"
		case base == "redis-check-rdb" && p.Name == "redis-tools" && (unit == "redis-server.service" || strings.HasPrefix(unit, "redis-server@")):
			return "redis"
		case (base == "sshd" || base == "sshd-session") && p.Name == "openssh-server" && (unit == "ssh.service" || unit == "sshd.service" || strings.HasPrefix(unit, "ssh@")):
			return "ssh"
		}
	}
	return "unknown"
}

var depName = regexp.MustCompile(`^(@[a-zA-Z0-9_.-]+/)?[a-zA-Z0-9_.-]{1,100}$`)
var depVersion = regexp.MustCompile(`^[v<>=~^ ]*[0-9][0-9a-zA-Z .<>=~^*+|_-]{0,79}$`)
var requirement = regexp.MustCompile(`^([a-zA-Z0-9_.-]{1,100})==([0-9][a-zA-Z0-9_.+!-]{0,79})(?:\s*;.*)?$`)

func dependencies(root *os.Root, cwd string, readers ...evidenceReader) []Dependency {
	read := chooseReader(readers)
	out := []Dependency{}
	if !strings.HasPrefix(cwd, "/") || len(cwd) > 2048 {
		return out
	}
	for _, name := range []string{"package.json", "requirements.txt"} {
		file := strings.TrimPrefix(cwd, "/") + "/" + name
		b, err := read(root, file, 256<<10)
		if err != nil {
			continue
		}
		evidence := digest(file, string(b))
		if name == "package.json" {
			var manifest struct {
				Dependencies map[string]string `json:"dependencies"`
			}
			if json.Unmarshal(b, &manifest) != nil {
				continue
			}
			keys := []string{}
			for k := range manifest.Dependencies {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				v := manifest.Dependencies[k]
				if depName.MatchString(k) && depVersion.MatchString(v) && len(out) < 200 {
					out = append(out, Dependency{k, v, "npm", evidence, "declared_range"})
				}
			}
		} else {
			for _, line := range strings.Split(string(b), "\n") {
				m := requirement.FindStringSubmatch(strings.TrimSpace(line))
				if m != nil && len(out) < 200 {
					out = append(out, Dependency{m[1], m[2], "PyPI", evidence, "declared_pin"})
				}
			}
		}
	}
	installed := installedDependencies(root, cwd, read)
	seen := map[string]bool{}
	for _, d := range installed {
		seen[d.Ecosystem+"/"+d.Name] = true
	}
	for _, d := range out {
		if !seen[d.Ecosystem+"/"+d.Name] {
			installed = append(installed, d)
		}
	}
	return installed
}

func Scan(ctx context.Context, path string) (Snapshot, error) {
	return scan(ctx, path, &scanCache{})
}
func scan(ctx context.Context, path string, cache *scanCache) (Snapshot, error) {
	start := time.Now()
	result := Snapshot{CollectedAt: start.UTC(), Status: "ready", Assets: []Asset{}, Packages: []Package{}, OS: map[string]string{}, Warnings: []string{}, CollectionStatus: map[string]string{"os": "complete", "listeners": "complete", "processes": "complete", "packages": "complete", "owners": "complete", "dependencies": "complete", "runtime_maps": "complete", "scope_identity": "complete", "source_runtime": "complete"}}
	result.ProcessInstances = []string{}
	root, err := os.OpenRoot(path)
	if err != nil {
		return result, err
	}
	defer root.Close()
	result.RuntimeHostKey = runtimeHostKey(root)
	warned := map[string]bool{}
	warn := func(scope, s string) {
		result.CollectionStatus[scope] = "partial"
		if !warned[s] {
			result.Warnings = append(result.Warnings, s)
			warned[s] = true
			result.Status = "partial"
		}
	}
	if data, err := read(root, "etc/os-release", 16384); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			k, v, ok := strings.Cut(line, "=")
			if ok && (k == "ID" || k == "VERSION_ID" || k == "PRETTY_NAME" || k == "VERSION_CODENAME") {
				result.OS[k] = strings.Trim(v, `"`)
			}
		}
	} else {
		warn("os", "无法读取发行版信息")
	}
	sources := 0
	for _, file := range []struct{ name, proto string }{{"tcp", "tcp"}, {"tcp6", "tcp"}, {"udp", "udp"}, {"udp6", "udp"}} {
		assets, readErr := readInternet(root, "proc/net/"+file.name, file.proto)
		if readErr != nil {
			if !os.IsNotExist(readErr) {
				warn("listeners", "部分网络监听表读取失败")
			}
			continue
		}
		sources++
		result.Assets = append(result.Assets, assets...)
	}
	if sources == 0 {
		return result, errors.New("无法读取任何主机网络监听表")
	}
	if unix, err := readUnix(root); err == nil {
		result.Assets = append(result.Assets, unix...)
	} else {
		warn("listeners", "Unix 监听套接字采集不完整")
	}
	if len(result.Assets) > maxAssets {
		result.Assets = result.Assets[:maxAssets]
		warn("listeners", "监听套接字数量超过本轮 512 项上限")
	}
	indexes := map[string][]int{}
	for i, a := range result.Assets {
		indexes[a.Inode] = append(indexes[a.Inode], i)
	}
	rpmHost := rpmDistribution(result.OS["ID"])
	dbBefore := packageDBGeneration(root, path, rpmHost)
	rows, sweep, err := collectProcessSet(ctx, root, filepath.Clean(path) == string(filepath.Separator), indexes, cache, warn)
	if err != nil {
		return result, err
	}
	result.ProcessSweep = sweep
	cache.apps = collectApplications(ctx, root, filepath.Clean(path) == string(filepath.Separator), rows, sweep)
	if sweep.Clock.Verified {
		result.ProcessLiveness = []string{}
	}
	runtimeCollection := cache.runtimeCollection
	result.RuntimeCollection = &runtimeCollection
	executables := map[string]bool{}
	scopes := map[string]ExecutionScope{}
	dependencySets := map[string]DependencySet{}
	assetDependencySets := map[int]string{}
	for _, row := range rows {
		proc := row.Process
		if proc.DependencySetID != "" {
			dependencySets[proc.DependencySetID] = DependencySet{ID: proc.DependencySetID, ScopeID: proc.ExecutionScope.ID, Dependencies: row.Deps}
		}
		result.ProcessInstances = append(result.ProcessInstances, RuntimeProcessKey(proc))
		if sweep.Clock.Verified {
			result.ProcessLiveness = append(result.ProcessLiveness, RuntimeLivenessKey(proc, sweep.Clock.BootID))
		}
		if scope := proc.ExecutionScope; scope != nil {
			scopes[scope.Kind+"/"+scope.ID] = *scope
		}
		for _, mapped := range proc.MappedFiles {
			executables[mapped] = true
		}
		for _, stale := range proc.StaleMappedFiles {
			executables[stale] = true
		}
		if proc.HostExecutable {
			executables[strings.TrimSuffix(proc.Executable, " (deleted)")] = true
		}
		for _, index := range row.Matches {
			a := &result.Assets[index]
			if len(a.Processes) >= 32 {
				warn("listeners", "部分套接字进程所有者达到 32 项上限")
				continue
			}
			a.Processes = append(a.Processes, proc)
			if before, ok := assetDependencySets[index]; ok && before != proc.DependencySetID {
				a.DependencyConflict = true
			}
			assetDependencySets[index] = proc.DependencySetID
			if proc.DependencySetID == "" || proc.DependencyState != "complete" {
				a.DependencyConflict = true
			}
			a.Dependencies = mergeDependencies(a.Dependencies, row.Deps)
			a.EvidenceIDs = append(a.EvidenceIDs, digest("process", strconv.Itoa(proc.PID), proc.Executable, proc.UID, proc.Unit))
			for _, dep := range row.Deps {
				if !contains(a.EvidenceIDs, dep.Evidence) {
					a.EvidenceIDs = append(a.EvidenceIDs, dep.Evidence)
				}
			}
		}
	}
	for _, scope := range scopes {
		result.ExecutionScopes = append(result.ExecutionScopes, scope)
	}
	if cache.apps != nil {
		if sweep.State != "complete" {
			cache.apps.gaps = appendAppGap(cache.apps.gaps, "process_observation_partial")
		}
		var collection AppCollection
		result.AppEnvironments, collection = cache.apps.snapshot(result.Assets)
		result.AppCollection = &collection
		result.CollectionStatus["app_environments"] = collection.State
		if collection.State != "complete" {
			warn("app_environments", "独立应用环境采集存在缺口；详见位置和搜索路径覆盖")
		}
		cache.apps = nil
	}
	for _, set := range dependencySets {
		result.DependencySets = append(result.DependencySets, set)
	}
	sort.Slice(result.DependencySets, func(i, j int) bool { return result.DependencySets[i].ID < result.DependencySets[j].ID })
	sort.Slice(result.ExecutionScopes, func(i, j int) bool { return result.ExecutionScopes[i].ID < result.ExecutionScopes[j].ID })
	sort.Strings(result.ProcessInstances)
	sort.Strings(result.ProcessLiveness)
	var rpmOwners map[string][]Package
	ownerAliases := runtimeOwnerAliases(root, executables)
	if rpmHost {
		result.Kernel = beginKernelCollection(ctx, root, filepath.Clean(path) == "/")
		for _, file := range kernelPaths(root, result.Kernel) {
			executables[file] = true
		}
		result.Packages, rpmOwners, err = rpmInventoryCached(ctx, path, executables, cache)
		finishKernelCollection(root, result.Kernel, rpmOwners)
		result.CollectionStatus["kernel"] = "complete"
		if result.Kernel.State != "verified" {
			warn("kernel", result.Kernel.Detail)
		}
	} else {
		result.Packages, err = packageDB(root)
	}
	if err != nil {
		if rpmHost {
			warn("packages", "RPM 安装包版本或文件归属采集不完整："+err.Error())
			result.CollectionStatus["owners"] = "partial"
		} else {
			warn("packages", "dpkg 安装包版本采集不完整")
		}
	}
	packages := map[string]Package{}
	for _, p := range result.Packages {
		packages[p.Name] = p
		packages[p.Name+":"+p.Architecture] = p
	}
	owners := map[string][]Package{}
	info, err := root.Open("var/lib/dpkg/info")
	if rpmHost {
		if info != nil {
			info.Close()
		}
		owners = rpmOwners
	} else if err == nil {
		lists, listErr := info.ReadDir(32769)
		info.Close()
		if listErr != nil && listErr != io.EOF {
			warn("owners", "dpkg 文件归属索引读取失败")
		}
		if len(lists) > 32768 {
			lists = lists[:32768]
			warn("owners", "dpkg 文件归属索引达到上限")
		}
		var bytesRead int64
		for _, entry := range lists {
			if err := ctx.Err(); err != nil {
				return result, err
			}
			if !strings.HasSuffix(entry.Name(), ".list") {
				continue
			}
			p, ok := packages[strings.TrimSuffix(entry.Name(), ".list")]
			if !ok {
				continue
			}
			b, err := read(root, "var/lib/dpkg/info/"+entry.Name(), 2<<20)
			if err != nil {
				warn("owners", "部分软件包归属文件未能读取")
				continue
			}
			bytesRead += int64(len(b))
			if bytesRead > 64<<20 {
				warn("owners", "软件包归属读取达到本轮预算")
				break
			}
			for _, file := range strings.Split(string(b), "\n") {
				if executables[file] {
					owners[file] = append(owners[file], p)
				}
			}
		}
	} else {
		warn("owners", "dpkg 文件归属索引不可用")
	}
	applyRuntimeOwnerAliases(owners, ownerAliases)
	result.RuntimeUses = runtimeUses(rows, owners)
	dbAfter := packageDBGeneration(root, path, rpmHost)
	if dbBefore == "" || dbBefore != dbAfter {
		warn("packages", "进程观测与包采集之间的软件包数据库身份未确认一致")
	} else {
		result.PackageDBIdentity = dbAfter
	}
	if runtimeHostKey(root) != result.RuntimeHostKey {
		result.RuntimeHostKey = ""
		warn("source_runtime", "采集期间主机身份改变，未建立可比较的运行组件主体")
	}
	assembleRuntimeComponents(&result, rows, owners, result.RuntimeHostKey, warn)
	for i := range result.Assets {
		a := &result.Assets[i]
		seen := map[string]bool{}
		mappedSeen := map[string]bool{}
		for _, proc := range a.Processes {
			// A service that still runs a replaced library uses its package too.
			for _, files := range [][]string{proc.MappedFiles, proc.StaleMappedFiles} {
				for _, mapped := range files {
					for _, p := range owners[mapped] {
						if !mappedSeen[p.Name] {
							a.RuntimePackages = append(a.RuntimePackages, p)
							mappedSeen[p.Name] = true
						}
					}
				}
			}
			processPackages := []Package{}
			if proc.ExecutionScope.HostDerived() && proc.HostExecutable {
				processPackages = owners[strings.TrimSuffix(proc.Executable, " (deleted)")]
			}
			for _, p := range processPackages {
				if !seen[p.Name] {
					a.Packages = append(a.Packages, p)
					manager := "dpkg"
					if rpmHost {
						manager = "rpm"
					}
					a.EvidenceIDs = append(a.EvidenceIDs, digest(manager, p.Name, p.Version, p.Architecture))
					seen[p.Name] = true
				}
			}
			if kind := identify(proc.Executable, a.Packages, proc.Unit); kind != "unknown" {
				a.ObservedType = kind
			}
			if r := proc.SourceRuntime; r != nil {
				a.EvidenceIDs = append(a.EvidenceIDs, r.EvidenceID)
				if len(a.Packages) == 0 && r.State == "verified" {
					a.ObservedType = "php_fpm"
				}
			}
		}
		sort.Slice(a.Processes, func(i, j int) bool { return a.Processes[i].PID < a.Processes[j].PID })
		sort.Slice(a.Packages, func(i, j int) bool { return a.Packages[i].Name < a.Packages[j].Name })
		sort.Strings(a.EvidenceIDs)
		if len(a.Processes) == 0 {
			warn("processes", "部分监听套接字尚无可确认进程归属")
		}
	}
	sort.Slice(result.Assets, func(i, j int) bool {
		a, b := result.Assets[i], result.Assets[j]
		if a.Protocol != b.Protocol {
			return a.Protocol < b.Protocol
		}
		if a.Port != b.Port {
			return a.Port < b.Port
		}
		return a.Address < b.Address
	})
	if path == "/" {
		result.ListenerSources = map[string]string{"ss": collectSocketEvidence(ctx, root, result.Assets)}
	}
	for i := range result.Assets {
		a := &result.Assets[i]
		if a.Port != 0 {
			id := a.Listener()
			if id.Program == "frps" && a.Protocol == "tcp" && len(a.Processes) == 1 {
				roles := a.Processes[0].frpRoles
				if role := roles[a.Port]; role != "" {
					id.Application = role
					id.ApplicationBasis = "frps_config"
				} else if len(roles) > 0 {
					id.ApplicationBasis = "not_a_declared_endpoint"
				}
			}
			a.ListenerEvidence = &id
		}
	}
	if path == "/" {
		result.ListenerSources["zeek"] = collectPassiveServices(root, result.Assets, time.Now())
	}
	result.DurationMS = time.Since(start).Milliseconds()
	stable, _ := json.Marshal(struct {
		Assets       []Asset
		Packages     []Package
		Kernel       *Kernel
		Uses         []RuntimeUse
		Runtimes     []RuntimeComponent
		Environments []AppEnvironment
	}{result.Assets, result.Packages, result.Kernel, result.RuntimeUses, result.RuntimeComponents, result.AppEnvironments})
	result.Fingerprint = digest(string(stable))
	return result, nil
}
func contains(values []string, s string) bool {
	for _, v := range values {
		if v == s {
			return true
		}
	}
	return false
}
func (s Snapshot) OutboundAssets() []map[string]any {
	out := []map[string]any{}
	for _, a := range s.Assets {
		names := []string{}
		processEvidence := []map[string]any{}
		for _, p := range a.Processes {
			base := filepath.Base(strings.TrimSuffix(p.Executable, " (deleted)"))
			if !contains(names, base) {
				names = append(names, base)
			}
			unitHint := "unclassified"
			if p.Unit == "redis-server.service" || strings.HasPrefix(p.Unit, "redis-server@") {
				unitHint = "redis-server"
			}
			if p.Unit == "ssh.service" || p.Unit == "sshd.service" || strings.HasPrefix(p.Unit, "ssh@") {
				unitHint = "ssh-daemon"
			}
			item := map[string]any{"executable_name": base, "unit_kind": unitHint, "evidence_id": digest("process", strconv.Itoa(p.PID), p.Executable, p.UID, p.Unit)}
			if scope := p.ExecutionScope; scope != nil && scope.Kind != "host" {
				item["execution_scope"] = map[string]string{"kind": scope.Kind, "id": scope.ID}
			}
			if r := p.SourceRuntime; r != nil {
				item["source_runtime"] = map[string]any{"component": r.Component, "version": r.Version, "state": r.State, "code_state": r.CodeState, "evidence_id": r.EvidenceID, "binary_sha256": r.SHA256}
			}
			if unit := outboundUnit(p.Unit); unit != "" {
				item["systemd_unit"] = unit
			}
			if len(p.CommandHints) > 0 {
				item["command_hints"] = p.CommandHints
			}
			if p.AppManifest != "" {
				item["app_manifest_name"] = p.AppManifest
			}
			processEvidence = append(processEvidence, item)
		}
		packages := []map[string]any{}
		for _, p := range a.Packages {
			id := digest("dpkg", p.Name, p.Version, p.Architecture)
			if rpmID := digest("rpm", p.Name, p.Version, p.Architecture); contains(a.EvidenceIDs, rpmID) {
				id = rpmID
			}
			packages = append(packages, map[string]any{"name": p.Name, "version": p.Version, "architecture": p.Architecture, "evidence_id": id})
		}
		out = append(out, map[string]any{"asset_id": a.ID, "protocol": a.Protocol, "port": a.Port, "bind_scope": a.BindScope, "observed_type": a.ObservedType, "listener_identity": a.Listener(), "executable_names": names, "process_evidence": processEvidence, "packages": packages, "dependencies": a.Dependencies, "evidence_ids": a.EvidenceIDs})
	}
	return out
}
func (s Snapshot) String() string {
	return fmt.Sprintf("%d listeners, %d packages", len(s.Assets), len(s.Packages))
}

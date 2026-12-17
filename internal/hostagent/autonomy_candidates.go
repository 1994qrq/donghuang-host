package hostagent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path"
	"sort"
	"strings"
	"sync"
	"time"

	"donghuang/internal/inventory"
)

var authorityEnumeration sync.Mutex

// Suggestions are inventory facts, not an authority source. Root still checks
// the selected paths, ownership, verifier permissions and immutable preview.
type authorityCandidate struct {
	ID         string   `json:"id"`
	Label      string   `json:"label"`
	Workspace  string   `json:"workspace"`
	Runtime    string   `json:"runtime"`
	Ports      []uint16 `json:"ports"`
	Available  bool     `json:"available"`
	Reason     string   `json:"reason"`
	AssetIDs   []string `json:"asset_ids"`
	executable string
	health     []map[string]any
	identities map[string]bool
}

type authorityCandidateFile struct {
	Path  string         `json:"path"`
	Kind  string         `json:"kind"`
	Size  int64          `json:"size"`
	Check map[string]any `json:"check"`
}

type authorityFileResult struct {
	files     []authorityCandidateFile
	truncated bool
	skipped   int
	err       error
}

// Keep one worker even if a filesystem syscall stalls beyond the HTTP budget.
// Cancellation returns to the browser; the slot is released only on real exit.
func runAuthorityEnumeration(ctx context.Context, collect func() authorityFileResult) (authorityFileResult, error) {
	if !authorityEnumeration.TryLock() {
		return authorityFileResult{}, errors.New("上一次业务文件核对仍未结束，请稍后重试；持续发生时请检查业务磁盘或挂载状态")
	}
	complete := make(chan authorityFileResult, 1)
	go func() {
		result := authorityFileResult{}
		defer func() {
			if recover() != nil {
				result = authorityFileResult{err: errors.New("业务文件核对异常终止，请重试")}
			}
			authorityEnumeration.Unlock()
			complete <- result
		}()
		result = collect()
	}()
	select {
	case result := <-complete:
		return result, nil
	case <-ctx.Done():
		return authorityFileResult{}, errors.New("业务文件读取超时，核对尚未完成；请检查业务磁盘或挂载状态后重试")
	}
}

func quickWorkspace(value string) bool {
	if !strings.HasPrefix(value, "/") || path.Clean(value) != value || strings.ContainsAny(value, "\x00\\") || len(value) > 2048 {
		return false
	}
	for _, prefix := range []string{"/proc", "/sys", "/dev", "/run", "/boot", "/root", "/tmp", "/var/tmp", "/etc", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/www/server", "/var/lib", "/var/backups", "/var/log", "/var/cache", "/var/spool", "/snap", "/nix"} {
		if value == prefix || strings.HasPrefix(value, prefix+"/") || strings.HasPrefix(value, prefix+"-") {
			return false
		}
	}
	for _, broad := range []string{"/", "/www", "/www/wwwroot", "/var", "/var/www", "/var/www/html", "/var/lib", "/srv", "/opt", "/home"} {
		if value == broad {
			return false
		}
	}
	parts := strings.Split(strings.TrimPrefix(value, "/"), "/")
	for _, part := range parts {
		if strings.HasPrefix(part, ".") {
			return false
		}
	}
	if len(parts) < 2 || parts[0] == "home" && len(parts) < 3 {
		return false
	}
	return true
}

func quickRuntime(executable string) string {
	base := path.Base(executable)
	if base == "node" || base == "nodejs" {
		return "Node.js"
	}
	if base == "python3" || strings.HasPrefix(base, "python3.") {
		return "Python"
	}
	return ""
}

func quickProtectedProcess(p inventory.Process) bool {
	value := strings.ToLower(p.Executable + " " + p.Unit)
	for _, name := range []string{"donghuang", "sshd", "openssh", "docker", "containerd", "mysqld", "mariadb", "postgres", "redis-server", "mongod", "panel", "backup", "kube", "management"} {
		if strings.Contains(value, name) {
			return true
		}
	}
	return false
}

func authorityCandidates(assets []inventory.Asset, collected time.Time, now time.Time) []authorityCandidate {
	groups := map[string]*authorityCandidate{}
	for _, asset := range assets {
		if asset.Protocol != "tcp" || asset.Port == 0 {
			continue
		}
		for _, p := range asset.Processes {
			if p.WorkingDirectory == "" {
				continue
			}
			key := p.WorkingDirectory
			c := groups[key]
			if c == nil {
				sum := sha256.Sum256([]byte("authority-candidate-v1\x00" + key))
				c = &authorityCandidate{ID: "app-" + hex.EncodeToString(sum[:12]), Label: path.Base(key), Workspace: key, Runtime: quickRuntime(p.Executable), Available: true, Ports: []uint16{}, AssetIDs: []string{}, health: []map[string]any{}, executable: p.Executable, identities: map[string]bool{}}
				groups[key] = c
			}
			c.identities[p.Executable+"\x00"+p.Unit] = true
			c.AssetIDs = appendString(c.AssetIDs, asset.ID)
			seenPort := false
			for _, port := range c.Ports {
				if port == asset.Port {
					seenPort = true
				}
			}
			if !seenPort {
				c.Ports = append(c.Ports, asset.Port)
			}
			scope := p.ExecutionScope
			if !p.HostExecutable || scope == nil || scope.Kind != "host" {
				c.Available, c.Reason = false, "尚未确认主机执行边界；容器或未知命名空间请使用专用授权"
			} else if p.DependencyState != "complete" {
				c.Available, c.Reason = false, "该进程业务目录与依赖采集未完成或超出预算，无法确认快捷文件范围；可在采集完成后重试，持续不完整时使用专家配置"
			} else if quickProtectedProcess(p) || !quickWorkspace(key) {
				c.Available, c.Reason = false, "管理、防护、数据库或共用目录不提供快捷文件授权"
			}
			address := asset.Address
			if address == "0.0.0.0" {
				address = "127.0.0.1"
			}
			if address == "::" {
				address = "::1"
			}
			if address == "127.0.0.1" || address == "::1" {
				exists := false
				for _, check := range c.health {
					if check["address"] == address && check["port"] == asset.Port {
						exists = true
					}
				}
				if !exists && len(c.health) < 4 {
					c.health = append(c.health, map[string]any{"kind": "tcp", "address": address, "port": asset.Port, "timeout_seconds": 2})
				}
			}
		}
	}
	result := []authorityCandidate{}
	for _, c := range groups {
		if label := []rune(c.Label); len(label) > 40 {
			c.Label = string(label[:39]) + "…"
		}
		sort.Slice(c.Ports, func(i, j int) bool { return c.Ports[i] < c.Ports[j] })
		sort.Strings(c.AssetIDs)
		identities := make([]string, 0, len(c.identities))
		for identity := range c.identities {
			identities = append(identities, identity)
		}
		sort.Strings(identities)
		key, _ := json.Marshal([]any{c.Workspace, identities, c.Ports, c.AssetIDs})
		sum := sha256.Sum256(key)
		c.ID = "app-" + hex.EncodeToString(sum[:12])
		if c.Available && len(c.identities) > 1 {
			c.Available, c.Reason = false, "目录由不同程序或服务共用，无法自动确定独立业务边界"
		}
		if c.Available && c.Runtime == "" {
			c.Available, c.Reason = false, "暂未提供此程序的内置语法模板，可使用专家配置"
		}
		if c.Available && len(c.health) == 0 {
			c.Available, c.Reason = false, "未发现该业务可用的本机回环 TCP 监听，需自定义业务检查"
		}
		if c.Available && (collected.IsZero() || now.Sub(collected) > 15*time.Minute || collected.After(now.Add(time.Minute))) {
			c.Available, c.Reason = false, "资产记录已过期，请待资产采集完成后重试"
		}
		sort.Slice(c.Ports, func(i, j int) bool { return c.Ports[i] < c.Ports[j] })
		sort.Strings(c.AssetIDs)
		result = append(result, *c)
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].Available != result[j].Available {
			return result[i].Available
		}
		return result[i].Workspace < result[j].Workspace
	})
	return result
}

// Each opened directory is compared to its no-link observation. The filesystem
// root bounds reads even if an attacker exchanges a path during enumeration.
func quickOpenRoot(root *os.Root, rel string) (*os.Root, error) {
	before, err := root.Lstat(rel)
	if err != nil {
		return nil, err
	}
	if !before.IsDir() || before.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("业务路径包含链接或不是目录")
	}
	opened, err := root.OpenRoot(rel)
	if err != nil {
		return nil, err
	}
	after, err := opened.Stat(".")
	if err != nil || !os.SameFile(before, after) {
		opened.Close()
		return nil, errors.New("目录在读取时改变，请重试")
	}
	return opened, nil
}

func quickWorkspaceRoot(host *os.Root, workspace string) (*os.Root, error) {
	current, err := host.OpenRoot(".")
	if err != nil {
		return nil, err
	}
	for _, part := range strings.Split(strings.TrimPrefix(workspace, "/"), "/") {
		next, e := quickOpenRoot(current, part)
		current.Close()
		if e != nil {
			return nil, e
		}
		current = next
	}
	return current, nil
}

func quickRead(root *os.Root, file string, limit int64) ([]byte, error) {
	before, err := root.Lstat(file)
	if err != nil {
		return nil, err
	}
	if !quickEligibleInfo(before) || before.Size() > limit {
		return nil, errors.New("文件不是有界普通文件")
	}
	parent, err := quickWorkspaceRoot(root, "/"+path.Dir(file))
	if err != nil {
		return nil, err
	}
	defer parent.Close()
	f, err := quickOpenRead(parent, path.Base(file))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	after, err := f.Stat()
	if err != nil || !os.SameFile(before, after) {
		return nil, errors.New("文件读取期间变化")
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if int64(len(b)) > limit {
		return nil, errors.New("文件超过读取上限")
	}
	end, e := f.Stat()
	if e != nil || after.Size() != end.Size() || !after.ModTime().Equal(end.ModTime()) {
		return nil, errors.New("文件读取期间变化")
	}
	return b, err
}

func quickFileKind(name string) string {
	lower := strings.ToLower(name)
	if strings.HasPrefix(lower, ".") {
		return ""
	}
	if lower == "auth.json" || lower == "env.json" || lower == "db.json" || lower == "kubeconfig.json" {
		return ""
	}
	for _, excluded := range []string{"secret", "credential", "password", "token", "lock", "backup", "cache", "database", "creds", "key", "service-account", "adminsdk", "private", "passwd"} {
		if strings.Contains(lower, excluded) {
			return ""
		}
	}
	switch path.Ext(name) {
	case ".json":
		return "json"
	case ".toml":
		return "toml"
	case ".py":
		return "python_ast"
	case ".js", ".mjs", ".cjs":
		return "node_syntax"
	}
	return ""
}

func quickModule(root *os.Root, rel string) (string, error) {
	if strings.HasSuffix(rel, ".cjs") {
		return "commonjs", nil
	}
	if strings.HasSuffix(rel, ".mjs") {
		return "module", nil
	}
	for dir := path.Dir(rel); ; dir = path.Dir(dir) {
		file := path.Join(dir, "package.json")
		b, err := quickRead(root, file, 128<<10)
		if err == nil {
			var value map[string]json.RawMessage
			if json.Unmarshal(b, &value) != nil {
				return "", errors.New("package.json 无效")
			}
			for key := range value {
				if strings.EqualFold(key, "type") && key != "type" {
					return "", errors.New("package.json 含歧义的模块类型键")
				}
			}
			var mode string
			if json.Unmarshal(value["type"], &mode) != nil || mode != "module" && mode != "commonjs" {
				return "", errors.New(".js 需要最近 package.json 明确声明 type")
			}
			return mode, nil
		}
		if !os.IsNotExist(err) {
			return "", err
		}
		if dir == "." {
			break
		}
	}
	return "", errors.New(".js 缺少可确认的模块模式")
}

func quickCandidateFiles(ctx context.Context, hostPath string, candidate authorityCandidate, toml bool) ([]authorityCandidateFile, bool, int, error) {
	host, err := os.OpenRoot(hostPath)
	if err != nil {
		return nil, false, 0, err
	}
	defer host.Close()
	root, err := quickWorkspaceRoot(host, candidate.Workspace)
	if err != nil {
		return nil, false, 0, err
	}
	defer root.Close()
	files := []authorityCandidateFile{}
	truncated, skipped := false, 0
	// Never recursively sweep dependencies, uploads, secrets or caches. At most
	// three small, explicitly named application directories are enumerated.
	for _, dir := range []string{".", "src", "server"} {
		if ctx.Err() != nil {
			return nil, false, skipped, ctx.Err()
		}
		opened, e := quickOpenRoot(root, dir)
		if os.IsNotExist(e) {
			continue
		}
		if e != nil {
			skipped++
			continue
		}
		handle, e := opened.Open(".")
		if e != nil {
			opened.Close()
			skipped++
			continue
		}
		entries, e := handle.ReadDir(129)
		handle.Close()
		if e != nil && e != io.EOF {
			opened.Close()
			return nil, false, skipped, e
		}
		if len(entries) > 128 {
			truncated = true
			entries = entries[:128]
		}
		sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
		for _, entry := range entries {
			if ctx.Err() != nil {
				opened.Close()
				return nil, false, skipped, ctx.Err()
			}
			kind := quickFileKind(entry.Name())
			if kind == "" || entry.Type()&os.ModeSymlink != 0 || entry.IsDir() {
				continue
			}
			if kind == "toml" && !toml || kind == "node_syntax" && candidate.Runtime != "Node.js" || kind == "python_ast" && candidate.Runtime != "Python" {
				skipped++
				continue
			}
			info, e := opened.Lstat(entry.Name())
			if e != nil || !quickEligibleInfo(info) || info.Size() > 1<<20 {
				skipped++
				continue
			}
			rel := path.Join(dir, entry.Name())
			target := path.Join(candidate.Workspace, rel)
			check := map[string]any{"kind": kind, "path": target, "timeout_seconds": 2}
			if kind == "node_syntax" {
				mode, e := quickModule(root, rel)
				if e != nil {
					skipped++
					continue
				}
				check["workspace"], check["executable"], check["module_type"] = candidate.Workspace, candidate.executable, mode
			}
			if kind == "python_ast" {
				check["workspace"] = candidate.Workspace
				check["executable"] = candidate.executable
			}
			files = append(files, authorityCandidateFile{Path: target, Kind: kind, Size: info.Size(), Check: check})
			if len(files) >= 48 {
				truncated = true
				break
			}
		}
		opened.Close()
		if len(files) >= 48 {
			break
		}
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	return files, truncated, skipped, nil
}

// This gate proves coverage needed to suggest a file scope, not a software
// version or repair. Library mapping gaps remain visible and must still block
// the stricter package runtime proofs. Unknown/legacy partial reasons fail closed.
func authorityProcessCoverage(snapshot inventory.Snapshot, now time.Time) bool {
	if snapshot.Status != "ready" && snapshot.Status != "partial" {
		return false
	}
	for _, source := range []string{"processes", "scope_identity", "listeners"} {
		if snapshot.CollectionStatus[source] != "complete" {
			return false
		}
	}
	s := snapshot.ProcessSweep
	if s == nil || s.Version != 1 || strings.TrimSpace(s.EvidenceID) == "" ||
		s.StartedAt.IsZero() || s.EndedAt.IsZero() || s.EndedAt.Before(s.StartedAt) ||
		s.EndedAt.After(now.Add(time.Minute)) || now.Sub(s.EndedAt) > 15*time.Minute {
		return false
	}
	for _, count := range []int{s.Enumerated, s.Inspected, s.Vanished, s.KernelThreads, s.Zombies, s.Unreadable, s.MapsIncomplete, s.UnknownScopes, s.LateObserved, s.HostProcesses} {
		if count < 0 || count > 8192 {
			return false
		}
	}
	if s.Enumerated == 0 || s.Inspected == 0 || s.Unreadable != 0 || s.UnknownScopes != 0 ||
		s.Enumerated != s.Inspected+s.Vanished+s.KernelThreads+s.Zombies+s.Unreadable ||
		s.MapsIncomplete > s.Inspected || s.HostProcesses > s.Inspected || s.LateObserved > s.Enumerated {
		return false
	}
	if s.State == "complete" {
		return len(s.PartialReasons) == 0 && s.MapsIncomplete == 0
	}
	return snapshot.Status == "partial" && s.State == "partial" && s.MapsIncomplete > 0 &&
		len(s.PartialReasons) == 1 && s.PartialReasons[0] == "runtime_maps"
}

// No filesystem path is accepted from the browser. This handler runs outside
// autonomyMu and holds the state lock only while copying small process facts.
func (a *Agent) serveAuthorityCandidates(w http.ResponseWriter, r *http.Request, route string) bool {
	const prefix = "autonomy/authorization/candidates"
	if route != prefix && !strings.HasPrefix(route, prefix+"/") {
		return false
	}
	if r.Method != http.MethodGet {
		http.NotFound(w, r)
		return true
	}
	if r.URL.RawQuery != "" {
		apiError(w, errors.New("候选接口只接受已发现业务 ID，不接受路径或其他参数"))
		return true
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	if err := a.mu.LockContext(ctx, time.Second); err != nil {
		apiError(w, err)
		return true
	}
	assets := make([]inventory.Asset, 0, len(a.inventory.Assets))
	for _, asset := range a.inventory.Assets {
		if asset.Protocol != "tcp" {
			continue
		}
		copy := inventory.Asset{ID: asset.ID, Protocol: asset.Protocol, Address: asset.Address, Port: asset.Port}
		for _, p := range asset.Processes {
			var scope *inventory.ExecutionScope
			if p.ExecutionScope != nil {
				v := *p.ExecutionScope
				scope = &v
			}
			copy.Processes = append(copy.Processes, inventory.Process{Executable: p.Executable, Unit: p.Unit, WorkingDirectory: p.WorkingDirectory, ExecutionScope: scope, HostExecutable: p.HostExecutable, DependencyState: p.DependencyState})
		}
		assets = append(assets, copy)
	}
	collected, state, hostPath := a.inventory.CollectedAt, a.inventory.Status, a.sensorRoot
	processesComplete := authorityProcessCoverage(a.inventory, time.Now())
	a.mu.Unlock()
	candidates := authorityCandidates(assets, collected, time.Now())
	if !processesComplete {
		for i := range candidates {
			candidates[i].Available = false
			candidates[i].Reason = "进程或执行边界采集不完整，请待采集完成后重试"
		}
	}
	truncatedList := len(candidates) > 64
	if truncatedList {
		candidates = candidates[:64]
	}
	if route == prefix {
		detail := "来自最近一次结构化资产采集，仅列出已观测的 TCP 业务；不涵盖未监听进程、cron 或未采集资产。快捷授权不包含容器、私有挂载空间、管理服务、自动重启或任意命令。"
		if state != "ready" {
			detail += " 本次整体资产采集尚不完整，只对已完整采集的进程和执行边界提供候选。"
		}
		if truncatedList {
			detail += " 业务候选超过64个，当前仅显示前64个。"
		}
		writeAPI(w, map[string]any{"items": candidates, "collected_at": collected, "state": state, "truncated": truncatedList, "detail": detail})
		return true
	}
	identifier := strings.TrimPrefix(route, prefix+"/")
	var selected *authorityCandidate
	for i := range candidates {
		if candidates[i].ID == identifier {
			selected = &candidates[i]
			break
		}
	}
	if selected == nil {
		http.NotFound(w, r)
		return true
	}
	if !selected.Available {
		apiError(w, errors.New(selected.Reason))
		return true
	}
	var management struct {
		Toml bool `json:"toml"`
	}
	_ = json.Unmarshal(a.autonomyPolicyView().Management, &management)
	result, err := runAuthorityEnumeration(ctx, func() authorityFileResult {
		files, truncated, skipped, err := quickCandidateFiles(ctx, hostPath, *selected, management.Toml)
		return authorityFileResult{files, truncated, skipped, err}
	})
	if err != nil {
		w.Header().Set("Retry-After", "5")
		w.WriteHeader(http.StatusServiceUnavailable)
		writeAPI(w, map[string]any{"error": err.Error(), "busy": true, "code": "authorization_files_busy"})
		return true
	}
	files, truncated, skipped, err := result.files, result.truncated, result.skipped, result.err
	if err != nil {
		apiError(w, errors.New("无法读取该业务候选文件："+err.Error()))
		return true
	}
	detail := "仅枚举业务根目录、src、server 中有内置语法检查的普通文件；最多选 12 个。端口检查仅表示当前服务存活，不能证明新代码已生效。"
	if skipped > 0 {
		detail += " 部分文件因大小、模块模式、格式或权限条件不满足而未列出；.js 须在最近的 package.json 显式声明 type。"
	}
	if truncated {
		detail += " 枚举已达到数量上限，未扫描的文件不在本次授权中。"
	}
	writeAPI(w, map[string]any{"candidate": selected, "files": files, "health_checks": selected.health, "truncated": truncated, "detail": detail})
	return true
}

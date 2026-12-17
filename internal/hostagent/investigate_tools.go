package hostagent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	packagerules "donghuang/deploy/linux"
)

// The lookups behind investigate.go. Each one reads through os.Root below the
// host root, is bounded in what it returns, and reports "not there" as a
// finding rather than a failure: a script that has been deleted since the
// alert is something the model needs to know.

func hostRel(p string) string {
	if r := strings.TrimPrefix(p, "/"); r != "" {
		return r
	}
	return "."
}

func stamp(t time.Time) string { return t.UTC().Format(time.RFC3339) }

// resolveHost follows symbolic links the way the kernel would, but below the
// host root. os.Root refuses absolute links, and a real system is full of
// them (/etc/systemd/system/*.service, /etc/alternatives, /var/run). With
// last false the final element is left alone, so a link can be described.
func resolveHost(fs *os.Root, p string, last bool) string {
	for hops := 0; hops < 16; hops++ {
		parts := strings.Split(strings.Trim(p, "/"), "/")
		dir, followed := "/", false
		for i, part := range parts {
			if i == len(parts)-1 && !last {
				break
			}
			here := path.Join(dir, part)
			info, err := fs.Lstat(hostRel(here))
			if err != nil {
				return p
			}
			if info.Mode()&os.ModeSymlink != 0 {
				target, err := fs.Readlink(hostRel(here))
				if err != nil {
					return p
				}
				if !strings.HasPrefix(target, "/") {
					target = path.Join(dir, target)
				}
				p, followed = path.Join(append([]string{"/", target}, parts[i+1:]...)...), true
				break
			}
			dir = here
		}
		if !followed {
			return p
		}
	}
	return p
}

// followed resolves a requested path and checks the place it leads to by the
// same rules as the request itself.
func followed(fs *os.Root, p string, last bool) (string, error) {
	return hostPath(resolveHost(fs, p, last))
}

func (a *Agent) accountOf(uid string, z *aliaser) string {
	if uid == "" {
		return ""
	}
	a.mu.Lock()
	name := a.accountNamesLocked()[uid]
	a.mu.Unlock()
	if name == "" {
		return "UID " + uid
	}
	return z.text(name)
}

// sensorHead reads the start of a regular file, without following a link in
// its last element.
func sensorHead(fs *os.Root, p string, max int64) ([]byte, error) {
	f, err := fs.OpenFile(hostRel(p), behaviorReadFlags, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() {
		return nil, chatError("不是普通文件")
	}
	return io.ReadAll(io.LimitReader(f, max))
}

func sameHashFile(a, b os.FileInfo) bool {
	if a == nil || b == nil || !a.Mode().IsRegular() || !b.Mode().IsRegular() || !os.SameFile(a, b) || a.Size() != b.Size() || !a.ModTime().Equal(b.ModTime()) || a.Mode() != b.Mode() {
		return false
	}
	au, ac := sensorFileOwner(a)
	bu, bc := sensorFileOwner(b)
	return au == bu && ac.Equal(bc)
}

func fileHash(fs *os.Root, p string, expected os.FileInfo, limit int64) string {
	if expected == nil || !expected.Mode().IsRegular() || expected.Size() > limit {
		return ""
	}
	f, err := fs.OpenFile(hostRel(p), behaviorReadFlags, 0)
	if err != nil {
		return ""
	}
	defer f.Close()
	before, err := f.Stat()
	if err != nil || !sameHashFile(expected, before) || before.Size() > limit {
		return ""
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, limit+1))
	if err != nil || n != before.Size() {
		return ""
	}
	after, err := f.Stat()
	if err != nil || !sameHashFile(before, after) {
		return ""
	}
	current, err := fs.Lstat(hostRel(p))
	if err != nil || !sameHashFile(after, current) {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

func binaryFormat(head []byte) (string, bool) {
	probe := head[:min(len(head), 8192)]
	for _, magic := range []struct{ sign, name string }{{"\x7fELF", "ELF 可执行程序或库"}, {"\x1f\x8b", "gzip 压缩包"}, {"PK\x03\x04", "zip 压缩包"}, {"BZh", "bzip2 压缩包"}, {"\xfd7zXZ", "xz 压缩包"}} {
		if bytes.HasPrefix(probe, []byte(magic.sign)) {
			return magic.name, true
		}
	}
	// The probe may end inside a multi-byte character; that is not binary.
	// Only an unfinished last character is set aside: cutting a fixed number
	// of bytes would split the one before it, and Chinese text would look
	// binary two times out of three.
	end := len(probe)
	for back := 1; back <= min(utf8.UTFMax-1, end); back++ {
		if utf8.RuneStart(probe[end-back]) {
			if !utf8.FullRune(probe[end-back:]) {
				end -= back
			}
			break
		}
	}
	if bytes.IndexByte(probe, 0) >= 0 || !utf8.Valid(probe[:end]) {
		return "未知的二进制格式", true
	}
	return "", false
}

func missing(err error) bool { return os.IsNotExist(err) }

func (a *Agent) checkReadFile(ctx context.Context, root, p string, line int, z *aliaser, progress func(string)) (map[string]any, string, error) {
	fs, err := os.OpenRoot(root)
	if err != nil {
		return nil, "", chatError("读不到服务器上的文件")
	}
	defer fs.Close()
	asked := p
	if p, err = followed(fs, p, true); err != nil {
		return nil, "", err
	}
	info, err := fs.Lstat(hostRel(p))
	switch {
	case missing(err):
		return map[string]any{"exists": false, "note": "文件现在不存在，可能已被删除或移动"}, "文件不存在（可能已被删除）", nil
	case err != nil:
		return nil, "", chatError("读不到这个文件")
	case info.Mode()&os.ModeSymlink != 0:
		target, _ := fs.Readlink(hostRel(p))
		return map[string]any{"exists": true, "symlink_to": outbound(target, z)}, "是符号链接，指向 " + target, nil
	case info.IsDir():
		return nil, "", chatError("这是目录，请用 list_dir")
	case !info.Mode().IsRegular():
		return nil, "", chatError("不是普通文件")
	case secretPath(p) || secretPath(asked):
		return map[string]any{"exists": true, "withheld": "这是存放密钥或口令的文件，内容不提供给 AI", "size_bytes": info.Size(), "modified": stamp(info.ModTime())}, "是密钥或口令文件，没有读取内容", nil
	}
	head, err := sensorHead(fs, p, maxFileHead)
	if err != nil {
		return nil, "", chatError("读不到这个文件")
	}
	if format, binary := binaryFormat(head); binary {
		result := map[string]any{"exists": true, "binary": true, "format": format, "size_bytes": info.Size(), "modified": stamp(info.ModTime())}
		note := a.fileFingerprint(ctx, fs, root, p, info, result, progress)
		if note == "" {
			note = "只取了指纹"
		}
		return result, "是二进制文件（" + format + "），" + note, nil
	}
	lines := strings.Split(strings.TrimRight(maskFileSecrets(asked, maskFileSecrets(p, strings.ToValidUTF8(string(head), ""))), "\n"), "\n")
	whole := info.Size() <= maxFileHead
	result := map[string]any{"exists": true, "size_bytes": info.Size(), "modified": stamp(info.ModTime())}
	hashNote := ""
	if whole {
		hashNote = a.fileFingerprint(ctx, fs, root, p, info, result, progress)
	} else {
		// A text excerpt (especially a live log) must not trigger a full-file
		// read. file_info remains the explicit complete-fingerprint operation.
		result["sha256_state"] = "not_requested"
		hashNote = "这里只读取文本片段；需要整文件 SHA256 时可用 file_info 按资源预算计算"
		result["sha256_note"] = hashNote
	}
	if p != asked {
		result["is_link_to"] = outbound(p, z)
	}
	if whole {
		result["total_lines"] = len(lines)
	}
	if len(head) == 0 {
		result["content"] = ""
		return result, "文件是空的", nil
	}
	start := max(1, line)
	if start > len(lines) {
		if !whole {
			result["note"], result["more_below"] = "起始行超出本次读取的前 256 KiB 范围，后续内容尚未读取", true
			return result, "请求的行尚未读取，不能据此认定已经到达文件末尾", nil
		}
		result["note"] = "起始行超出了文件末尾"
		return result, "起始行超出了文件末尾", nil
	}
	var b strings.Builder
	end := start - 1
	for end < len(lines) && end-start+1 < maxFileLines && b.Len() < maxFileBytes {
		b.WriteString(clipRunes(strings.TrimRight(lines[end], "\r"), 400))
		b.WriteByte('\n')
		end++
	}
	result["from_line"], result["to_line"] = start, end
	result["more_below"] = end < len(lines) || !whole
	if !whole && len(head) > 0 && head[len(head)-1] != '\n' {
		result["last_line_truncated"] = true
	}
	result["content"] = z.text(b.String())
	summary := "读了第 " + itoa(start) + "–" + itoa(end) + " 行"
	if whole {
		summary += "，全文 " + itoa(len(lines)) + " 行"
	}
	if hashNote != "" {
		summary += "；" + hashNote
	}
	return result, summary, nil
}

// dpkgOwner finds the installed package that ships a path. known is false
// when the host has no dpkg database to ask.
func dpkgOwner(root, p string) (pkg string, known bool) {
	return dpkgOwnerContext(context.Background(), root, p)
}

func dpkgOwnerContext(ctx context.Context, root, p string) (pkg string, known bool) {
	if ctx.Err() != nil {
		return "", false
	}
	fs, err := os.OpenRoot(root)
	if err != nil {
		return "", false
	}
	dir, err := fs.Open("var/lib/dpkg/info")
	fs.Close()
	if err != nil {
		return "", false
	}
	const limit = 60000
	names, _ := dir.Readdirnames(limit)
	dir.Close()
	lists := []string{}
	for _, name := range names {
		if strings.HasSuffix(name, ".list") {
			lists = append(lists, "/var/lib/dpkg/info/"+name)
		}
	}
	// "Not from any package" is a strong statement; make it only after
	// reading the whole database.
	if len(lists) == 0 || len(names) >= limit {
		return "", false
	}
	sort.Strings(lists)
	// On a merged-/usr system a file is recorded under either spelling.
	wanted := [][]byte{[]byte(p + "\n")}
	if strings.HasPrefix(p, "/usr/") {
		wanted = append(wanted, []byte(strings.TrimPrefix(p, "/usr")+"\n"))
	} else if strings.HasPrefix(p, "/bin/") || strings.HasPrefix(p, "/sbin/") || strings.HasPrefix(p, "/lib") {
		wanted = append(wanted, []byte("/usr"+p+"\n"))
	}
	budget := int64(96 << 20)
	for _, name := range lists {
		if ctx.Err() != nil {
			return "", false
		}
		b, err := sensorRead(root, name, 8<<20)
		if err != nil {
			return "", false
		}
		if budget -= int64(len(b)); budget < 0 {
			return "", false
		}
		b = append(b, '\n')
		for _, w := range wanted {
			if bytes.HasPrefix(b, w) || bytes.Contains(b, append([]byte("\n"), w...)) {
				base := strings.TrimSuffix(path.Base(name), ".list")
				if i := strings.IndexByte(base, ':'); i > 0 {
					base = base[:i]
				}
				return base, true
			}
		}
	}
	return "", true
}

func fileKind(mode os.FileMode) string {
	switch {
	case mode&os.ModeSymlink != 0:
		return "符号链接"
	case mode.IsDir():
		return "目录"
	case mode.IsRegular():
		return "普通文件"
	}
	return "特殊文件"
}

func (a *Agent) checkFileInfo(ctx context.Context, root, p string, z *aliaser, progress func(string)) (map[string]any, string, error) {
	asked := p
	fs, err := os.OpenRoot(root)
	if err != nil {
		return nil, "", chatError("读不到服务器上的文件")
	}
	defer fs.Close()
	a.mu.Lock()
	actor, recorded := a.state.Sensors.PathActors[p]
	history := []map[string]any{}
	for i := len(a.state.Events) - 1; i >= 0 && len(history) < 5; i-- {
		if e := a.state.Events[i]; e.Path == p {
			history = append(history, map[string]any{"time": stamp(e.Time), "what": kindLabel(e.Kind)})
		}
	}
	a.mu.Unlock()
	result := map[string]any{}
	if recorded {
		chain := []string{}
		for _, link := range actor.Chain {
			chain = append(chain, outbound(strings.TrimSuffix(link.Executable, " (deleted)"), z))
		}
		result["audit_record"] = map[string]any{"time": stamp(actor.Time), "operation": actor.Operation, "by_program": outbound(actor.Exe, z), "process_chain_leaf_first": chain}
	}
	if len(history) > 0 {
		result["recorded_events"] = history
	}
	if p, err = followed(fs, p, false); err != nil {
		return nil, "", err
	}
	info, err := fs.Lstat(hostRel(p))
	if missing(err) {
		result["exists"] = false
		return result, "不存在（可能已被删除）", nil
	}
	if err != nil {
		return nil, "", chatError("读不到这个路径")
	}
	kind := fileKind(info.Mode())
	uid, changed := sensorFileOwner(info)
	owner := a.accountOf(uid, z)
	result["exists"], result["type"], result["size_bytes"], result["mode"], result["modified"] = true, kind, info.Size(), info.Mode().String(), stamp(info.ModTime())
	summary := kind
	if owner != "" {
		result["owner"] = owner
		summary += "，属主 " + owner
	}
	summary += "，" + info.ModTime().Local().Format("01-02 15:04") + " 修改"
	if !changed.IsZero() {
		result["inode_changed"] = stamp(changed)
	}
	if info.Mode()&os.ModeSetuid != 0 {
		result["setuid"] = true
	}
	if info.Mode()&os.ModeSymlink != 0 {
		target, _ := fs.Readlink(hostRel(p))
		result["symlink_to"] = outbound(target, z)
	}
	if info.Mode().IsRegular() {
		if secretPath(asked) {
			result["sha256_state"] = "withheld"
			summary += "；密钥或口令文件不计算指纹"
		} else if note := a.fileFingerprint(ctx, fs, root, p, info, result, progress); note != "" {
			summary += "；" + note
		}
		if pkg, known := dpkgOwnerContext(ctx, root, p); known {
			if pkg == "" {
				result["from_package"] = "不属于任何已安装的软件包"
				summary += "，不属于任何软件包"
			} else {
				result["from_package"] = pkg
				summary += "，来自软件包 " + pkg
			}
		}
	}
	return result, summary, nil
}

func (a *Agent) checkListDir(root, p string, z *aliaser) (map[string]any, string, error) {
	fs, err := os.OpenRoot(root)
	if err != nil {
		return nil, "", chatError("读不到服务器上的文件")
	}
	defer fs.Close()
	if p, err = followed(fs, p, true); err != nil {
		return nil, "", err
	}
	dir, err := fs.Open(hostRel(p))
	if missing(err) {
		return map[string]any{"exists": false}, "目录不存在", nil
	}
	if err != nil {
		return nil, "", chatError("读不到这个目录")
	}
	defer dir.Close()
	if info, err := dir.Stat(); err != nil || !info.IsDir() {
		return nil, "", chatError("这不是目录，请用 file_info 或 read_file")
	}
	entries, _ := dir.ReadDir(400)
	type row struct {
		info os.FileInfo
		name string
	}
	rows := []row{}
	for _, entry := range entries {
		if info, err := entry.Info(); err == nil {
			rows = append(rows, row{info, entry.Name()})
		}
	}
	// Newest first: in a shared directory the recent files are the question.
	sort.Slice(rows, func(i, j int) bool { return rows[i].info.ModTime().After(rows[j].info.ModTime()) })
	items := []map[string]any{}
	for _, r := range rows {
		if len(items) >= 80 {
			break
		}
		uid, _ := sensorFileOwner(r.info)
		item := map[string]any{"name": outbound(clipRunes(r.name, 120), z), "type": fileKind(r.info.Mode()), "size_bytes": r.info.Size(), "mode": r.info.Mode().String(), "modified": stamp(r.info.ModTime())}
		if owner := a.accountOf(uid, z); owner != "" {
			item["owner"] = owner
		}
		items = append(items, item)
	}
	result := map[string]any{"exists": true, "entries_newest_first": items, "listed": len(items), "total": len(rows)}
	summary := "共 " + itoa(len(rows)) + " 项"
	if len(entries) == 400 {
		result["total_note"] = "目录里超过 400 项，只看了其中 400 项"
		summary = "超过 400 项，看了最近修改的 " + itoa(len(items)) + " 项"
	}
	return result, summary, nil
}

func (a *Agent) listening(match func(pid int, unit string) bool) []map[string]any {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := []map[string]any{}
	for _, asset := range a.inventory.Assets {
		if asset.Port == 0 || len(out) >= 12 {
			continue
		}
		for _, p := range asset.Processes {
			if match(p.PID, p.Unit) {
				out = append(out, map[string]any{"port": asset.Port, "protocol": asset.Protocol, "bind_scope": asset.BindScope})
				break
			}
		}
	}
	return out
}

func commandLine(root string, pid int, z *aliaser) string {
	b, err := sensorRead(root, "/proc/"+itoa(pid)+"/cmdline", 16384)
	if err != nil {
		return ""
	}
	return outbound(clipRunes(strings.TrimSpace(strings.ReplaceAll(string(b), "\x00", " ")), 600), z)
}

func (a *Agent) checkProcess(root string, pid int, z *aliaser) (map[string]any, string, error) {
	p, err := readProcessEvidence(root, pid)
	if err != nil {
		if _, statErr := sensorRead(root, "/proc/"+itoa(pid)+"/comm", 256); statErr == nil {
			return nil, "", chatError("这个进程在运行，但读不到它的详细信息")
		}
		return map[string]any{"running": false, "note": "这个进程现在不在运行；PID 可能已经被别的程序复用"}, "这个进程已经不在运行", nil
	}
	exe := strings.TrimSuffix(p.Executable, " (deleted)")
	account := a.accountOf(p.UID, z)
	result := map[string]any{"running": true, "pid": pid, "start_ticks": p.StartTicks, "executable": outbound(exe, z), "command_line": commandLine(root, pid, z), "runs_as": account}
	nativeFacts(result, &checkExecutionFacts{Running: factBool(true), PID: pid, StartTicks: p.StartTicks, Executable: exe, Unit: p.Unit, Exists: factBool(true)})
	if exe != p.Executable {
		result["executable_deleted_from_disk"] = true
	}
	if p.Unit != "" {
		result["service_unit"] = p.Unit
	}
	if fs, err := os.OpenRoot(root); err == nil {
		if cwd, err := fs.Readlink("proc/" + itoa(pid) + "/cwd"); err == nil {
			result["working_dir"] = outbound(cwd, z)
		}
		fs.Close()
	}
	a.mu.Lock()
	boot := a.sensorBootTime
	a.mu.Unlock()
	if ticks, err := strconv.ParseInt(p.StartTicks, 10, 64); err == nil && !boot.IsZero() {
		result["started"] = stamp(boot.Add(time.Duration(ticks) * 10 * time.Millisecond))
	}
	parents := []map[string]any{}
	for _, parent := range processChain(root, p.PPID) {
		item := map[string]any{"pid": parent.PID, "executable": outbound(strings.TrimSuffix(parent.Executable, " (deleted)"), z), "runs_as": a.accountOf(parent.UID, z)}
		if parent.Unit != "" {
			item["service_unit"] = parent.Unit
		}
		parents = append(parents, item)
	}
	result["parents_nearest_first"] = parents
	if ports := a.listening(func(owner int, _ string) bool { return owner == pid }); len(ports) > 0 {
		result["listening"] = ports
	}
	if pkg, known := dpkgOwner(root, exe); known {
		if pkg == "" {
			pkg = "不属于任何已安装的软件包"
		}
		result["executable_from_package"] = pkg
	}
	return result, path.Base(exe) + "，以 " + account + " 身份运行", nil
}

func (a *Agent) checkFindProcess(root, name string, z *aliaser) (map[string]any, string, error) {
	needle := strings.ToLower(strings.TrimSpace(name))
	if utf8.RuneCountInString(needle) < 2 || len(needle) > 120 {
		return nil, "", chatError("需要 pid，或至少两个字符的程序名")
	}
	fs, err := os.OpenRoot(root)
	if err != nil {
		return nil, "", chatError("读不到进程列表")
	}
	dir, err := fs.Open("proc")
	if err != nil {
		fs.Close()
		return nil, "", chatError("读不到进程列表")
	}
	names, _ := dir.Readdirnames(16384)
	dir.Close()
	fs.Close()
	matches, total := []map[string]any{}, 0
	for _, entry := range names {
		pid, err := strconv.Atoi(entry)
		if err != nil {
			continue
		}
		b, _ := sensorRead(root, "/proc/"+entry+"/cmdline", 16384)
		line := strings.TrimSpace(strings.ReplaceAll(string(b), "\x00", " "))
		p, err := readProcessEvidence(root, pid)
		if err != nil {
			// Without the right to read the link, the short name still tells.
			comm, _ := sensorRead(root, "/proc/"+entry+"/comm", 256)
			p = ProcessEvidence{PID: pid, Executable: strings.TrimSpace(string(comm))}
		}
		if !strings.Contains(strings.ToLower(p.Executable+" "+line), needle) {
			continue
		}
		if total++; len(matches) < 15 {
			item := map[string]any{"pid": pid, "executable": outbound(strings.TrimSuffix(p.Executable, " (deleted)"), z), "command_line": outbound(clipRunes(line, 240), z), "runs_as": a.accountOf(p.UID, z)}
			if p.Unit != "" {
				item["service_unit"] = p.Unit
			}
			matches = append(matches, item)
		}
	}
	if total == 0 {
		return map[string]any{"matches": matches, "note": "没有正在运行的进程匹配"}, "没有找到正在运行的匹配进程", nil
	}
	return map[string]any{"matches": matches, "total": total}, "找到 " + itoa(total) + " 个进程", nil
}

var checkUnitName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9@_.:-]{0,120}\.(service|timer|socket)$`)

func (a *Agent) checkService(root, name string, z *aliaser) (map[string]any, string, error) {
	a.mu.Lock()
	live := a.sensorRoot
	a.mu.Unlock()
	unit := strings.TrimSpace(name)
	if !strings.Contains(unit, ".") {
		unit += ".service"
	}
	if !checkUnitName.MatchString(unit) {
		return nil, "", chatError("需要一个 systemd 服务名，例如 nginx.service")
	}
	fs, err := os.OpenRoot(root)
	if err != nil {
		return nil, "", chatError("读不到服务器上的文件")
	}
	defer fs.Close()
	result := map[string]any{"unit": z.text(unit)}
	definition := ""
	for _, dir := range []string{"/etc/systemd/system", "/run/systemd/system", "/usr/local/lib/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system"} {
		if info, err := fs.Stat(hostRel(resolveHost(fs, dir+"/"+unit, true))); err == nil && info.Mode().IsRegular() {
			definition = resolveHost(fs, dir+"/"+unit, true)
			result["definition_file"], result["definition_modified"] = z.text(definition), stamp(info.ModTime())
			result["origin"] = "管理员或某个程序后来添加的"
			if strings.Contains(definition, "/lib/") {
				result["origin"] = "随软件包安装的"
			}
			break
		}
	}
	parts := []string{}
	if definition == "" {
		result["defined"] = false
		parts = append(parts, "没有找到定义文件")
	} else {
		if head, err := sensorHead(fs, definition, 64<<10); err == nil {
			lines := strings.Split(maskSecrets(strings.ToValidUTF8(string(head), "")), "\n")
			result["definition"] = z.text(strings.Join(lines[:min(len(lines), 80)], "\n"))
		}
		if pkg, known := dpkgOwner(root, definition); known {
			if pkg == "" {
				pkg = "不属于任何已安装的软件包"
			}
			result["definition_from_package"] = pkg
		}
		parts = append(parts, "有定义文件")
	}
	enabled := false
	if dir, err := fs.Open("etc/systemd/system"); err == nil {
		names, _ := dir.Readdirnames(2000)
		dir.Close()
		for _, wants := range names {
			if strings.HasSuffix(wants, ".wants") || strings.HasSuffix(wants, ".requires") {
				if _, err := fs.Lstat("etc/systemd/system/" + wants + "/" + unit); err == nil {
					enabled = true
				}
			}
		}
	}
	result["starts_at_boot"] = enabled
	if enabled {
		parts = append(parts, "开机自启")
	}
	running, count := []map[string]any{}, 0
	b, err := sensorRead(live, "/sys/fs/cgroup/system.slice/"+unit+"/cgroup.procs", 64<<10)
	for _, field := range strings.Fields(string(b)) {
		pid, _ := strconv.Atoi(field)
		count++
		if p, err := readProcessEvidence(live, pid); err == nil && len(running) < 6 {
			running = append(running, map[string]any{"pid": pid, "executable": outbound(strings.TrimSuffix(p.Executable, " (deleted)"), z), "runs_as": a.accountOf(p.UID, z)})
		}
	}
	switch {
	case count > 0:
		result["running"], result["process_count"], result["running_processes"] = true, count, running
		parts = append(parts, "正在运行")
	case err == nil || missing(err):
		result["running"] = false
		parts = append(parts, "现在没有在运行")
	default:
		parts = append(parts, "读不到运行状态")
	}
	if ports := a.listening(func(_ int, owner string) bool { return owner == unit }); len(ports) > 0 {
		result["listening"] = ports
	}
	if definition != "" {
		a.mu.Lock()
		changes := []map[string]any{}
		for i := len(a.state.Events) - 1; i >= 0 && len(changes) < 5; i-- {
			if e := a.state.Events[i]; e.Path == definition {
				changes = append(changes, map[string]any{"time": stamp(e.Time), "what": kindLabel(e.Kind)})
			}
		}
		a.mu.Unlock()
		if len(changes) > 0 {
			result["recorded_changes"] = changes
		}
	}
	facts := &checkExecutionFacts{Unit: unit, Exists: factBool(definition != "" || count > 0)}
	if active, ok := result["running"].(bool); ok {
		facts.Running = factBool(active)
	}
	nativeFacts(result, facts)
	return result, strings.Join(parts, "，"), nil
}

func (a *Agent) checkScheduled(root string, z *aliaser) (map[string]any, string) {
	ok := true
	files := []string{"/etc/crontab"}
	for _, pattern := range []string{"/etc/cron.d/*", "/var/spool/cron/crontabs/*", "/var/spool/cron/*"} {
		files = append(files, sensorGlob(root, pattern, &ok)...)
	}
	fs, err := os.OpenRoot(root)
	if err != nil {
		return map[string]any{"error": "读不到服务器上的文件"}, "读不到定时任务"
	}
	defer fs.Close()
	tables, jobs, shown := []map[string]any{}, 0, 0
	for _, name := range files {
		head, err := sensorHead(fs, name, 64<<10)
		if err != nil || len(tables) >= 16 {
			continue
		}
		active := []string{}
		for _, raw := range strings.Split(maskSecrets(strings.ToValidUTF8(string(head), "")), "\n") {
			line := strings.TrimSpace(raw)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if jobs++; len(active) < 20 && shown < 120 {
				active = append(active, z.text(clipRunes(line, 240)))
				shown++
			}
		}
		if len(active) == 0 {
			continue
		}
		item := map[string]any{"file": outbound(name, z), "lines": active}
		if info, err := fs.Stat(hostRel(name)); err == nil {
			item["modified"] = stamp(info.ModTime())
		}
		tables = append(tables, item)
	}
	result := map[string]any{"cron_tables": tables}
	for _, period := range []string{"hourly", "daily", "weekly", "monthly"} {
		if scripts := sensorGlob(root, "/etc/cron."+period+"/*", &ok); len(scripts) > 0 {
			names := []string{}
			for _, s := range scripts[:min(len(scripts), 30)] {
				names = append(names, path.Base(s))
			}
			result["cron_"+period] = names
		}
	}
	timers := []string{}
	for _, t := range sensorGlob(root, "/etc/systemd/system/*.timer", &ok) {
		timers = append(timers, path.Base(t))
	}
	result["custom_systemd_timers"] = timers
	if info, err := fs.Stat("etc/rc.local"); err == nil && info.Mode().IsRegular() {
		result["rc_local_present"] = true
	}
	if !ok {
		result["note"] = "有的定时任务目录读不到，结果可能不全"
	} else {
		nativeFacts(result, &checkExecutionFacts{HostChecks: []string{"scheduled"}})
	}
	return result, itoa(len(tables)) + " 个定时任务文件，" + itoa(jobs) + " 行任务；" + itoa(len(timers)) + " 个自定义定时器"
}

// window reads the model's time range: a moment and how far around it.
func window(r checkRequest, fallback int) (from, to time.Time, bounded bool) {
	at, err := time.Parse(time.RFC3339, strings.TrimSpace(r.Around))
	if err != nil {
		return time.Time{}, time.Time{}, false
	}
	hours := r.Hours
	if hours <= 0 {
		hours = fallback
	}
	span := time.Duration(min(hours, 168)) * time.Hour
	return at.Add(-span), at.Add(span), true
}

func (a *Agent) checkLogins(r checkRequest, z *aliaser) (map[string]any, string) {
	from, to, bounded := window(r, 3)
	type failure struct {
		attempts    int
		accounts    []string
		first, last time.Time
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	successes, failures, order := []map[string]any{}, map[string]*failure{}, []string{}
	succeeded := 0
	facts := &checkExecutionFacts{HostChecks: []string{"accounts"}}
	for i := len(a.state.Events) - 1; i >= 0; i-- {
		e := a.state.Events[i]
		if e.Kind != "ssh_success" && e.Kind != "ssh_failure" || bounded && (e.Time.Before(from) || e.Time.After(to)) {
			continue
		}
		if len(facts.EventIDs) < 128 {
			facts.EventIDs = append(facts.EventIDs, e.ID)
		}
		if validIP(e.Source) && len(facts.Sources) < 128 && !slices.Contains(facts.Sources, canonicalIP(e.Source)) {
			facts.Sources = append(facts.Sources, canonicalIP(e.Source))
		}
		if e.Kind == "ssh_success" {
			if succeeded++; len(successes) < 30 {
				item := map[string]any{"time": stamp(e.Time), "account": z.text(e.User), "source": z.ip(e.Source)}
				if e.Auth != "" {
					item["method"] = e.Auth
				}
				successes = append(successes, item)
			}
			continue
		}
		f := failures[e.Source]
		if f == nil {
			f = &failure{last: e.Time}
			failures[e.Source] = f
			order = append(order, e.Source)
		}
		f.attempts++
		f.first = e.Time
		if user := z.text(e.User); len(f.accounts) < 5 && !stringIn(f.accounts, user) {
			f.accounts = append(f.accounts, user)
		}
	}
	failed, attempts := []map[string]any{}, 0
	for _, source := range order {
		f := failures[source]
		if attempts += f.attempts; len(failed) < 15 {
			failed = append(failed, map[string]any{"source": z.ip(source), "attempts": f.attempts, "accounts_tried": f.accounts, "first": stamp(f.first), "last": stamp(f.last)})
		}
	}
	known := []map[string]any{}
	for source, record := range a.state.Sensors.Logins {
		if len(known) < 20 {
			known = append(known, map[string]any{"source": z.ip(source), "logins": record.Count, "last": stamp(record.Last), "last_account": z.text(record.User), "last_method": record.Method})
		}
	}
	result := map[string]any{"successful_logins_newest_first": successes, "successful_total": succeeded, "failed_by_source": failed, "failed_total": attempts, "sources_that_logged_in_before": known}
	nativeFacts(result, facts)
	if bounded {
		result["window"] = stamp(from) + " 到 " + stamp(to)
	} else {
		result["window"] = "全部保留的记录"
	}
	return result, itoa(succeeded) + " 次登录成功，" + itoa(attempts) + " 次失败"
}

func (a *Agent) checkEvents(r checkRequest, z *aliaser) (map[string]any, string) {
	from, to, bounded := window(r, 2)
	wantedPath := z.reveal(strings.TrimSpace(r.Path))
	wantedSource := z.reveal(strings.TrimSpace(r.Source))
	kind := strings.TrimSpace(r.Kind)
	a.mu.Lock()
	defer a.mu.Unlock()
	items, total := []map[string]any{}, 0
	facts := &checkExecutionFacts{}
	for i := len(a.state.Events) - 1; i >= 0; i-- {
		e := a.state.Events[i]
		switch {
		case bounded && (e.Time.Before(from) || e.Time.After(to)):
			continue
		case wantedPath != "" && !strings.Contains(e.Path, wantedPath):
			continue
		case wantedSource != "" && e.Source != wantedSource:
			continue
		case kind != "" && e.Kind != kind && !strings.Contains(kindLabel(e.Kind), kind):
			continue
		}
		if total++; len(items) < 25 {
			facts.EventIDs = append(facts.EventIDs, e.ID)
			if e.Request == nil {
				var sites []webSurface
				if v := a.webSurfaces.Load(); v != nil {
					sites = *v
				}
				e.Request = requestForDisplay(e, sites)
			}
			item := chatEvent(e, z)
			if validIP(e.Source) {
				item["source"] = z.ip(e.Source)
				facts.Sources = append(facts.Sources, canonicalIP(e.Source))
			}
			if e.User != "" {
				item["account"] = z.text(e.User)
			}
			items = append(items, item)
		}
	}
	result := map[string]any{"events_newest_first": items, "total": total}
	nativeFacts(result, facts)
	if total == 0 {
		result["note"] = "保留的记录里没有匹配的事件；较早的记录可能已按容量清理"
		return result, "没有找到相关记录"
	}
	return result, "找到 " + itoa(total) + " 条记录"
}

func (a *Agent) checkListeners(z *aliaser) (map[string]any, string) {
	return a.checkListenersPage(checkRequest{}, z)
}

func (a *Agent) checkListenersPage(request checkRequest, z *aliaser) (map[string]any, string) {
	a.mu.Lock()
	// The account names are read under the same lock: accountOf() takes it.
	names := a.accountNamesLocked()
	item0 := a.inventory.Assets
	collected := a.inventory.CollectedAt
	sources := a.inventory.ListenerSources
	a.mu.Unlock()
	limit := request.Count
	if limit <= 0 || limit > 60 {
		limit = 60
	}
	items, open, total, matching := []map[string]any{}, 0, 0, 0
	facts := &checkExecutionFacts{}
	for _, asset := range item0 {
		if asset.Port == 0 {
			continue
		}
		total++
		if asset.BindScope == "all_interfaces" {
			open++
		}
		if request.Port != 0 && int(asset.Port) != request.Port {
			continue
		}
		matching++
		if matching <= request.Offset || len(items) >= limit {
			continue
		}
		item := map[string]any{"handle": listenerHandle(asset.ID), "port": asset.Port, "protocol": asset.Protocol, "bind_scope": asset.BindScope, "namespace": asset.Namespace, "service": asset.ObservedType}
		item["listener_identity"] = asset.Listener()
		facts.Ports = append(facts.Ports, asset.Port)
		facts.AssetIDs = append(facts.AssetIDs, asset.ID)
		if len(asset.Processes) > 0 {
			p := asset.Processes[0]
			item["program"], item["runs_as_root"] = outbound(strings.TrimSuffix(p.Executable, " (deleted)"), z), p.UID == "0"
			if name := names[p.UID]; name != "" {
				item["runs_as"] = z.text(name)
			}
			if p.Unit != "" {
				item["service_unit"] = p.Unit
			}
			if len(p.CommandHints) > 0 {
				item["command_hints"] = clipRunes(strings.Join(p.CommandHints, " "), 300)
			}
		}
		items = append(items, item)
	}
	next := request.Offset + len(items)
	hasMore := next < matching
	result := map[string]any{"listeners": items, "collected": stamp(collected), "total": total, "matching": matching, "returned": len(items), "offset": request.Offset, "has_more": hasMore, "truncated": hasMore || request.Offset > 0, "all_interfaces_total": open, "note": "这是采集到的监听资产，不证明公网可达。按port精确查找；分页结果不代表整机完整清单。"}
	result["identification_sources"] = sources
	if hasMore {
		result["next_offset"] = next
	}
	return nativeFacts(result, facts), "本页 " + itoa(len(items)) + " / " + itoa(matching) + " 个匹配监听（总计 " + itoa(total) + "）"
}

var accountName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]{0,31}\$?$`)

func (a *Agent) checkAccount(root, name string, z *aliaser) (map[string]any, string, error) {
	name = strings.TrimSpace(name)
	if !accountName.MatchString(name) {
		return nil, "", chatError("需要一个账号名")
	}
	passwd, err := sensorRead(root, "/etc/passwd", 1<<20)
	if err != nil {
		return nil, "", chatError("读不到账号列表")
	}
	var entry []string
	for _, line := range strings.Split(string(passwd), "\n") {
		if f := strings.Split(line, ":"); len(f) >= 7 && f[0] == name {
			entry = f
		}
	}
	if entry == nil {
		return map[string]any{"exists": false}, "没有这个账号", nil
	}
	shell := entry[6]
	interactive := shell != "" && !strings.HasSuffix(shell, "/nologin") && !strings.HasSuffix(shell, "/false")
	result := map[string]any{"exists": true, "uid": entry[2], "home": outbound(entry[5], z), "shell": shell, "has_login_shell": interactive}
	groups, sudo := []string{}, entry[2] == "0"
	if b, err := sensorRead(root, "/etc/group", 1<<20); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			f := strings.Split(line, ":")
			if len(f) < 4 || f[2] != entry[3] && !stringIn(strings.Split(f[3], ","), name) {
				continue
			}
			if len(groups) < 20 {
				groups = append(groups, z.text(f[0]))
			}
			sudo = sudo || f[0] == "sudo" || f[0] == "wheel" || f[0] == "admin"
		}
	}
	result["groups"], result["can_become_root"] = groups, sudo
	// Only whether a password works leaves the host, never the hash.
	if b, err := sensorRead(root, "/etc/shadow", 1<<20); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			f := strings.Split(line, ":")
			if len(f) < 2 || f[0] != name {
				continue
			}
			switch {
			case f[1] == "":
				result["password"] = "空密码：不用密码就能登录"
			case strings.HasPrefix(f[1], "!") || strings.HasPrefix(f[1], "*"):
				result["password"] = "没有可用的密码（已锁定或从未设置）"
			default:
				result["password"] = "设置了密码"
			}
		}
	}
	keys := 0
	if fs, err := os.OpenRoot(root); err == nil {
		file := path.Join(entry[5], ".ssh/authorized_keys")
		if head, err := sensorHead(fs, file, 256<<10); err == nil {
			for _, line := range strings.Split(string(head), "\n") {
				if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
					keys++
				}
			}
			if info, err := fs.Stat(hostRel(file)); err == nil {
				result["ssh_keys_modified"] = stamp(info.ModTime())
			}
		}
		fs.Close()
	}
	result["ssh_login_keys"] = keys
	parts := []string{"没有登录 shell"}
	if interactive {
		parts[0] = "可以登录"
	}
	if sudo {
		parts = append(parts, "能获得 root 权限")
	}
	return result, strings.Join(append(parts, itoa(keys)+" 把 SSH 密钥"), "，"), nil
}

func (a *Agent) checkPackage(name string) (map[string]any, string) {
	needle := strings.ToLower(strings.TrimSpace(name))
	a.mu.Lock()
	defer a.mu.Unlock()
	exact, similar := []map[string]any{}, []map[string]any{}
	facts := &checkExecutionFacts{}
	for _, p := range a.inventory.Packages {
		item := func() map[string]any {
			return map[string]any{"name": p.Name, "version": p.Version, "architecture": p.Architecture}
		}
		switch {
		case needle == "" || len(needle) > 80:
		case strings.ToLower(p.Name) == needle:
			exact = append(exact, item())
			facts.Packages = append(facts.Packages, RepairPackage{Name: p.Name, InstalledVersion: p.Version})
		case strings.Contains(strings.ToLower(p.Name), needle) && len(similar) < 10:
			similar = append(similar, item())
		}
	}
	if len(exact) > 0 {
		issue := packagerules.NameIssue(exact[0]["name"].(string))
		if issue == "" && len(exact) != 1 {
			issue = "该包有多个已安装架构或版本，不能作无歧义的自主升级"
		}
		return nativeFacts(map[string]any{"installed": exact, "similar": similar, "package_upgrade_policy": map[string]any{"name_eligible": issue == "", "reason": issue, "max_packages": packagerules.MaxPackages()}}, facts), "已安装 " + exact[0]["version"].(string)
	}
	if len(a.inventory.Packages) == 0 {
		return map[string]any{"note": "还没有采集到已安装的软件包"}, "还没有软件包清单"
	}
	return map[string]any{"installed": exact, "similar": similar, "note": "系统软件包里没有这个名字；用 npm、pip 等装的不在这份清单里"}, "系统软件包里没有这个名字"
}

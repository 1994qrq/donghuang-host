package hostagent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// 处置 on the host itself: move a file into quarantine, end a process, take an
// autostart entry out of service. These are the things an owner is otherwise
// told to do with rm, kill and systemctl, and the owner this product is for
// should not have to. They follow the rule of every other action: a person
// previews the effect and confirms; the assistant can only propose them.
//
// The work is done by the root helper of service_control.go, which re-checks
// each request by its own copy of the rules below. Nothing is deleted: a
// quarantined file and a disabled unit can both be put back from the console.

type QuarantinedFile struct {
	ID       string    `json:"id"`
	Path     string    `json:"path"`
	SHA256   string    `json:"sha256"`
	Size     int64     `json:"size_bytes"`
	Time     time.Time `json:"time"`
	Reason   string    `json:"reason"`
	AlertID  string    `json:"alert_id,omitempty"`
	ActionID string    `json:"action_id"`
}

type DisabledUnit struct {
	Unit     string    `json:"unit"`
	Time     time.Time `json:"time"`
	Reason   string    `json:"reason"`
	AlertID  string    `json:"alert_id,omitempty"`
	ActionID string    `json:"action_id"`
}

const (
	maxQuarantined     = 200
	maxDisabledUnits   = 64
	maxQuarantineBytes = 512 << 20
)

// remedyActions maps the console's action kinds to the helper's verbs.
var remedyActions = map[string]string{"quarantine_file": "quarantine", "restore_file": "restore", "kill_process": "kill", "disable_unit": "disable", "enable_unit": "enable"}

func isRemedyAction(kind string) bool { return remedyActions[kind] != "" }

var autostartUnit = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9@_.:-]{0,120}\.(service|timer)$`)

// Trees whose files keep the system, its packages, its data or its evidence,
// and the few places inside /etc where an intruder's autostart entry can sit.
// deploy/linux/service-control.py holds the same lists.
var (
	keepTrees  = []string{"/usr/", "/bin/", "/sbin/", "/lib/", "/lib32/", "/lib64/", "/libx32/", "/boot/", "/proc/", "/sys/", "/dev/", "/run/", "/snap/", "/var/lib/", "/var/log/", "/var/cache/"}
	etcAllowed = []string{"/etc/cron.d/", "/etc/cron.hourly/", "/etc/cron.daily/", "/etc/cron.weekly/", "/etc/cron.monthly/", "/etc/systemd/system/"}
)

// quarantineRefusal says why a path may not be quarantined, or "".
func quarantineRefusal(p string) string {
	if strings.Contains(p, "/donghuang-update-") {
		return "这是东皇钟更新时解压出来的临时文件，更新结束会自动删除，不是可疑程序"
	}
	for _, tree := range keepTrees {
		// Shared memory is a favourite place to drop and run a file.
		if strings.HasPrefix(p, tree) && !strings.HasPrefix(p, "/dev/shm/") {
			return "这是系统、软件包或数据目录里的文件，隔离它可能让服务器无法工作"
		}
	}
	if strings.HasPrefix(p, "/etc/") {
		inside := ""
		for _, tree := range etcAllowed {
			if strings.HasPrefix(p, tree) {
				inside = tree
			}
		}
		rest := strings.TrimPrefix(p, inside)
		if inside == "" || strings.Contains(rest, "/") || inside == "/etc/systemd/system/" && !autostartUnit.MatchString(rest) {
			return "/etc 里只能隔离定时任务文件和后加的 systemd 单元文件"
		}
	}
	if path.Base(p) == "authorized_keys" || strings.Contains(p, "/.ssh/") {
		return "登录密钥文件不能整个隔离，否则会把你自己锁在外面；需要时请删除其中不认识的那一行"
	}
	if strings.HasPrefix(p, "/etc/donghuang") || strings.HasPrefix(p, "/usr/local/share/donghuang-host") || p == "/usr/local/bin/donghuang-host" {
		return "这是东皇钟自己的文件"
	}
	return ""
}

func size(n int64) string {
	switch {
	case n >= 1<<20:
		return strconv.FormatFloat(float64(n)/(1<<20), 'f', 1, 64) + " MB"
	case n >= 1<<10:
		return strconv.FormatFloat(float64(n)/(1<<10), 'f', 1, 64) + " KB"
	}
	return strconv.FormatInt(n, 10) + " 字节"
}

// remedyPlan is a previewed remedy: what to ask the helper for and what to
// record once it has been done.
type remedyPlan struct {
	fields map[string]any
	target string
	file   QuarantinedFile
	unit   DisabledUnit
}

// remedyTicket names exactly what a preview showed: this content of this
// file, this run of this program. Confirming acts on that and nothing else.
func remedyTicket(fields map[string]any) string {
	b, _ := json.Marshal(fields)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:16])
}

// previewRemedy resolves what a remedy would touch and whether it may
// proceed. It reads the host, so it is not called with the agent lock held.
func (a *Agent) previewRemedy(request ActionRequest) (p ActionPreview, plan remedyPlan) {
	defer func() {
		a.mu.Lock()
		a.decorateActionPreviewLocked(request, &p)
		a.mu.Unlock()
		if p.Allowed {
			r := request
			r.Confirmed = false
			r.PreviewToken = ""
			p.PreviewToken = remedyTicket(map[string]any{"target": plan.fields, "request": r, "evidence": p.EvidenceHash})
		}
	}()
	plan = remedyPlan{fields: map[string]any{"action": remedyActions[request.Kind]}}
	unit := strings.TrimSpace(request.Unit)
	if unit != "" && !strings.Contains(unit, ".") {
		unit += ".service"
	}
	a.mu.Lock()
	p = ActionPreview{Revision: a.revision, Kind: request.Kind, Ports: []uint16{}, Warnings: []string{}, Details: []string{}}
	root, controller := a.sensorRoot, a.services
	quarantined, known := a.state.Sensors.Quarantine[request.QuarantineID]
	record, disabled := a.state.Sensors.Disabled[unit]
	held, off := len(a.state.Sensors.Quarantine), len(a.state.Sensors.Disabled)
	switch {
	case a.status.Replay:
		p.Reason = "离线回放不执行操作"
	case !a.status.StorageOK:
		p.Reason = "证据存储异常，暂停写操作"
	case len(request.Reason) > 500 || len(request.AlertID) > 160:
		p.Reason = "说明或告警标识过长"
	case controller == nil || !controller.Available():
		p.Reason = "处置助手还没有安装：请用新版安装包重新安装一次（sudo bash install.sh）"
	case !controller.Can(remedyActions[request.Kind]):
		p.Reason = "这台服务器上的处置助手是旧版本，还不会这个操作：请用新版安装包重新安装一次（sudo bash install.sh）"
	case root == "":
		p.Reason = "这个环境读不到服务器上的文件和进程"
	}
	a.mu.Unlock()
	if p.Reason != "" {
		return p, plan
	}
	z := newAliaser(nil, nil)
	switch request.Kind {
	case "quarantine_file":
		file, err := hostPath(request.Path)
		if err != nil {
			p.Reason = err.Error()
			return p, plan
		}
		if p.Reason = quarantineRefusal(file); p.Reason != "" {
			return p, plan
		}
		if held >= maxQuarantined {
			p.Reason = "隔离区已满，请先恢复不需要隔离的文件"
			return p, plan
		}
		view := hostView(root)
		fs, err := os.OpenRoot(view)
		if err != nil {
			p.Reason = "读不到服务器上的文件"
			return p, plan
		}
		defer fs.Close()
		if real := resolveHost(fs, file, true); real != file {
			p.Reason = "这个路径是符号链接或经过了符号链接，它实际指向 " + real + "；请对那个文件操作"
			return p, plan
		}
		info, err := fs.Lstat(hostRel(file))
		switch {
		case missing(err):
			p.Reason = "文件已经不存在"
		case err != nil || !info.Mode().IsRegular():
			p.Reason = "只能隔离普通文件"
		case info.Size() > maxQuarantineBytes:
			p.Reason = "文件超过 512 MB，无法隔离"
		}
		if p.Reason != "" {
			return p, plan
		}
		if pkg, known := dpkgOwner(view, file); known && pkg != "" {
			p.Reason = "这个文件属于软件包 " + pkg + "，隔离它会损坏这个软件。怀疑它被篡改时，应重新安装这个软件包"
			return p, plan
		}
		sum := fileHash(fs, file, info, maxQuarantineBytes)
		if sum == "" {
			p.Reason = "读不到文件内容，无法核对"
			return p, plan
		}
		uid, _ := sensorFileOwner(info)
		plan.target, plan.file = file, QuarantinedFile{Path: file, SHA256: sum, Size: info.Size()}
		plan.fields["path"], plan.fields["sha256"] = file, sum
		p.Allowed, p.Scope, p.Source = true, "把文件移入隔离区", file
		p.Details = append(p.Details, "大小 "+size(info.Size())+"，"+info.ModTime().Local().Format("2006-01-02 15:04")+" 修改", "指纹 SHA-256 "+sum)
		if owner := a.accountOf(uid, z); owner != "" {
			p.Details[0] = "属主 " + owner + "，" + p.Details[0]
		}
		p.Warnings = append(p.Warnings, "文件会被移到只有 root 能打开的隔离区，不会删除；之后可以在「防护 → 处置」里恢复到原处", "如果它已经在运行，正在运行的进程不会因此结束")
	case "restore_file":
		if !known {
			p.Reason = "隔离区里没有这个文件，可能已经恢复"
			return p, plan
		}
		plan.target, plan.file = quarantined.Path, quarantined
		plan.fields["quarantine_id"] = quarantined.ID
		p.Allowed, p.Scope, p.Source = true, "把隔离的文件放回原处", quarantined.Path
		p.Details = append(p.Details, quarantined.Time.Local().Format("2006-01-02 15:04")+" 隔离，原因："+quarantined.Reason)
		p.Warnings = append(p.Warnings, "文件会带着原来的属主和权限回到原位置；恢复前请确认它确实无害")
	case "kill_process":
		proc, err := readProcessEvidence(root, request.PID)
		switch {
		case request.PID <= 1:
			p.Reason = "需要指定一个进程"
		case err != nil:
			p.Reason = "这个进程已经不在运行"
		case request.PID == os.Getpid() || request.PID == os.Getppid():
			p.Reason = "这是东皇钟自己的进程"
		case proc.Unit != "" && protectedUnit(proc.Unit):
			p.Reason = "这个进程属于保持服务器可登录、可联网或可监测的关键服务，不会被结束"
		}
		if p.Reason != "" {
			return p, plan
		}
		exe := strings.TrimSuffix(proc.Executable, " (deleted)")
		plan.target = "PID " + itoa(request.PID) + " " + exe
		plan.fields["pid"], plan.fields["start_ticks"], plan.fields["exe"] = request.PID, proc.StartTicks, proc.Executable
		p.Allowed, p.Scope, p.Source = true, "立即结束这个进程", plan.target
		p.Details = append(p.Details, "以 "+a.accountOf(proc.UID, z)+" 身份运行")
		if line := commandLine(root, request.PID, z); line != "" {
			p.Details = append(p.Details, "命令行 "+clipRunes(line, 240))
		}
		if unitName.MatchString(proc.Unit) {
			p.Warnings = append(p.Warnings, "它属于服务 "+proc.Unit+"，服务可能马上把它重新启动；要让它停下来，应该停止这个服务")
		}
		p.Warnings = append(p.Warnings, "进程会被立即强制结束，没有保存的数据会丢失", "只结束这一个进程；它启动的其他进程不受影响")
	case "disable_unit":
		switch {
		case !autostartUnit.MatchString(unit):
			p.Reason = "需要一个 systemd 服务或定时器的名字"
		case protectedUnit(unit) || protectedUnit(strings.TrimSuffix(unit, path.Ext(unit))+".service"):
			p.Reason = "这是保持服务器可登录、可联网或可监测的关键服务，不会被禁用"
		case disabled:
			p.Reason = "这个自启项已经被禁用"
		case off >= maxDisabledUnits:
			p.Reason = "禁用的自启项过多，请先恢复不需要禁用的"
		}
		if p.Reason != "" {
			return p, plan
		}
		view := hostView(root)
		fs, err := os.OpenRoot(view)
		if err != nil {
			p.Reason = "读不到服务器上的文件"
			return p, plan
		}
		defer fs.Close()
		definition := "/etc/systemd/system/" + unit
		info, err := fs.Lstat(hostRel(definition))
		switch {
		case err != nil || !info.Mode().IsRegular():
			// Vendor units live under /usr/lib, or are linked from there.
			p.Reason = "这不是后来添加的自启项（它随软件包安装，或者不存在）；要停掉一个正常服务请用「停止服务」"
		default:
			if pkg, known := dpkgOwner(view, definition); known && pkg != "" {
				p.Reason = "这个自启项属于软件包 " + pkg + "；要停掉它请用「停止服务」"
			}
		}
		if p.Reason != "" {
			return p, plan
		}
		plan.target, plan.unit = unit, DisabledUnit{Unit: unit}
		plan.fields["unit"] = unit
		p.Allowed, p.Scope, p.Source = true, "停掉并禁用这个自启项", unit
		p.Details = append(p.Details, "定义文件 "+definition+"，"+info.ModTime().Local().Format("2006-01-02 15:04")+" 修改")
		p.Warnings = append(p.Warnings, "它会被立即停止，并且开机不再启动", "定义文件留在原处；之后可以在「防护 → 处置」里恢复")
	case "enable_unit":
		if !disabled {
			p.Reason = "这个自启项不是由东皇钟禁用的，或者已经恢复"
			return p, plan
		}
		plan.target, plan.unit = record.Unit, record
		plan.fields["unit"] = record.Unit
		p.Allowed, p.Scope, p.Source = true, "恢复这个自启项", record.Unit
		p.Details = append(p.Details, record.Time.Local().Format("2006-01-02 15:04")+" 禁用，原因："+record.Reason)
		p.Warnings = append(p.Warnings, "恢复后它会重新开机自启；禁用前在运行的话会立即启动。请确认它确实无害")
	}
	return p, plan
}

// performRemedy carries out a previewed remedy through the root helper and
// records what happened.
func (a *Agent) performRemedy(ctx context.Context, request ActionRequest, expected uint64) (ActionReceipt, error) {
	a.processMu.Lock()
	defer a.processMu.Unlock()
	if err := ctx.Err(); err != nil {
		return ActionReceipt{}, err
	}
	if !request.Confirmed {
		return ActionReceipt{}, errors.New("需要先核对影响并确认操作")
	}
	a.mu.Lock()
	stale := expected == 0 || expected != a.revision
	controller := a.services
	a.mu.Unlock()
	if stale {
		return ActionReceipt{}, ErrHostConfigConflict
	}
	preview, plan := a.previewRemedy(request)
	if !preview.Allowed {
		return ActionReceipt{}, errors.New(preview.Reason)
	}
	if request.PreviewToken != preview.PreviewToken {
		return ActionReceipt{}, errors.New("预览之后目标变了（文件内容或进程已经不是刚才那个），请重新预览后再确认")
	}
	id, err := randomID()
	if err != nil {
		return ActionReceipt{}, err
	}
	now := time.Now().UTC()
	entry := ActionReceipt{ID: id, Kind: request.Kind, Source: plan.target, AlertID: request.AlertID, Reason: strings.TrimSpace(request.Reason), Status: "applied", Time: now, Origin: "manual"}
	bindActionReceipt(&entry, request)
	if entry.Reason == "" {
		entry.Reason = "管理员人工确认"
	}
	plan.fields["id"] = id
	// A client that disconnects must not turn a change that happened into a
	// recorded failure.
	runErr := controller.Submit(context.WithoutCancel(ctx), plan.fields)

	a.mu.Lock()
	state := a.stateCopyLocked(a.effectiveCursorLocked())
	a.revision++
	a.touchReadModelLocked()
	state.ConfigRevision = a.revision
	a.mu.Unlock()
	files := map[string]QuarantinedFile{}
	for k, v := range state.Sensors.Quarantine {
		files[k] = v
	}
	units := map[string]DisabledUnit{}
	for k, v := range state.Sensors.Disabled {
		units[k] = v
	}
	switch {
	case runErr != nil:
		entry.Status, entry.Detail = "failed", "未能执行："+runErr.Error()
	case request.Kind == "quarantine_file":
		plan.file.ID, plan.file.Time, plan.file.Reason, plan.file.AlertID, plan.file.ActionID = id, now, entry.Reason, request.AlertID, id
		files[id] = plan.file
		entry.Detail = "已把 " + plan.file.Path + " 移入隔离区；恢复须重新校验隔离文件和原路径"
	case request.Kind == "restore_file":
		delete(files, plan.file.ID)
		entry.Detail = "已把 " + plan.file.Path + " 恢复到原处"
	case request.Kind == "kill_process":
		entry.Detail = "已结束进程 " + plan.target
	case request.Kind == "disable_unit":
		plan.unit.Time, plan.unit.Reason, plan.unit.AlertID, plan.unit.ActionID = now, entry.Reason, request.AlertID, id
		units[plan.unit.Unit] = plan.unit
		entry.Detail = "已停止并禁用 " + plan.unit.Unit + "；重新启用不还原原进程及会话"
	default:
		delete(units, plan.unit.Unit)
		entry.Detail = "已恢复自启项 " + plan.unit.Unit
	}
	state.Sensors.Quarantine, state.Sensors.Disabled = files, units
	state.Actions = append(state.Actions, entry)
	if len(state.Actions) > 500 {
		state.Actions = state.Actions[len(state.Actions)-500:]
	}
	if err := a.commitEvidenceFor(saveRemediation, state, now); err != nil {
		return entry, err
	}
	if runErr != nil {
		return entry, errors.New(entry.Detail)
	}
	return entry, nil
}

// remediesLocked lists what is in quarantine and what is disabled, newest
// first, for the console's restore buttons.
func (a *Agent) remediesLocked(available bool) map[string]any {
	files := []QuarantinedFile{}
	for _, f := range a.state.Sensors.Quarantine {
		files = append(files, f)
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Time.After(files[j].Time) })
	units := []DisabledUnit{}
	for _, u := range a.state.Sensors.Disabled {
		units = append(units, u)
	}
	sort.Slice(units, func(i, j int) bool { return units[i].Time.After(units[j].Time) })
	return map[string]any{"available": available, "quarantined": files, "disabled_units": units}
}

// Remedies the assistant may propose. Its targets are things already in the
// conversation: files and units named by the alerts' evidence, and whatever
// it looked at itself. Proposing is all it can do; the owner previews and
// confirms each one like any other action.

func remedyFile(p string, z *aliaser, targets map[string]ChatAction) {
	if p = path.Clean(p); strings.HasPrefix(p, "/") && quarantineRefusal(p) == "" {
		targets[z.text(p)] = ChatAction{Path: p}
	}
}

func remedyUnit(definition string, z *aliaser, targets map[string]ChatAction) {
	definition = z.reveal(definition)
	unit := strings.TrimPrefix(definition, "/etc/systemd/system/")
	if unit != definition && autostartUnit.MatchString(unit) && !protectedUnit(unit) {
		targets[z.text(unit)] = ChatAction{Unit: unit}
	}
}

// evidenceRemediesLocked offers the files and autostart entries the alerts of
// a conversation are about.
func (a *Agent) evidenceRemediesLocked(c Conversation, z *aliaser, targets map[string]ChatAction) {
	evidence := map[string]Event{}
	for _, e := range a.state.Events {
		evidence[e.ID] = e
	}
	for _, ref := range c.Refs {
		al, ok := a.alertLocked(ref.ID)
		if ref.Kind != "alert" || !ok {
			continue
		}
		for _, id := range al.placedFirst() {
			e, ok := evidence[id]
			if !ok || e.Path == "" || len(targets) > 40 {
				continue
			}
			p := strings.TrimSuffix(e.Path, " (deleted)")
			switch repeatKind(e.Kind) {
			case "temporary_script", "suspicious_process", "web_script_write":
				remedyFile(p, z, targets)
			case "persistence_new", "persistence_changed", "audit_path":
				remedyUnit(p, z, targets)
				if strings.HasPrefix(p, "/etc/cron") {
					remedyFile(p, z, targets)
				}
			}
		}
	}
}

// lookedRemedy offers what a lookup just showed to exist.
func lookedRemedy(r checkRequest, result map[string]any, check ChatCheck, z *aliaser, targets map[string]ChatAction) {
	if len(targets) > 60 {
		return
	}
	switch r.Tool {
	case "read_file", "file_info":
		_, link := result["symlink_to"]
		if result["exists"] == true && !link && (r.Tool == "read_file" || result["type"] == "普通文件") {
			// A path that led through a link is offered as the file it leads to.
			file := check.Target
			if real, ok := result["is_link_to"].(string); ok {
				file = real
			}
			remedyFile(z.reveal(file), z, targets)
		}
	case "process":
		if result["running"] == true && r.PID > 1 {
			targets["PID "+itoa(r.PID)] = ChatAction{PID: r.PID}
		}
	case "service":
		unit, _ := result["unit"].(string)
		real := z.reveal(unit)
		if unitName.MatchString(real) && !protectedUnit(real) {
			targets[z.text(real)] = ChatAction{Unit: real}
		}
		if definition, _ := result["definition_file"].(string); result["definition_from_package"] == "不属于任何已安装的软件包" {
			remedyUnit(definition, z, targets)
		}
	}
}

// remedyOffers turns the targets into the allowed_actions the model reads.
func remedyOffers(targets map[string]ChatAction) []map[string]any {
	files, pids, units := []string{}, []string{}, []string{}
	for name, t := range targets {
		switch {
		case t.Path != "":
			files = append(files, name)
		case t.PID != 0:
			pids = append(pids, name)
		case t.Unit != "":
			units = append(units, name)
		}
	}
	out := []map[string]any{}
	add := func(kind, when string, names []string) {
		if len(names) > 0 {
			sort.Strings(names)
			out = append(out, map[string]any{"kind": kind, "meaning": chatActionKinds[kind], "targets": names, "use_when": when})
		}
	}
	add("quarantine_file", "你看过内容或属性后，判断它是恶意文件、后门或攻击者留下的脚本时。正常软件的文件不要隔离", files)
	add("kill_process", "这个进程是恶意程序，或者正被攻击者用来操作服务器时。属于某个服务的进程应改用 stop_service", pids)
	add("disable_unit", "判断它是攻击者添加的自启服务或定时器时", units)
	return out
}

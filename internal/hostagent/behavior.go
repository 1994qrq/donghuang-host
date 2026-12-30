package hostagent

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	behaviorMaxFiles = 4096
	behaviorMaxBytes = 64 << 20
	behaviorMaxFile  = 1 << 20
)

type processObservation struct {
	Fingerprint string
	PID         int
	PPID        int
	UID         string
	Exe         string
	Facts       *ProcessFacts
}

type behaviorScan struct {
	Files     map[string]string
	Processes []processObservation
	Bytes     int64
}

// ScanBehavior reads bounded, local host state. It deliberately has no command
// execution path: log content and process arguments cannot turn into shell code.
func ScanBehavior(root string) (behaviorScan, error) {
	if root == "" {
		root = string(filepath.Separator)
	}
	result := behaviorScan{Files: map[string]string{}}
	visited := 0
	paths := []string{
		"etc/systemd/system",
		"etc/systemd/system-generators",
		"etc/cron.d",
		"etc/cron.daily",
		"etc/cron.hourly",
		"etc/cron.weekly",
		"etc/cron.monthly",
		"var/spool/cron",
		"etc/profile.d",
		"etc/ssh/sshd_config",
		"etc/rc.local",
		"root/.ssh/authorized_keys",
	}
	if passwd, err := sensorRead(root, "/etc/passwd", 256<<10); err == nil {
		users := 0
		for _, line := range strings.Split(string(passwd), "\n") {
			f := strings.Split(line, ":")
			if len(f) < 7 {
				continue
			}
			uid, e := strconv.Atoi(f[2])
			if e == nil && uid >= 1000 && uid < 65534 && strings.HasPrefix(f[5], "/home/") && !strings.Contains(f[5], "..") && users < 256 {
				paths = append(paths, strings.TrimPrefix(f[5], "/")+"/.ssh/authorized_keys")
				users++
			}
		}
	}
	for _, relative := range paths {
		path := filepath.Join(root, filepath.FromSlash(relative))
		info, err := os.Lstat(path)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return result, fmt.Errorf("读取主机持久化路径失败: %s: %w", displayHostPath(relative), err)
		}
		if info.IsDir() {
			err = filepath.WalkDir(path, func(filePath string, entry fs.DirEntry, walkErr error) error {
				if walkErr != nil {
					return walkErr
				}
				visited++
				if visited > behaviorMaxFiles*2 {
					return errors.New("主机持久化目录项超出扫描预算")
				}
				if entry.IsDir() {
					return nil
				}
				if resultBytes, hashErr := addBehaviorFile(root, filePath, &result); hashErr != nil {
					return hashErr
				} else {
					result.Bytes += resultBytes
				}
				return nil
			})
		} else {
			resultBytes, hashErr := addBehaviorFile(root, path, &result)
			result.Bytes += resultBytes
			err = hashErr
		}
		if err != nil {
			return result, fmt.Errorf("扫描主机持久化路径失败: %s: %w", displayHostPath(relative), err)
		}
	}
	if result.Bytes > behaviorMaxBytes {
		return result, errors.New("主机持久化基线超过容量上限")
	}
	processes, err := scanProcesses(root)
	if err != nil {
		return result, err
	}
	result.Processes = processes
	return result, nil
}

func addBehaviorFile(root, path string, result *behaviorScan) (int64, error) {
	if len(result.Files) >= behaviorMaxFiles {
		return 0, errors.New("主机持久化文件数量超过上限")
	}
	info, err := os.Lstat(path)
	if err != nil {
		return 0, err
	}
	key := displayHostPath(relativeHostPath(root, path))
	if info.Mode()&os.ModeSymlink != 0 {
		target, err := os.Readlink(path)
		if err != nil {
			return 0, err
		}
		sum := sha256.Sum256([]byte(target))
		result.Files[key] = "symlink:" + hex.EncodeToString(sum[:])
		return 0, nil
	}
	if !info.Mode().IsRegular() {
		return 0, nil
	}
	if info.Size() < 0 || info.Size() > behaviorMaxFile {
		return 0, fmt.Errorf("文件大小超出限制: %s", displayHostPath(relativeHostPath(root, path)))
	}
	if result.Bytes+info.Size() > behaviorMaxBytes {
		return 0, errors.New("主机持久化内容超过本次读取预算")
	}
	rootFS, err := os.OpenRoot(root)
	if err != nil {
		return 0, err
	}
	defer rootFS.Close()
	f, err := rootFS.OpenFile(relativeHostPath(root, path), behaviorReadFlags, 0)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	before, err := f.Stat()
	if err != nil {
		return 0, err
	}
	if !before.Mode().IsRegular() || !os.SameFile(info, before) {
		return 0, errors.New("扫描期间文件被替换，保留原基线")
	}
	b, err := io.ReadAll(io.LimitReader(f, behaviorMaxFile+1))
	if err != nil {
		return 0, err
	}
	after, err := f.Stat()
	if err != nil {
		return 0, err
	}
	if len(b) > behaviorMaxFile || int64(len(b)) != before.Size() || after.Size() != before.Size() || !after.ModTime().Equal(before.ModTime()) || after.Mode() != before.Mode() {
		return 0, errors.New("扫描期间文件改变，保留原基线")
	}
	sum := sha256.Sum256(b)
	result.Files[key] = fmt.Sprintf("%s:%04o", hex.EncodeToString(sum[:]), info.Mode().Perm())
	return int64(len(b)), nil
}

func readLimited(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, errors.New("文件内容超过读取上限")
	}
	return b, nil
}

func relativeHostPath(root, path string) string {
	relative, err := filepath.Rel(root, path)
	if err != nil || relative == "." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) || relative == ".." {
		return path
	}
	return relative
}

func displayHostPath(path string) string {
	path = filepath.ToSlash(path)
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	return filepath.ToSlash(filepath.Clean(path))
}

func scanProcesses(root string) ([]processObservation, error) {
	proc := filepath.Join(root, "proc")
	entries, err := os.ReadDir(proc)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, errors.New("/proc 不可用，进程行为检测未启动")
		}
		return nil, fmt.Errorf("读取 /proc 失败: %w", err)
	}
	result := make([]processObservation, 0, min(len(entries), behaviorMaxFiles))
	boot, _ := readLimited(filepath.Join(proc, "sys/kernel/random/boot_id"), 128)
	inspected := 0
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid <= 0 || !entry.IsDir() {
			continue
		}
		inspected++
		if inspected > behaviorMaxFiles {
			return nil, errors.New("进程数量超过快照预算；本次扫描不完整")
		}
		base := filepath.Join(proc, entry.Name())
		exe, err := os.Readlink(filepath.Join(base, "exe"))
		if err != nil {
			if os.IsPermission(err) {
				return nil, errors.New("无法读取其他用户的进程元数据；请核对服务权限和 /proc 可见范围")
			}
			// A process can exit while the snapshot is being read. It is a gap,
			// not a reason to invent a process or fail the whole host scan.
			continue
		}
		// Command-line arguments may carry passwords and tokens. Keep only
		// the kernel process start time to distinguish recycled PIDs.
		stat, err := readLimited(filepath.Join(base, "stat"), 16<<10)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return nil, err
		}
		end := strings.LastIndexByte(string(stat), ')')
		if end < 0 {
			return nil, errors.New("/proc 进程状态格式无效")
		}
		fields := strings.Fields(string(stat[end+1:]))
		if len(fields) <= 19 {
			return nil, errors.New("/proc 缺少进程启动时间")
		}
		start := fields[19]
		uid, ppid := readProcessStatus(filepath.Join(base, "status"))
		fingerprint := fmt.Sprintf("%s|%d|%d|%s|%s|%s", strings.TrimSpace(string(boot)), pid, ppid, uid, exe, start)
		p := processObservation{Fingerprint: fingerprint, PID: pid, PPID: ppid, UID: uid, Exe: exe}
		if suspiciousProcess(p) {
			facts := &ProcessFacts{BootID: strings.TrimSpace(string(boot)), StartTicks: start, ObservedAt: time.Now().UTC(), DiskState: "unverified"}
			if pr, e := readProcessEvidence(root, pid); e == nil && pr.StartTicks == start && pr.Executable == exe {
				facts.Unit = pr.Unit
			}
			// Compare identities, never execute or read the executable's content.
			if disk, e := os.Stat(filepath.Join(root, strings.TrimPrefix(strings.TrimSuffix(exe, " (deleted)"), "/"))); e == nil {
				if live, e := os.Stat(filepath.Join(base, "exe")); e == nil {
					facts.DiskState = "same_file"
					if !os.SameFile(disk, live) {
						facts.DiskState = "different_file"
					}
				}
			} else if os.IsNotExist(e) {
				facts.DiskState = "missing"
			}
			// A PID recycled during metadata collection must not receive these facts.
			if verify, e := readLimited(filepath.Join(base, "stat"), 16<<10); e != nil || string(verify) != string(stat) {
				// stat contains changing CPU counters: only compare the start tick.
				end := strings.LastIndexByte(string(verify), ')')
				if e != nil || end < 0 {
					continue
				}
				vf := strings.Fields(string(verify[end+1:]))
				if len(vf) < 20 || vf[19] != start {
					continue
				}
			}
			p.Facts = facts
			if current, e := os.Readlink(filepath.Join(base, "exe")); e != nil || current != exe {
				continue
			}
		}
		result = append(result, p)
	}
	return result, nil
}

func readProcessStatus(path string) (string, int) {
	b, err := readLimited(path, 64<<10)
	if err != nil {
		return "", 0
	}
	uid, ppid := "", 0
	for _, line := range strings.Split(string(b), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		switch fields[0] {
		case "Uid:":
			uid = fields[1]
		case "PPid:":
			ppid, _ = strconv.Atoi(fields[1])
		}
	}
	return uid, ppid
}

func behaviorEventID(kind, key, hash string, now time.Time) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%s|%d", kind, key, hash, now.UnixNano())))
	return hex.EncodeToString(sum[:16])
}

func suspiciousProcess(process processObservation) bool {
	exe := strings.ToLower(filepath.ToSlash(process.Exe))
	if selfUpdatePath(exe) {
		return false
	}
	if inTempTree(exe) {
		return true
	}
	// After any package upgrade, the service's old process still runs the file
	// that was replaced. That is what the deleted marker means most of the
	// time; a payload is either in a temp directory (above) or somewhere else.
	return deletedBinary(process.Exe) && !replacedSystemBinary(process.Exe)
}

// replacedSystemBinary is a deleted executable whose path now holds a root-owned
// file that nobody else can write: the package manager put it there.
func replacedSystemBinary(exe string) bool {
	p := strings.TrimSuffix(strings.TrimSpace(exe), " (deleted)")
	if !strings.HasPrefix(p, "/") || strings.Contains(p, "/../") {
		return false
	}
	system := false
	for _, root := range []string{"/usr/bin/", "/usr/sbin/", "/usr/lib/", "/usr/lib64/", "/usr/libexec/", "/bin/", "/sbin/"} {
		if strings.HasPrefix(p, root) {
			system = true
			break
		}
	}
	if !system {
		return false
	}
	info, err := os.Lstat(p)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o022 != 0 || info.Size() == 0 {
		return false
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	return ok && owner.Uid == 0
}

// Our own updater unpacks the release into a private temporary directory and
// runs the new binary from there to check its network rules before installing
// it (deploy/linux/update.py). Every upgrade therefore produced a high-severity
// "program running from a temp directory" alert about the product itself, which
// taught the reader to ignore exactly the kind of alert that matters. The path
// shape is the updater's own: <tmp>/donghuang-update-*/donghuang-host-linux-*/donghuang-host.
func selfUpdatePath(p string) bool {
	p = strings.TrimSuffix(p, " (deleted)")
	dir, base := path.Split(p)
	if base != "donghuang-host" {
		return false
	}
	parent, pack := path.Split(strings.TrimSuffix(dir, "/"))
	return strings.HasPrefix(pack, "donghuang-host-linux-") && selfUpdateTree(strings.TrimSuffix(parent, "/"))
}

// selfUpdateTree matches the updater's private unpack directory, so anything
// it lays down there (the new binary, install.sh, the release files) is known
// to belong to our own upgrade rather than an intruder.
func selfUpdateTree(p string) bool {
	for _, root := range []string{"/tmp/donghuang-update-", "/var/tmp/donghuang-update-"} {
		if strings.HasPrefix(p, root) {
			return true
		}
	}
	return false
}

func inTempTree(exe string) bool {
	exe = strings.ToLower(filepath.ToSlash(exe))
	return strings.HasPrefix(exe, "/tmp/") || strings.HasPrefix(exe, "/var/tmp/") || strings.HasPrefix(exe, "/dev/shm/")
}

// The kernel appends this marker to a process's executable path once the file
// behind it is gone. It is a fact about the file, not about intent.
func deletedBinary(exe string) bool {
	return strings.HasSuffix(strings.TrimSpace(exe), " (deleted)")
}

// describeProcessEvent says, in plain words, which situation was seen. The two
// reasons a process is flagged here are unrelated: a payload running out of a
// temp directory is suspicious on its face, while a deleted-but-running binary
// is the normal state of a service right after a package upgrade replaced its
// file. Reporting both as "ran from a temp directory" made an unattended
// systemd upgrade read as an intrusion.
func describeProcessEvent(exe string) string {
	temp, deleted := inTempTree(exe), deletedBinary(exe)
	switch {
	case temp && deleted:
		return "程序放在临时目录里运行，文件随后被删除；需核对来源"
	case temp:
		return "程序放在临时目录里运行；需核对来源"
	case deleted:
		return "程序的文件已被删除，但进程仍在运行；系统更新替换文件后会这样，若当时没有更新过系统则需核对来源"
	default:
		return "进程需要核对来源"
	}
}

var (
	unitFile    = regexp.MustCompile(`\.(?:service|socket|device|mount|automount|swap|target|path|timer|slice|scope)$`)
	unitBesides = regexp.MustCompile(`\.(?:d|wants|requires|upholds)$`)
)

// inertUnitFile reports a file among the units that systemd does not read: an
// editor's backup, or what the updater moved aside when it went back a version.
// Its arrival starts nothing until a unit refers to it, and that is reported. A
// change is reported in any case: a unit may already run it as a script.
func inertUnitFile(name string) bool {
	rest, ok := strings.CutPrefix(name, "/etc/systemd/system/")
	if !ok {
		return false
	}
	directory, file := path.Split(rest)
	return !unitFile.MatchString(file) && !unitBesides.MatchString(strings.TrimSuffix(directory, "/"))
}

func suspiciousPersistence(path string) bool {
	return strings.HasPrefix(path, "/etc/systemd/") || strings.HasPrefix(path, "/etc/cron") || strings.HasPrefix(path, "/var/spool/cron") || strings.HasSuffix(path, "/authorized_keys") || path == "/etc/rc.local" || strings.HasPrefix(path, "/etc/profile.d/")
}

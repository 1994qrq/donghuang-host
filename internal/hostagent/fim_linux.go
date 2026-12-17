//go:build linux

package hostagent

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// fimWatchBudget is the share of the host's inotify budget this may claim. The
// counter is shared with every other watcher on the machine, and taking it all
// would break somebody else's tool without saying so.
const fimWatchBudget = 16

// fimRepeatWindow collapses the bursts one save produces. An editor writing a
// file emits several events for the same path within milliseconds; they are
// one change to a reader.
const fimRepeatWindow = 2 * time.Second

type fimWatch struct {
	dir    string // directory for a directory watch, "" for a file watch
	target fimTarget
}

type fimWatcher struct {
	fd     int
	byWD   map[int32]fimWatch
	recent map[string]time.Time
	// failed names the paths that could not be watched, so the console can say
	// which part of the set is not covered rather than implying it is.
	failed []string
}

func newFIMWatcher() (*fimWatcher, error) {
	fd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		return nil, err
	}
	return &fimWatcher{fd: fd, byWD: map[int32]fimWatch{}, recent: map[string]time.Time{}}, nil
}

func (w *fimWatcher) close() {
	if w.fd >= 0 {
		_ = unix.Close(w.fd)
		w.fd = -1
	}
}

// add registers one target. A path this host does not have is not a coverage
// gap — there is nothing there to change — so it is skipped without being
// reported. A path that exists and still cannot be watched is a gap, and is
// named.
// states reports, for every target, whether it is watched, absent from this
// host, or present but not watchable. An absent path is not a gap: nothing is
// there to change. A present path that could not be watched is a gap, and is
// already named in failed.
func (w *fimWatcher) states(targets []fimTarget) []fimTargetState {
	watched := map[string]bool{}
	for _, watch := range w.byWD {
		watched[watch.target.Path] = true
	}
	failed := map[string]bool{}
	for _, f := range w.failed {
		for _, t := range targets {
			if strings.HasPrefix(f, t.Path+"（") {
				failed[t.Path] = true
			}
		}
	}
	out := make([]fimTargetState, 0, len(targets))
	for _, t := range targets {
		state := "missing"
		if watched[t.Path] {
			state = "watched"
		} else if failed[t.Path] {
			state = "unwatched"
		}
		out = append(out, fimTargetState{Path: t.Path, Kind: t.Kind, Why: t.Why, State: state})
	}
	return out
}

func (w *fimWatcher) add(t fimTarget) {
	const flags = unix.IN_CREATE | unix.IN_MODIFY | unix.IN_CLOSE_WRITE | unix.IN_DELETE |
		unix.IN_MOVED_FROM | unix.IN_MOVED_TO | unix.IN_ATTRIB | unix.IN_DONT_FOLLOW
	var info unix.Stat_t
	if err := unix.Lstat(t.Path, &info); err != nil {
		if !errors.Is(err, unix.ENOENT) {
			w.failed = append(w.failed, t.Path+"（"+err.Error()+"）")
		}
		return
	}
	isDir := info.Mode&unix.S_IFMT == unix.S_IFDIR
	mask := uint32(flags)
	if isDir {
		mask |= unix.IN_ONLYDIR
	}
	wd, err := unix.InotifyAddWatch(w.fd, t.Path, mask)
	if err != nil {
		w.failed = append(w.failed, t.Path+"（"+err.Error()+"）")
		return
	}
	watch := fimWatch{target: t}
	if isDir {
		watch.dir = t.Path
	}
	w.byWD[int32(wd)] = watch
}

// subscription returns how many watches are active.
func (w *fimWatcher) subscription() int { return len(w.byWD) }

// Read runs until the context ends, calling emit for each distinct change.
// It polls rather than blocking on read so that shutdown is prompt and so that
// a closed descriptor cannot leave the goroutine stuck.
func (w *fimWatcher) Read(ctx context.Context, emit func(fimChange)) {
	buf := make([]byte, 64<<10)
	pending := make([]unix.PollFd, 1)
	pending[0].Fd = int32(w.fd)
	pending[0].Events = unix.POLLIN
	for {
		if ctx.Err() != nil {
			return
		}
		pending[0].Revents = 0
		n, err := unix.Poll(pending, 1000)
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			return
		}
		if n == 0 || pending[0].Revents&unix.POLLIN == 0 {
			continue
		}
		count, err := unix.Read(w.fd, buf)
		if err != nil {
			if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
				continue
			}
			return
		}
		w.decode(buf[:count], emit)
	}
}

// decode walks one read's worth of events. inotify hands them back to back with
// a 16-byte header each; the name, when present, is NUL-padded.
func (w *fimWatcher) decode(buf []byte, emit func(fimChange)) {
	now := time.Now().UTC()
	offset := 0
	for offset+unix.SizeofInotifyEvent <= len(buf) {
		raw := (*unix.InotifyEvent)(unsafe.Pointer(&buf[offset]))
		name := ""
		if raw.Len > 0 {
			end := offset + unix.SizeofInotifyEvent + int(raw.Len)
			if end > len(buf) {
				return
			}
			name = strings.TrimRight(string(buf[offset+unix.SizeofInotifyEvent:end]), "\x00")
		}
		offset += unix.SizeofInotifyEvent + int(raw.Len)
		watch, ok := w.byWD[raw.Wd]
		if !ok {
			continue
		}
		action := fimAction(raw.Mask)
		if action == "" {
			continue
		}
		path := watch.target.Path
		if watch.dir != "" {
			if name == "" {
				continue
			}
			path = strings.TrimSuffix(watch.dir, "/") + "/" + name
		}
		key := path + "\x00" + action
		if at, seen := w.recent[key]; seen && now.Sub(at) < fimRepeatWindow {
			continue
		}
		w.recent[key] = now
		if len(w.recent) > 512 {
			w.pruneRecent(now)
		}
		target := watch.target
		if watch.dir != "" {
			// A new file inside a watched directory keeps the directory's
			// reason, but its own path.
			target = fimTarget{Path: path, Kind: watch.target.Kind, Why: watch.target.Why}
		}
		emit(fimChange{Target: target, Path: path, Action: action, At: now})
	}
}

func (w *fimWatcher) pruneRecent(now time.Time) {
	for key, at := range w.recent {
		if now.Sub(at) >= fimRepeatWindow {
			delete(w.recent, key)
		}
	}
}

// fimAction names the change in the operator's terms. Only completed writes are
// reported: MODIFY arrives while the bytes are still arriving, and reporting
// both would report one save twice.
func fimAction(mask uint32) string {
	switch {
	case mask&unix.IN_CLOSE_WRITE != 0:
		return "改写"
	case mask&unix.IN_MOVED_TO != 0:
		return "替换为"
	case mask&unix.IN_CREATE != 0:
		return "新建"
	case mask&unix.IN_DELETE != 0, mask&unix.IN_MOVED_FROM != 0:
		return "删除"
	case mask&unix.IN_ATTRIB != 0:
		return "改变了权限或属主"
	}
	return ""
}

// fimHomeDirs reads the home directories from the passwd file the inventory
// already reads, so authorized_keys in a real account's home is covered without
// walking the filesystem.
func fimHomeDirs(root string) []string {
	b, err := sensorRead(root, "/etc/passwd", 1<<20)
	if err != nil {
		return nil
	}
	var homes []string
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Split(line, ":")
		if len(f) < 7 {
			continue
		}
		// An account that cannot log in has no key worth stealing. Watching the
		// home of _apt or _chrony produces noise and spends inotify budget.
		if shell := f[6]; shell == "" || strings.HasSuffix(shell, "nologin") || strings.HasSuffix(shell, "/false") {
			continue
		}
		// Some system accounts keep their "home" in a binary directory
		// (/sbin, /usr/sbin). A .ssh under one of those is not a key store
		// anyone uses, and listing it made the watch list look wrong.
		if systemHome(f[5]) {
			continue
		}
		homes = append(homes, f[5])
	}
	return homes
}

func systemHome(home string) bool {
	if home == "" || home == "/" || strings.Contains(home, "..") {
		return true
	}
	for _, prefix := range []string{"/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32", "/usr/", "/boot", "/proc", "/sys", "/dev", "/run"} {
		if home == prefix || strings.HasPrefix(home, prefix+"/") {
			return true
		}
	}
	return false
}

// inotifyBudget reports how many watches the kernel allows this user.
func inotifyBudget(root string) int {
	b, err := sensorRead(root, "/proc/sys/fs/inotify/max_user_watches", 64)
	if err != nil {
		return 0
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil {
		return 0
	}
	return n
}

// StartFileIntegrity watches the persistence set for as long as the process
// runs. What it can and cannot cover is published, not assumed: a path that
// could not be watched is named in the console, because "no change reported"
// must never be read as "no change happened" on a path that was never watched.
func (a *Agent) StartFileIntegrity(ctx context.Context) {
	a.mu.Lock()
	root := a.sensorRoot
	a.mu.Unlock()
	if root == "" {
		return
	}
	w, err := newFIMWatcher()
	if err != nil {
		a.setFIMState("error", "无法创建文件变更监听："+err.Error(), 0, nil, nil)
		return
	}
	homeTargets := fimTargets(fimHomeDirs(root))
	if budget := inotifyBudget(root); budget > 0 && len(homeTargets) > budget/fimWatchBudget {
		w.close()
		a.setFIMState("error", "文件变更监听预算不足（系统上限 "+strconv.Itoa(budget)+"），未启用，避免占用其它工具的额度", 0, nil, nil)
		return
	}
	targets := homeTargets
	for _, t := range targets {
		w.add(t)
	}
	uncovered := append([]string{}, w.failed...)
	states := w.states(targets)
	watched := 0
	for _, st := range states {
		if st.State == "watched" {
			watched++
		}
	}
	a.setFIMState("active", "", watched, uncovered, states)
	go func() {
		defer w.close()
		w.Read(ctx, func(c fimChange) {
			c.Actor = a.fimRecentActor(c.Path)
			ev := fimEvent(c)
			// A change during a declared maintenance window is still recorded; it
			// is marked, so the console can separate an operator's change from an
			// unexplained one without dropping either.
			a.mu.Lock()
			if a.deploymentCoversLocked(c.Path) {
				ev.Category = "maintenance"
			}
			a.mu.Unlock()
			if err := a.RecordHostObservation(ctx, ev, fimSeverity(c.Target)); err != nil && ctx.Err() == nil {
				a.setFIMState("error", "文件变更证据保存失败："+err.Error(), watched, uncovered, states)
			}
		})
	}()
}

// fimRecentActor returns the process chain already on record for this path.
// Empty means the writer was not identified, and the alert says so rather than
// naming a plausible process.
func (a *Agent) fimRecentActor(path string) []ProcessEvidence {
	a.mu.Lock()
	defer a.mu.Unlock()
	actor, ok := a.state.Sensors.PathActors[path]
	if !ok || len(actor.Chain) == 0 {
		return nil
	}
	if time.Since(actor.Time) > 2*time.Minute {
		return nil
	}
	return append([]ProcessEvidence{}, actor.Chain...)
}

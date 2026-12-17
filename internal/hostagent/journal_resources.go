package hostagent

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

type journalIO struct {
	mu       sync.Mutex
	last     time.Time
	identity string
	bytes    uint64
	result   map[string]any
}

func procWriteBytes(path string) (uint64, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	for _, line := range strings.Split(string(b), "\n") {
		if value, ok := strings.CutPrefix(line, "write_bytes:"); ok {
			return strconv.ParseUint(strings.TrimSpace(value), 10, 64)
		}
	}
	return 0, fmt.Errorf("missing write_bytes")
}

func journalIdentity(dir string) (string, error) {
	b, err := os.ReadFile(filepath.Join(dir, "stat"))
	if err != nil {
		return "", err
	}
	end := strings.LastIndexByte(string(b), ')')
	if end < 0 {
		return "", fmt.Errorf("invalid proc stat")
	}
	fields := strings.Fields(string(b[end+1:]))
	if len(fields) < 20 {
		return "", fmt.Errorf("short proc stat")
	}
	return filepath.Base(dir) + ":" + fields[19], nil // starttime, Linux field 22
}

func readJournalIO(proc string) (string, uint64, error) {
	entries, err := os.ReadDir(proc)
	if err != nil {
		return "", 0, err
	}
	if len(entries) > 16384 {
		return "", 0, fmt.Errorf("process discovery limit")
	}
	for _, entry := range entries {
		if _, err := strconv.Atoi(entry.Name()); err != nil {
			continue
		}
		dir := filepath.Join(proc, entry.Name())
		comm, err := os.ReadFile(filepath.Join(dir, "comm"))
		if err != nil || strings.TrimSpace(string(comm)) != "systemd-journal" {
			continue
		}
		group, err := os.ReadFile(filepath.Join(dir, "cgroup"))
		if err != nil {
			continue
		}
		owned := false
		for _, line := range strings.Split(string(group), "\n") {
			parts := strings.SplitN(line, ":", 3)
			if len(parts) == 3 && parts[2] == "/system.slice/systemd-journald.service" {
				owned = true
			}
		}
		if !owned {
			continue
		}
		id, err := journalIdentity(dir)
		if err != nil {
			return "", 0, err
		}
		bytes, err := procWriteBytes(filepath.Join(dir, "io"))
		if err != nil {
			return "", 0, err
		}
		after, err := journalIdentity(dir)
		if err != nil || after != id {
			return "", 0, fmt.Errorf("journald changed during sample")
		}
		return id, bytes, nil
	}
	return "", 0, fmt.Errorf("journald not visible")
}

func (j *journalIO) sample(proc string, now time.Time) map[string]any {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.result != nil && !now.Before(j.last) && now.Sub(j.last) < 10*time.Second {
		return j.result
	}
	out := map[string]any{"scope": "host_all_sources", "label": "系统日志（journald）全来源写入速率", "sampled_at": now, "available": false}
	id, bytes, err := readJournalIO(proc)
	if err != nil {
		out["state"] = "unavailable"
		out["detail"] = "不可读或无权限：可能受 LSM、容器或进程可见性限制"
		j.identity = ""
	} else {
		out["available"] = true
		out["write_bytes"] = bytes
		out["process_identity"] = id
		out["state"] = "warming_up"
		if j.identity == id && bytes >= j.bytes && now.After(j.last) {
			seconds := now.Sub(j.last).Seconds()
			rate := float64(bytes-j.bytes) / seconds
			out["state"] = "ready"
			out["bytes_per_second"] = rate
			out["gb_per_day"] = rate * 86400 / 1e9
			out["window_seconds"] = seconds
		}
		j.identity = id
		j.bytes = bytes
	}
	j.last = now
	j.result = out
	return out
}

func (a *Agent) journalResources() map[string]any {
	proc := "/proc"
	if a.sensorRoot != "" && a.sensorRoot != "/" {
		proc = filepath.Join(a.sensorRoot, "proc")
	}
	return a.persistence.journald.sample(proc, time.Now())
}

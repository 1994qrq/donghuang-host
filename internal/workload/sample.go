package workload

import (
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

func text(root, path string) string {
	b, err := os.ReadFile(filepath.Join(root, strings.TrimPrefix(path, "/")))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}
func number(raw string) int64 { n, _ := strconv.ParseInt(strings.TrimSpace(raw), 10, 64); return n }
func fields(raw string) map[string]int64 {
	m := map[string]int64{}
	for _, l := range strings.Split(raw, "\n") {
		f := strings.Fields(l)
		if len(f) >= 2 {
			m[strings.TrimSuffix(f[0], ":")] = number(f[1])
		}
	}
	return m
}

type mount struct {
	root, path  string
	v2          bool
	memory, cpu bool
}

func mounts(raw string) []mount {
	out := []mount{}
	for _, line := range strings.Split(raw, "\n") {
		sides := strings.SplitN(line, " - ", 2)
		if len(sides) != 2 {
			continue
		}
		a, z := strings.Fields(sides[0]), strings.Fields(sides[1])
		if len(a) < 5 || len(z) < 3 || (z[0] != "cgroup" && z[0] != "cgroup2") {
			continue
		}
		opts := "," + z[2] + ","
		out = append(out, mount{a[3], a[4], z[0] == "cgroup2", strings.Contains(opts, ",memory,"), strings.Contains(opts, ",cpu,")})
	}
	return out
}
func ReadSample(root string) Sample {
	s := Sample{At: time.Now().UTC(), CPUs: float64(runtime.NumCPU())}
	for _, line := range strings.Split(text(root, "/proc/stat"), "\n") {
		f := strings.Fields(line)
		if len(f) >= 6 && f[0] == "cpu" {
			for i := 1; i < min(len(f), 9); i++ {
				s.total += uint64(max(0, number(f[i])))
			}
			s.wait = uint64(max(0, number(f[5])))
			s.idle = uint64(max(0, number(f[4]))) + s.wait
			break
		}
	}
	mem := fields(text(root, "/proc/meminfo"))
	s.HostTotal = mem["MemTotal"] * 1024
	s.HostAvailable = mem["MemAvailable"] * 1024
	s.MemoryLimit = s.HostTotal
	s.Headroom = s.HostAvailable
	_, availablePresent := mem["MemAvailable"]
	s.HostKnown = s.HostTotal > 0 && availablePresent
	if !s.HostKnown {
		s.Detail = "未能读取主机可用内存"
		return s
	}
	affinity := text(root, "/proc/self/status")
	for _, line := range strings.Split(affinity, "\n") {
		if strings.HasPrefix(line, "Cpus_allowed_list:") {
			if n := cpuList(strings.TrimSpace(strings.TrimPrefix(line, "Cpus_allowed_list:"))); n > 0 {
				s.CPUs = min(s.CPUs, float64(n))
			}
		}
	}
	cg, mi := text(root, "/proc/self/cgroup"), text(root, "/proc/self/mountinfo")
	if cg == "" || mi == "" {
		s.Detail = "无法核验服务 cgroup 限额"
		return s
	}
	ms := mounts(mi)
	v1Memory, v1CPU := false, false
	for _, line := range strings.Split(cg, "\n") {
		f := strings.SplitN(line, ":", 3)
		if len(f) == 3 {
			c := "," + f[1] + ","
			v1Memory = v1Memory || strings.Contains(c, ",memory,")
			v1CPU = v1CPU || strings.Contains(c, ",cpu,")
		}
	}
	memorySeen := false
	valid := true
	for _, line := range strings.Split(cg, "\n") {
		f := strings.SplitN(line, ":", 3)
		if len(f) != 3 {
			continue
		}
		v2 := f[0] == "0" && f[1] == ""
		controllers := "," + f[1] + ","
		for _, m := range ms {
			memory := v2 && m.v2 || m.memory && strings.Contains(controllers, ",memory,")
			cpu := v2 && m.v2 || m.cpu && strings.Contains(controllers, ",cpu,")
			if v2 {
				memory = memory && !v1Memory
				cpu = cpu && !v1CPU
			}
			if (!memory && !cpu) || v2 != m.v2 {
				continue
			}
			p := filepath.ToSlash(filepath.Clean(f[2]))
			mr := filepath.ToSlash(filepath.Clean(m.root))
			if mr != "/" && p != mr && !strings.HasPrefix(p, mr+"/") {
				continue
			}
			relative := strings.TrimPrefix(strings.TrimPrefix(p, mr), "/")
			base := filepath.Clean(m.path)
			dir := filepath.Join(base, relative)
			for {
				if memory {
					limitFile, usedFile, statFile, key := "memory.limit_in_bytes", "memory.usage_in_bytes", "memory.stat", "total_inactive_file"
					if v2 {
						limitFile, usedFile, key = "memory.max", "memory.current", "inactive_file"
					}
					raw := text(root, filepath.Join(dir, limitFile))
					usedRaw := text(root, filepath.Join(dir, usedFile))
					limit, finite, parsed := memoryBound(raw)
					if !parsed {
						valid = false
					}
					// The unified root has no memory.max. A missing leaf is an unknown limit.
					if raw == "" && dir != base {
						valid = false
					}
					if raw != "" {
						memorySeen = true
					}
					if v2 {
						high, bounded, ok := memoryBound(text(root, filepath.Join(dir, "memory.high")))
						if !ok {
							valid = false
						}
						if bounded && (!finite || high < limit) {
							limit, finite = high, true
						}
					}
					if finite {
						if usedRaw == "" {
							valid = false
						} else {
							stat := fields(text(root, filepath.Join(dir, statFile)))
							rawUsed, err := strconv.ParseInt(usedRaw, 10, 64)
							if err != nil || rawUsed < 0 {
								valid = false
							}
							used := max(0, rawUsed-stat[key])
							s.MemoryLimit = min(s.MemoryLimit, limit)
							s.MemoryUsed = max(s.MemoryUsed, used)
							s.Headroom = min(s.Headroom, max(0, limit-used))
						}
					}
				}
				if cpu {
					quota, period := number(text(root, filepath.Join(dir, "cpu.cfs_quota_us"))), number(text(root, filepath.Join(dir, "cpu.cfs_period_us")))
					if v2 {
						a := strings.Fields(text(root, filepath.Join(dir, "cpu.max")))
						if len(a) == 2 {
							quota, period = number(a[0]), number(a[1])
						}
					}
					if quota > 0 && period > 0 {
						s.CPUs = min(s.CPUs, float64(quota)/float64(period))
					}
				}
				if dir == base {
					break
				}
				parent := filepath.Dir(dir)
				if parent == dir || !strings.HasPrefix(parent+string(filepath.Separator), base+string(filepath.Separator)) {
					break
				}
				dir = parent
			}
		}
	}
	s.Known = valid && memorySeen
	s.Detail = "按主机余量和服务及父级 cgroup 限额计算"
	if !s.Known {
		s.Detail = "部分 cgroup 内存限额无法核验"
	}
	return s
}
func cpuList(s string) int {
	n := 0
	for _, part := range strings.Split(s, ",") {
		a := strings.Split(part, "-")
		lo, err := strconv.Atoi(a[0])
		if err != nil || lo < 0 {
			return 0
		}
		hi := lo
		if len(a) == 2 {
			hi, err = strconv.Atoi(a[1])
			if err != nil || hi < lo || hi-lo > 65536 {
				return 0
			}
		}
		n += hi - lo + 1
	}
	return n
}
func memoryBound(raw string) (int64, bool, bool) {
	if raw == "" || raw == "max" {
		return 0, false, true
	}
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || n < 0 {
		return 0, false, false
	}
	return n, n < 1<<60, true
}

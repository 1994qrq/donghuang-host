package vuln

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Bound disposable caches separately from administrator imports and evidence.
// This runs between scans, never while a parser is reading a cached feed.
func (e *Engine) prune() {
	for _, group := range []struct {
		dir, prefix, suffix string
		count               int
		bytes               int64
		age                 time.Duration
	}{{e.Dir, "ai-", ".json", 16384, 128 << 20, 0}, {e.Fetcher.Dir, "", ".feed", 256, 512 << 20, 7 * 24 * time.Hour}, {filepath.Join(e.Fetcher.Dir, osvAdvisoryDir), "", ".feed", 4096, 64 << 20, 0}, {filepath.Join(e.Fetcher.Dir, "ubuntu-status"), "", ".feed", 16384, 128 << 20, 0}, {filepath.Join(e.Fetcher.Dir, "ubuntu-status"), "", ".attempt.json", 16384, 4 << 20, 7 * 24 * time.Hour}} {
		entries, err := os.ReadDir(group.dir)
		if err != nil {
			continue
		}
		type item struct {
			name string
			time time.Time
			size int64
		}
		items := []item{}
		var total int64
		for _, entry := range entries {
			if entry.IsDir() || !strings.HasPrefix(entry.Name(), group.prefix) || !strings.HasSuffix(entry.Name(), group.suffix) {
				continue
			}
			info, err := entry.Info()
			if err != nil || !info.Mode().IsRegular() {
				continue
			}
			items = append(items, item{entry.Name(), info.ModTime(), info.Size()})
			total += info.Size()
		}
		sort.Slice(items, func(i, j int) bool { return items[i].time.Before(items[j].time) })
		remaining := len(items)
		for _, v := range items {
			if remaining <= group.count && total <= group.bytes && (group.age == 0 || time.Since(v.time) < group.age) {
				break
			}
			path := filepath.Join(group.dir, v.name)
			if os.Remove(path) == nil {
				total -= v.size
				remaining--
				if group.suffix == ".feed" {
					_ = os.Remove(path + ".json")
				}
			}
		}
	}
}

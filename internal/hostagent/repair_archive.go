package hostagent

import (
	"errors"
	"os"
	"path/filepath"
	"sort"
	"time"
)

func (a *Agent) repairArchive() string { return filepath.Join(filepath.Dir(a.path), "repair-archive") }

// Root keeps authoritative receipts and backups. This only moves terminal
// agent envelopes out of the live spool, so the executor won't rescan history.
func (a *Agent) archiveRepairJobs() error {
	entries, err := os.ReadDir(a.repairSpool())
	if err != nil {
		return err
	}
	archive := a.repairArchive()
	if err = os.MkdirAll(archive, 0700); err != nil {
		return err
	}
	old, err := os.ReadDir(archive)
	if err != nil {
		return err
	}
	if len(old) >= 10000 {
		return errors.New("修复历史达到 10000 项保留预算；请导出归档，未删除证据或备份")
	}
	type item struct {
		id      string
		created time.Time
	}
	candidates := []item{}
	for _, e := range entries {
		if !e.IsDir() || !repairID(e.Name()) {
			continue
		}
		r, result, err := a.readRepair(e.Name())
		if err != nil {
			continue
		}
		state, _ := result["state"].(string)
		if state != "succeeded" && state != "failed" && state != "previewed" && state != "observed" {
			continue
		}
		if time.Since(r.Created) < 15*time.Minute {
			continue
		}
		candidates = append(candidates, item{e.Name(), r.Created})
	}
	sort.Slice(candidates, func(i, j int) bool { return candidates[i].created.Before(candidates[j].created) })
	moved := 0
	for _, c := range candidates {
		if len(entries)-moved < 150 {
			break
		}
		if len(old)+moved >= 10000 {
			break
		}
		if err = os.Rename(filepath.Join(a.repairSpool(), c.id), filepath.Join(archive, c.id)); err != nil {
			return err
		}
		moved++
	}
	if len(entries)-moved >= 200 {
		return errors.New("修复队列已满，仍有处理中或状态未知的作业；不覆盖原记录")
	}
	return nil
}

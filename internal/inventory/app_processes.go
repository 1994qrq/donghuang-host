package inventory

import (
	"context"
	"os"
	"sort"
	"strings"
)

func collectApplications(ctx context.Context, root *os.Root, native bool, rows []collectedProcess, sweep *ProcessSweep) *appCollector {
	c := newAppCollector(ctx, runtimeHostKey(root))
	c.deferred = true
	defer c.close()
	ordered := append([]collectedProcess{}, rows...)
	priority := func(p Process) int {
		for _, m := range p.mappings {
			if strings.Contains(m.Path, "/site-packages/") || strings.Contains(m.Path, "/node_modules/") {
				return 0
			}
		}
		if runtimeLanguage(p.Executable) != "" {
			return 1
		}
		return 2
	}
	sort.SliceStable(ordered, func(i, j int) bool {
		a, b := priority(ordered[i].Process), priority(ordered[j].Process)
		if a != b {
			return a < b
		}
		return ordered[i].Process.PID < ordered[j].Process.PID
	})
	hostNS, _ := root.Readlink("proc/1/ns/mnt")
	hostRoot, _ := root.Stat(".")
	visit := func(row collectedProcess, fn func(*processDirectory, Process)) {
		p := row.Process
		pd, err := openProcessDirectory(root, p.PID, native)
		if err != nil {
			if !processGone(err) {
				c.gaps = appendAppGap(c.gaps, "process_observation_partial")
			}
			return
		}
		defer pd.close()
		valid := func() bool {
			stat, e := pd.stat()
			exe, xe := pd.root.Readlink("exe")
			return e == nil && xe == nil && stat.Start == p.StartTicks && exe == p.Executable && p.ExecutionScope != nil && pd.executionScope(hostNS, hostRoot) == *p.ExecutionScope
		}
		if !valid() {
			c.gaps = appendAppGap(c.gaps, "process_observation_changed")
			return
		}
		fn(pd, p)
		if !valid() {
			c.gaps = appendAppGap(c.gaps, "process_observation_changed")
		}
	}
	for _, row := range ordered {
		if ctx.Err() != nil {
			c.gaps = appendAppGap(c.gaps, "collection_interrupted")
			break
		}
		visit(row, func(pd *processDirectory, p Process) {
			argv := []string{}
			if runtimeCandidatePresent(p) {
				if b, e := read(pd.root, "cmdline", 8192); e == nil {
					argv = strings.Split(strings.TrimRight(string(b), "\x00"), "\x00")
				}
			}
			bindings, unresolved := c.discover(pd, p, argv, row.runtimeCandidates)
			c.accept(p, bindings, unresolved, sweep.Clock.BootID)
		})
	}
	// All primary locations are registered before nested directories consume
	// budgets. App locations are then traversed breadth-first.
	c.drain()
	// A process observed before another process discovered its environment must
	// receive the same mapping association as if the enumeration order reversed.
	for _, row := range ordered {
		visit(row, func(pd *processDirectory, p Process) {
			fs, err := pd.filesystem()
			if err != nil {
				return
			}
			defer fs.Close()
			c.accept(p, c.mappingBindings(fs, p), false, sweep.Clock.BootID)
		})
	}
	return c
}

package vuln

import (
	"context"
	"donghuang/internal/intelligence"
	"donghuang/internal/inventory"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestCoverageEarlyReturnsPreserveOriginalAssetBinding(t *testing.T) {
	for _, mode := range []string{"stale", "disabled", "storage"} {
		t.Run(mode, func(t *testing.T) {
			before := inventory.Asset{ID: "shared-socket", Protocol: "tcp", Port: 8000, Processes: []inventory.Process{{PID: 10, StartTicks: "10", Executable: "/opt/original/server"}}}
			after := before
			after.Processes = []inventory.Process{{PID: 20, StartTicks: "20", Executable: "/opt/replacement/server"}}
			previous := Snapshot{Version: 1, InventoryTime: time.Now().Add(-time.Hour), AssetEvidence: map[string]string{before.ID: inventory.EvidenceHash(before)}, Findings: []Finding{{ID: "old", Path: "upstream_runtime", Component: "php", Vulnerability: "test", AssetIDs: []string{before.ID}, Status: "suspected"}}}
			current := inventory.Snapshot{Status: "ready", CollectedAt: time.Now(), Assets: []inventory.Asset{after}}
			options := DefaultOptions()
			options.Online = false
			dir := t.TempDir()
			switch mode {
			case "stale":
				current.CollectedAt = time.Now().Add(-10 * time.Minute)
			case "disabled":
				options.Enabled = false
			case "storage":
				file := filepath.Join(dir, "file")
				if err := os.WriteFile(file, []byte("blocked"), 0600); err != nil {
					t.Fatal(err)
				}
				dir = filepath.Join(file, "state")
			}
			engine := New(dir)
			defer engine.Close()
			got := engine.Scan(context.Background(), current, previous, options, intelligence.Provider{}, false, &intelligence.Budget{}, func(string) {})
			if len(got.Findings) != 1 || got.AssetEvidence[before.ID] != previous.AssetEvidence[before.ID] || !got.InventoryTime.Equal(previous.InventoryTime) {
				t.Fatal("unsuccessful scan rewrote original evidence", got)
			}
			rebound := BindPreviousTargets(got, current)
			if !rebound.Findings[0].RuntimeScopeUnknown || len(rebound.Findings[0].RuntimeTargetKeys) > 0 {
				t.Fatal("failed scan laundered old target identity", rebound.Findings)
			}
		})
	}
}

func TestCoverageSharedOldVersionDoesNotTaintHealthyOtherTarget(t *testing.T) {
	now := time.Now().UTC()
	makeAsset := func(id string, pid int, port uint16, version string) inventory.Asset {
		p := inventory.Process{PID: pid, StartTicks: id + "ticks", Executable: "/opt/php/sbin/php-fpm", RuntimeState: "current", SourceRuntime: &inventory.SourceRuntime{PID: pid, StartTicks: id + "ticks", Component: "php", Version: version, State: "verified", CodeState: "current", EvidenceID: "binary-evidence", SHA256: "binary-sha"}}
		p.ExecutionScope = testHostScope()
		return inventory.Asset{ID: id, Protocol: "tcp", Port: port, Processes: []inventory.Process{p}}
	}
	a, b := makeAsset("a", 10, 8000, "8.2.0"), makeAsset("b", 20, 8001, "8.2.0")
	inv := inventory.Snapshot{Status: "ready", CollectedAt: now, Assets: []inventory.Asset{a, b}}
	old := Finding{ID: "old-shared", Path: "upstream_runtime", Ecosystem: "upstream", Component: "php", Vulnerability: "test", Installed: "8.2.0", Status: "suspected", AssetIDs: []string{"a", "b"}}
	old.RuntimeTargetKeys = inventory.TargetKeys(inv, old.AssetIDs)
	old.RuntimeObservations = runtimeObservations(inv, old)
	old.RuntimeProcesses = processIdentities(inv, old.AssetIDs)
	newA := makeAsset("new-a", 11, 8000, "8.2.30")
	b.Processes[0].SourceRuntime.State = "unverified"
	b.Processes[0].SourceRuntime.Version = ""
	current := inventory.Snapshot{Status: "ready", CollectedAt: now, Assets: []inventory.Asset{newA, b}, ProcessInstances: []string{inventory.RuntimeProcessKey(newA.Processes[0]), inventory.RuntimeProcessKey(b.Processes[0])}}
	fresh := Finding{ID: "new-fixed", Path: old.Path, Ecosystem: old.Ecosystem, Component: old.Component, Vulnerability: old.Vulnerability, Installed: "8.2.30", Status: "not_affected", AssetIDs: []string{newA.ID}, EvidenceIDs: []string{"current-binary"}, References: []Reference{{SHA256: "current-source", Retrieved: now}}}
	out := Snapshot{Findings: []Finding{fresh}, Sources: []Source{{SHA256: "current-source", State: "ready"}}}
	finish(&out, Snapshot{Findings: []Finding{old}}, current)
	found, retained := false, false
	for _, f := range out.Findings {
		if f.ID == fresh.ID {
			found = true
			if f.Status != "not_affected" || len(f.PendingRuntimeProcesses) > 0 {
				t.Fatal("unverified B told healthy A to restart", f)
			}
		}
		retained = retained || f.ID == old.ID && f.Status == "unknown"
	}
	if !found || !retained {
		t.Fatal("healthy result or original unresolved scope lost", out.Findings)
	}
}

func TestCoverageLegacyPartialBindDoesNotRelabelOldProcess(t *testing.T) {
	now := time.Now().UTC()
	proc := func(pid int, ticks, version string) inventory.Process {
		return inventory.Process{PID: pid, StartTicks: ticks, Executable: "/opt/php/sbin/php-fpm", RuntimeState: "current", SourceRuntime: &inventory.SourceRuntime{PID: pid, StartTicks: ticks, Component: "php", Version: version, State: "verified", CodeState: "current", EvidenceID: "e", SHA256: "s"}}
	}
	oldA := inventory.Asset{ID: "a", Protocol: "tcp", Port: 8000, Processes: []inventory.Process{proc(10, "10", "8.2.0")}}
	b := inventory.Asset{ID: "b", Protocol: "tcp", Port: 8001, Processes: []inventory.Process{proc(20, "20", "8.2.0")}}
	newA := oldA
	newA.Processes = []inventory.Process{proc(11, "11", "8.2.30")}
	pA, pB := inventory.RuntimeProcessKey(oldA.Processes[0]), inventory.RuntimeProcessKey(b.Processes[0])
	legacy := Finding{ID: "old", Path: "upstream_runtime", Ecosystem: "upstream", Component: "php", Vulnerability: "test", Installed: "8.2.0", Status: "suspected", AssetIDs: []string{"a", "b"}, RuntimeProcesses: []string{pA, pB}}
	previous := Snapshot{Findings: []Finding{legacy}, AssetEvidence: map[string]string{"a": inventory.EvidenceHash(oldA), "b": inventory.EvidenceHash(b)}}
	current := inventory.Snapshot{Status: "ready", CollectedAt: now, Assets: []inventory.Asset{newA, b}, ProcessInstances: []string{pA, pB, inventory.RuntimeProcessKey(newA.Processes[0])}}
	fresh := Finding{ID: "new", Path: legacy.Path, Ecosystem: legacy.Ecosystem, Component: "php", Vulnerability: "test", Installed: "8.2.30", Status: "not_affected", AssetIDs: []string{"a"}, EvidenceIDs: []string{"x"}, References: []Reference{{SHA256: "src", Retrieved: now}}}
	out := Snapshot{Findings: []Finding{fresh}, Sources: []Source{{SHA256: "src", State: "ready"}}}
	previous = BindPreviousTargets(previous, current)
	if !previous.Findings[0].RuntimeScopeUnknown || len(previous.Findings[0].RuntimeTargetKeys) != 1 {
		t.Fatal("partial-binding precondition missing", previous.Findings)
	}
	finish(&out, previous, current)
	found := false
	for _, f := range out.Findings {
		if f.ID == "new" {
			found = true
			keptUnscoped := false
			for _, pending := range f.PendingRuntimeProcesses {
				keptUnscoped = keptUnscoped || pending.Process == pA && pending.TargetKey == ""
			}
			if f.Status != "unknown" || f.ReasonCode != "runtime_unverified" || !keptUnscoped {
				t.Fatal("unscoped old A process was relabelled to B and dropped", f)
			}
		}
	}
	if !found {
		t.Fatal("new target disappeared")
	}
}

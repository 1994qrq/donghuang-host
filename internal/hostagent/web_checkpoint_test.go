package hostagent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"donghuang/internal/inventory"
	"donghuang/internal/workload"
)

func checkpointWebAgent(t testing.TB) (*Agent, string, string, time.Time) {
	t.Helper()
	root := t.TempDir()
	name := filepath.Join(root, "var", "log", "checkpoint.log")
	if err := os.MkdirAll(filepath.Dir(name), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, []byte("baseline\n"), 0600); err != nil {
		t.Fatal(err)
	}
	c := DefaultConfig()
	c.ManagementAllowlist = []string{"198.51.100.1/32"}
	c.Sensors.LearningSeconds = 0
	c.Sensors.ManualLogs = []LogSource{{Path: "/var/log/checkpoint.log", AssetID: "web", Format: "auto"}}
	a, err := New(c, t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.InitSensors(root); err != nil {
		t.Fatal(err)
	}
	a.inventory = inventory.Snapshot{CollectedAt: time.Now(), Assets: []inventory.Asset{{ID: "web", Namespace: "host", Protocol: "tcp", Port: 8080, BindScope: "all_interfaces"}}}
	now := time.Now().UTC()
	a.readWebLogsAt(context.Background(), root, now)
	// The first-discovery explanation is a one-time source status change.
	a.readWebLogsAt(context.Background(), root, now)
	return a, root, name, now
}

func appendCheckpointLog(t testing.TB, name, text string) {
	t.Helper()
	if err := writeCheckpointLog(name, text); err != nil {
		t.Fatal(err)
	}
}

func writeCheckpointLog(name, text string) error {
	f, err := os.OpenFile(name, os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, err = f.WriteString(text)
	closeErr := f.Close()
	return errors.Join(err, closeErr)
}

func checkpointAccess(at time.Time, target string, status int) string {
	return fmt.Sprintf("203.0.113.17 - - [%s] \"GET %s HTTP/1.1\" %d 0 \"-\" \"ordinary-client\"\n", at.Format("02/Jan/2006:15:04:05 -0700"), target, status)
}

func checkpointRequests(state State) int {
	total := 0
	for _, client := range state.Sensors.Clients {
		total += client.Requests
	}
	return total
}

func TestIdleWebPollDoesNotCopyEvidencePersistOrInvalidate(t *testing.T) {
	a, root, _, now := checkpointWebAgent(t)
	for i := 0; i < maxHostEvents; i++ {
		a.state.Events = append(a.state.Events, Event{ID: fmt.Sprint(i), Sequence: uint64(i + 1), Kind: "audit_exec", Time: now})
	}
	beforeWrites, beforeBytes, revision := a.persistence.writes.Load(), a.persistence.bytes.Load(), a.assetRevision
	for i := 1; i <= 20; i++ {
		a.readWebLogsAt(context.Background(), root, now.Add(time.Duration(i)*5*time.Second))
	}
	if a.persistence.writes.Load() != beforeWrites || a.persistence.bytes.Load() != beforeBytes || a.assetRevision != revision {
		t.Fatal("idle sensor amplified disk writes or console invalidations")
	}
	if a.pendingState != nil || !a.sensorSources[0].LastRead.Equal(now.Add(100*time.Second)) {
		t.Fatal("idle poll created a pending full snapshot or stopped live diagnostics")
	}
}

func TestOrdinaryWebTrafficSharesBoundedCheckpoint(t *testing.T) {
	for _, pressure := range []bool{false, true} {
		t.Run(fmt.Sprint("pressure=", pressure), func(t *testing.T) {
			a, root, name, now := checkpointWebAgent(t)
			wantSeconds := 10
			if pressure {
				a.budget.Update(workload.Sample{At: time.Now(), Known: true, HostKnown: true, HostTotal: 2 << 30, HostAvailable: 100 << 20, MemoryLimit: 256 << 20, Headroom: 100 << 20, CPUs: 2})
				wantSeconds = 30
			}
			if a.bulkCheckpointInterval() != time.Duration(wantSeconds)*time.Second {
				t.Fatal("wrong shared checkpoint interval")
			}
			writes := a.persistence.writes.Load()
			for second := 1; second < wantSeconds; second++ {
				at := now.Add(time.Duration(second) * time.Second)
				appendCheckpointLog(t, name, checkpointAccess(at, "/health", 200))
				a.readWebLogsAt(context.Background(), root, at)
				if err := a.FlushCursor(at, false); err != nil {
					t.Fatal(err)
				}
			}
			if a.persistence.writes.Load() != writes || a.pendingState == nil || checkpointRequests(*a.pendingState) != wantSeconds-1 || checkpointRequests(a.state) != 0 {
				t.Fatal("ordinary traffic was written per poll or published before durability")
			}
			if err := a.FlushCursor(now.Add(time.Duration(wantSeconds)*time.Second), false); err != nil {
				t.Fatal(err)
			}
			if a.persistence.writes.Load() != writes+1 || a.pendingState != nil || checkpointRequests(a.state) != wantSeconds-1 {
				t.Fatal("Web-only pending state without a journal cursor failed to checkpoint")
			}
			b, err := New(a.config, filepath.Dir(a.path), false)
			if err != nil {
				t.Fatal(err)
			}
			b.inventory = a.inventory
			b.readWebLogsAt(context.Background(), root, now.Add(time.Duration(wantSeconds+1)*time.Second))
			if checkpointRequests(b.state) != wantSeconds-1 || b.pendingState != nil {
				t.Fatal("durable client count and cursor were not restored atomically")
			}
		})
	}
}

func TestWebCheckpointPublishesRevisionOnlyAfterDurability(t *testing.T) {
	for _, publisher := range []string{"flush", "behavior", "maintenance"} {
		t.Run(publisher, func(t *testing.T) {
			a, root, name, now := checkpointWebAgent(t)
			if publisher == "maintenance" {
				state := a.stateCopyLocked(a.effectiveCursorLocked())
				state.Sensors.Deployments["window"] = DeploymentApproval{ID: "window", Expires: now.Add(time.Hour)}
				if err := a.commitEvidence(state, now); err != nil {
					t.Fatal(err)
				}
			}
			revision := a.assetRevision
			appendCheckpointLog(t, name, checkpointAccess(now, "/health", 200))
			a.readWebLogsAt(context.Background(), root, now.Add(time.Second))
			if a.pendingState == nil || a.assetRevision != revision || checkpointRequests(a.state) != 0 {
				t.Fatal("pending Web data was published or invalidated durable readers early")
			}
			switch publisher {
			case "flush":
				if err := a.FlushCursor(now.Add(10*time.Second), false); err != nil {
					t.Fatal(err)
				}
			case "behavior":
				if err := os.MkdirAll(filepath.Join(root, "proc"), 0700); err != nil {
					t.Fatal(err)
				}
				if err := a.ScanBehavior(root, now.Add(2*time.Second)); err != nil {
					t.Fatal(err)
				}
			case "maintenance":
				r := httptest.NewRequest("POST", "/api/v1/maintenance", bytes.NewBufferString(`{"revoke_id":"window","confirmed":true}`))
				r.Header.Set("If-Match", fmt.Sprint(a.revision))
				w := httptest.NewRecorder()
				a.serveMaintenance(w, r)
				if w.Code != 200 {
					t.Fatalf("maintenance: %d %s", w.Code, w.Body.String())
				}
			}
			if a.pendingState != nil || a.assetRevision <= revision || checkpointRequests(a.state) != 1 {
				t.Fatal("durable Web publication failed to wake readers after traffic stopped")
			}
			published := a.assetRevision
			if err := a.FlushCursor(now.Add(time.Minute), true); err != nil {
				t.Fatal(err)
			}
			if a.assetRevision != published {
				t.Fatal("empty flush repeatedly invalidated readers")
			}
		})
	}
}

func TestWebCheckpointBackwardClockFlushesEveryPendingPath(t *testing.T) {
	for _, route := range []string{"flush", "web", "ignored_journal", "bulk_journal"} {
		t.Run(route, func(t *testing.T) {
			a, root, name, now := checkpointWebAgent(t)
			appendCheckpointLog(t, name, checkpointAccess(now, "/health", 200))
			a.readWebLogsAt(context.Background(), root, now.Add(time.Second))
			if a.pendingState == nil {
				t.Fatal("missing pending state")
			}
			writes := a.persistence.writes.Load()
			backwards := now.Add(-time.Hour)
			switch route {
			case "flush":
				if err := a.FlushCursor(backwards, false); err != nil {
					t.Fatal(err)
				}
			case "web":
				a.readWebLogsAt(context.Background(), root, backwards)
			case "ignored_journal", "bulk_journal":
				message := "ignored"
				var fields map[string]string
				if route == "bulk_journal" {
					message = "DH-PROBE IN=eth0 SRC=203.0.113.4 DST=192.0.2.2 PROTO=TCP SPT=12345 DPT=80"
					fields = map[string]string{"_TRANSPORT": "kernel"}
				}
				if err := a.Process(context.Background(), journalLine(1, backwards, message, fields), backwards); err != nil {
					t.Fatal(err)
				}
			}
			if a.persistence.writes.Load() != writes+1 || a.pendingState != nil || checkpointRequests(a.state) != 1 || !a.lastCursorPersist.Equal(backwards) {
				t.Fatal("wall-clock rollback left replayable state indefinitely pending")
			}
		})
	}
}

// The journal saves while the access logs are still being read, so the save
// carries a later time than the read. Treating that as a clock correction made
// the web sensor save the whole state again on every such pass.
func TestWebCheckpointNotDueAfterAnotherSensorJustSaved(t *testing.T) {
	a, root, name, now := checkpointWebAgent(t)
	writes := a.persistence.writes.Load()
	for i := 1; i <= 5; i++ {
		read := now.Add(time.Duration(i) * time.Second)
		appendCheckpointLog(t, name, checkpointAccess(read, "/health", 200))
		a.lastCursorPersist = read.Add(300 * time.Millisecond)
		a.readWebLogsAt(context.Background(), root, read)
	}
	if n := a.persistence.writes.Load() - writes; n != 0 {
		t.Fatalf("%d extra saves", n)
	}
	if err := a.FlushCursor(now.Add(time.Minute), false); err != nil {
		t.Fatal(err)
	}
	if checkpointRequests(a.state) != 5 {
		t.Fatal("the deferred requests were lost")
	}
}

func TestWebCheckpointKeepsPendingJournalAndBehavior(t *testing.T) {
	a, root, name, now := checkpointWebAgent(t)
	line := journalLine(1, now, "DH-PROBE IN=eth0 SRC=203.0.113.4 DST=192.0.2.2 PROTO=TCP SPT=12345 DPT=80", map[string]string{"_TRANSPORT": "kernel"})
	if err := a.Process(context.Background(), line, now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if a.pendingState == nil {
		t.Fatal("journal fixture did not queue")
	}
	a.pendingState.Sensors.PendingBehavior = []Event{{ID: "deferred-behavior", Kind: "persistence_new"}}
	queued := a.pendingState
	a.readWebLogsAt(context.Background(), root, now.Add(2*time.Second))
	if a.pendingState != queued || a.pendingCursor != "cursor-1" || a.Cursor() != "" {
		t.Fatal("idle Web poll lost or prematurely published journal pending evidence")
	}
	appendCheckpointLog(t, name, checkpointAccess(now, "/health", 200))
	a.readWebLogsAt(context.Background(), root, now.Add(3*time.Second))
	if a.pendingState == nil || a.pendingCursor != "cursor-1" || len(a.pendingState.Events) != 1 || len(a.pendingState.Sensors.PendingBehavior) != 1 {
		t.Fatal("ordinary Web update replaced another sensor's pending evidence")
	}
	// The next journal record must merge, not discard, the pending Web pair.
	if err := a.Process(context.Background(), journalLine(2, now, "ignored", nil), now.Add(4*time.Second)); err != nil {
		t.Fatal(err)
	}
	writes := a.persistence.writes.Load()
	appendCheckpointLog(t, name, checkpointAccess(now, "/.env", 404))
	a.readWebLogsAt(context.Background(), root, now.Add(5*time.Second))
	if a.persistence.writes.Load() != writes+1 || a.Cursor() != "cursor-2" || len(a.state.Alerts) != 1 || len(a.state.Events) != 2 || checkpointRequests(a.state) != 2 || len(a.state.Sensors.PendingBehavior) != 1 {
		t.Fatal("security evidence did not immediately commit every pending source")
	}
	if a.pendingState != nil {
		t.Fatal("successful security commit left a stale pending owner")
	}
}

func TestWebCheckpointFailureStopsAndReplaysDurablePair(t *testing.T) {
	a, root, name, now := checkpointWebAgent(t)
	durablePath, oldCursor := a.path, a.state.Sensors.Logs["/var/log/checkpoint.log"]
	appendCheckpointLog(t, name, checkpointAccess(now, "/health", 200))
	a.readWebLogsAt(context.Background(), root, now.Add(time.Second))
	if a.pendingState == nil {
		t.Fatal("missing ordinary pending state")
	}
	revision := a.assetRevision
	a.path = filepath.Join(t.TempDir(), "missing", "state.json")
	appendCheckpointLog(t, name, checkpointAccess(now, "/.env", 404))
	a.readWebLogsAt(context.Background(), root, now.Add(2*time.Second))
	if a.status.StorageOK || a.pendingState != nil || a.pendingCursor != "" || a.state.Sensors.Logs["/var/log/checkpoint.log"] != oldCursor || len(a.state.Alerts) != 0 || a.assetRevision != revision {
		t.Fatal("failed commit published cursor, retained unsafe pending state, or hid the failure")
	}
	a.path = durablePath
	if err := a.FlushCursor(now.Add(time.Minute), true); !errors.Is(err, ErrStorageUnavailable) {
		t.Fatal("flush bypassed failed evidence")
	}
	a.readWebLogsAt(context.Background(), root, now.Add(3*time.Second))
	if a.state.Sensors.Logs["/var/log/checkpoint.log"] != oldCursor {
		t.Fatal("another Web poll skipped failed evidence")
	}
	b, err := New(a.config, filepath.Dir(durablePath), false)
	if err != nil {
		t.Fatal(err)
	}
	b.inventory = a.inventory
	b.readWebLogsAt(context.Background(), root, now.Add(4*time.Second))
	if len(b.state.Alerts) != 1 || checkpointRequests(b.state) != 2 {
		t.Fatal("restart failed to replay the durable cursor/count pair exactly once")
	}
}

func TestWebCheckpointPreservesAdministrativeChanges(t *testing.T) {
	for _, operation := range []string{"review", "suppression", "manual_block"} {
		t.Run(operation, func(t *testing.T) {
			a, root, name, now := checkpointWebAgent(t)
			runner := &transactionRunner{}
			if operation == "manual_block" {
				if err := a.InitNetwork(context.Background(), runner); err != nil {
					t.Fatal(err)
				}
			}
			seedAlerts(t, a, Alert{ID: "operator-case", Kind: "port_scan", Source: "203.0.113.19", Severity: "medium", Time: now})
			appendCheckpointLog(t, name, checkpointAccess(now, "/health", 200))
			a.readWebLogsAt(context.Background(), root, now.Add(time.Second))
			if a.pendingState == nil {
				t.Fatal("missing Web pending precondition")
			}
			var err error
			switch operation {
			case "review":
				_, err = a.BulkReview(context.Background(), BulkReviewRequest{IDs: []string{"operator-case"}, Status: "resolve", Reason: "reviewed by owner"}, a.revision)
			case "suppression":
				_, err = a.Suppress(context.Background(), SuppressionRequest{AlertID: "operator-case", TTL: 86400, MatchSource: true, ApplyExisting: true, Reason: "owner test window"}, a.revision)
			case "manual_block":
				_, err = a.PerformAction(context.Background(), ActionRequest{Kind: "block", Source: "198.51.100.20", Permanent: true, Confirmed: true}, a.revision, runner)
			}
			if err != nil {
				t.Fatal(err)
			}
			if a.pendingState != nil || checkpointRequests(a.state) != 1 {
				t.Fatal("administrative transaction did not merge and clear Web pending")
			}
			// A subsequent ordinary pending checkpoint cannot restore its older
			// view over the administrator's durable decision.
			appendCheckpointLog(t, name, checkpointAccess(now, "/health", 200))
			a.readWebLogsAt(context.Background(), root, now.Add(2*time.Second))
			if err := a.FlushCursor(now.Add(time.Minute), true); err != nil {
				t.Fatal(err)
			}
			b, err := New(a.config, filepath.Dir(a.path), false)
			if err != nil {
				t.Fatal(err)
			}
			for _, current := range []*Agent{a, b} {
				if checkpointRequests(current.state) != 2 {
					t.Fatal("management transaction lost Web counts")
				}
				switch operation {
				case "review":
					if current.state.Reviews["operator-case"].Status != "resolved" {
						t.Fatal("pending flush overwrote owner review")
					}
				case "suppression":
					if len(current.state.Suppressions) != 1 || current.state.Reviews["operator-case"].Status != "suppressed" {
						t.Fatal("pending flush overwrote suppression")
					}
				case "manual_block":
					until, present := current.state.ManualBlocks["198.51.100.20"]
					if !present || !until.IsZero() {
						t.Fatal("pending flush overwrote permanent manual block")
					}
				}
			}
		})
	}
}

func TestWebCheckpointConcurrentSnapshotJournalAndReview(t *testing.T) {
	a, root, name, now := checkpointWebAgent(t)
	seedAlerts(t, a, Alert{ID: "parallel-case", Kind: "port_scan", Source: "203.0.113.19", Severity: "medium", Time: now})
	_, revision := a.ConfigSnapshot()
	var workers sync.WaitGroup
	errors := make(chan error, 3)
	workers.Add(4)
	go func() {
		defer workers.Done()
		for i := 0; i < 30; i++ {
			if err := writeCheckpointLog(name, checkpointAccess(now, "/health", 200)); err != nil {
				errors <- err
				return
			}
			a.readWebLogsAt(context.Background(), root, now.Add(time.Second))
		}
	}()
	go func() {
		defer workers.Done()
		for i := 1; i <= 30; i++ {
			row := journalLine(i, now, "DH-PROBE IN=eth0 SRC=203.0.113.4 DST=192.0.2.2 PROTO=TCP SPT=12345 DPT=80", map[string]string{"_TRANSPORT": "kernel"})
			if err := a.Process(context.Background(), row, now.Add(time.Second)); err != nil {
				errors <- err
				return
			}
		}
	}()
	go func() {
		defer workers.Done()
		for i := 0; i < 30; i++ {
			_ = a.Snapshot()
		}
	}()
	go func() {
		defer workers.Done()
		_, err := a.BulkReview(context.Background(), BulkReviewRequest{IDs: []string{"parallel-case"}, Status: "resolve", Reason: "owner decision"}, revision)
		if err != nil {
			errors <- err
		}
	}()
	workers.Wait()
	close(errors)
	for err := range errors {
		t.Fatal(err)
	}
	if err := a.FlushCursor(now.Add(time.Minute), true); err != nil {
		t.Fatal(err)
	}
	if a.state.Reviews["parallel-case"].Status != "resolved" || checkpointRequests(a.state) != 30 || a.Cursor() != "cursor-30" {
		t.Fatal("concurrent sensor work lost owner decision, Web count or journal cursor")
	}
}

func TestWebRotationAndOversizeBypassOrdinaryCheckpoint(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux inode identity and rotation; run in native suite")
	}
	a, root, name, now := checkpointWebAgent(t)
	appendCheckpointLog(t, name, checkpointAccess(now, "/health", 200))
	a.readWebLogsAt(context.Background(), root, now.Add(time.Second))
	writes := a.persistence.writes.Load()
	if err := os.Rename(name, name+".1"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, []byte(checkpointAccess(now, "/health", 200)), 0600); err != nil {
		t.Fatal(err)
	}
	a.readWebLogsAt(context.Background(), root, now.Add(2*time.Second))
	if a.persistence.writes.Load() != writes+1 || checkpointRequests(a.state) != 2 || a.pendingState != nil {
		t.Fatal("rotation did not durably join predecessor and successor")
	}
	appendCheckpointLog(t, name, strings.Repeat("x", 20000)+"\n")
	a.readWebLogsAt(context.Background(), root, now.Add(3*time.Second))
	if a.persistence.writes.Load() != writes+2 || a.state.Sensors.Oversize != 1 {
		t.Fatal("new evidence-loss indicator was deferred")
	}
}

func TestNativeWebAuditHealthLossBypassesOrdinaryCheckpoint(t *testing.T) {
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		t.Skip("root-owned Linux audit status fixture; run in native root suite")
	}
	a, root, _, now := checkpointWebAgent(t)
	boot := strings.Repeat("a", 32)
	for name, data := range map[string][]byte{"proc/sys/kernel/random/boot_id": []byte(boot), "run/donghuang-sensors.json": nil} {
		file := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(file), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	lost := uint64(0)
	health := AuditHealth{State: "active", Updated: now, BootID: boot, Lost: &lost, Rules: 4}
	saveHealth := func() {
		b, err := json.Marshal(health)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "run", "donghuang-sensors.json"), b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	saveHealth()
	a.readWebLogsAt(context.Background(), root, now.Add(time.Second))
	writes := a.persistence.writes.Load()
	health.Updated = now.Add(2 * time.Second)
	saveHealth()
	a.readWebLogsAt(context.Background(), root, now.Add(2*time.Second))
	if a.persistence.writes.Load() != writes || a.pendingState == nil || !a.pendingState.Sensors.AuditHealth.Updated.Equal(health.Updated) {
		t.Fatal("root timestamp was discarded or forced a full immediate write")
	}
	lost = 5
	saveHealth()
	a.readWebLogsAt(context.Background(), root, now.Add(3*time.Second))
	if a.persistence.writes.Load() != writes+1 || a.state.Sensors.AuditLoss != 5 || a.pendingState != nil {
		t.Fatal("new kernel loss count did not immediately cross durability boundary")
	}
}

func TestNativeWebAuditTimestampsDoNotInvalidateConsole(t *testing.T) {
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		t.Skip("root-owned Linux audit status fixture; run in native root suite")
	}
	for _, pressure := range []bool{false, true} {
		t.Run(fmt.Sprint("pressure=", pressure), func(t *testing.T) {
			a, root, _, now := checkpointWebAgent(t)
			boot := strings.Repeat("b", 32)
			for _, dir := range []string{"proc/sys/kernel/random", "run"} {
				if err := os.MkdirAll(filepath.Join(root, filepath.FromSlash(dir)), 0700); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(filepath.Join(root, "proc", "sys", "kernel", "random", "boot_id"), []byte(boot), 0600); err != nil {
				t.Fatal(err)
			}
			lost := uint64(0)
			health := AuditHealth{State: "active", Updated: now, BootID: boot, Lost: &lost, Rules: 4}
			poll := func(at time.Time) {
				health.Updated = at
				b, err := json.Marshal(health)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(root, "run", "donghuang-sensors.json"), b, 0600); err != nil {
					t.Fatal(err)
				}
				a.readWebLogsAt(context.Background(), root, at)
			}
			poll(now)
			seconds := 10
			if pressure {
				a.budget.Update(workload.Sample{At: time.Now(), Known: true, HostKnown: true, HostTotal: 2 << 30, HostAvailable: 100 << 20, MemoryLimit: 256 << 20, Headroom: 100 << 20, CPUs: 2})
				seconds = 30
			}
			writes, revision := a.persistence.writes.Load(), a.assetRevision
			for i := 1; i <= 20; i++ {
				poll(now.Add(time.Duration(i*5) * time.Second))
				if a.assetRevision != revision {
					t.Fatal("a root timestamp alone invalidated the console")
				}
				if got := a.persistence.writes.Load() - writes; got != uint64(i*5/seconds) {
					t.Fatalf("unbounded or missing timestamp checkpoints: got %d", got)
				}
			}
			if err := a.FlushCursor(now.Add(101*time.Second), true); err != nil {
				t.Fatal(err)
			}
			if !a.state.Sensors.AuditHealth.Updated.Equal(now.Add(100 * time.Second)) {
				t.Fatal("latest root health timestamp was discarded")
			}
		})
	}
}

func BenchmarkIdleWebPollRetainedEvidence(b *testing.B) {
	a, root, _, now := checkpointWebAgent(b)
	for i := 0; i < maxHostEvents; i++ {
		a.state.Events = append(a.state.Events, Event{ID: fmt.Sprint(i), Sequence: uint64(i + 1), Kind: "audit_exec", Time: now})
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		a.readWebLogsAt(context.Background(), root, now)
	}
}

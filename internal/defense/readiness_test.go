package defense

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"donghuang/web"
)

func TestJournalFailureRemainsVisibleAfterLaterSuccessfulWrite(t *testing.T) {
	for _, kind := range []string{"write", "short_write", "sync"} {
		t.Run(kind, func(t *testing.T) {
			var fail atomic.Bool
			var failures atomic.Int32
			j, err := newJournal(filepath.Join(t.TempDir(), "events.jsonl"), func() { failures.Add(1) }, func(j *journal) {
				write, syncFile := j.write, j.syncFile
				j.write = func(b []byte) (int, error) {
					if fail.Load() {
						if kind == "write" {
							return 0, errors.New("injected private path /secret/data")
						}
						if kind == "short_write" {
							return write(b[:len(b)-1])
						}
					}
					return write(b)
				}
				j.syncFile = func() error {
					if fail.Load() && kind == "sync" {
						return io.ErrClosedPipe
					}
					return syncFile()
				}
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(j.close)
			if j.status()["ready"] != true {
				t.Fatal("fresh journal not ready")
			}
			fail.Store(true)
			if err := j.append([]byte("failure\n"), true); err == nil {
				t.Fatal("persistence failure was acknowledged as successful")
			}
			want := "write_failed"
			if kind == "sync" {
				want = "sync_failed"
			}
			if got := j.status(); got["ready"] != false || got["reason"] != want || failures.Load() == 0 {
				t.Fatalf("failure not published: %v", got)
			}
			fail.Store(false)
			if err := j.append([]byte("later-success\n"), true); err != nil {
				t.Fatal(err)
			}
			if j.status()["ready"] != false {
				t.Fatal("later success hid previously lost/partial evidence")
			}
		})
	}
}

func TestJournalStartupRequiresSync(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	j, err := newJournal(path, nil, func(j *journal) {
		j.syncFile = func() error { return io.ErrClosedPipe }
	})
	if err == nil || j != nil {
		t.Fatal("initial sync failure accepted")
	}
	if err := os.Remove(path); err != nil {
		t.Fatalf("failed startup left file open: %v", err)
	}
}

func TestJournalPeriodicSyncReportsAsyncFailure(t *testing.T) {
	var fail atomic.Bool
	j, err := newJournal(filepath.Join(t.TempDir(), "audit.jsonl"), nil, func(j *journal) {
		syncFile := j.syncFile
		j.syncFile = func() error {
			if fail.Load() {
				return io.ErrClosedPipe
			}
			return syncFile()
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(j.close)
	fail.Store(true)
	if err := j.append([]byte("ordinary-event\n"), false); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(4 * time.Second)
	for j.status()["ready"] == true && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := j.status(); got["reason"] != "sync_failed" {
		t.Fatalf("ordinary event sync failure was invisible: %v", got)
	}
}

func TestJournalQueueSaturationIsVisibleAndCloseDrains(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	j, err := newJournal(filepath.Join(t.TempDir(), "audit.jsonl"), nil, func(j *journal) {
		write := j.write
		j.write = func(b []byte) (int, error) {
			once.Do(func() { close(entered); <-release })
			return write(b)
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(j.close)
	defer close(release)
	if err := j.append([]byte("event\n"), false); err != nil {
		t.Fatal(err)
	}
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("writer did not start")
	}
	for i := 0; i < cap(j.queue); i++ {
		if err := j.append([]byte("event\n"), false); err != nil {
			t.Fatal(err)
		}
	}
	if err := j.append([]byte("dropped\n"), false); !errors.Is(err, errJournalFull) {
		t.Fatalf("expected bounded queue rejection, got %v", err)
	}
	if got := j.status(); got["ready"] != false || got["reason"] != "queue_full" {
		t.Fatalf("dropped audit entry not reflected in health: %v", got)
	}
}

func TestJournalStalledSyncDoesNotBlockHealthProbe(t *testing.T) {
	var block atomic.Bool
	var once sync.Once
	entered, release := make(chan struct{}), make(chan struct{})
	j, err := newJournal(filepath.Join(t.TempDir(), "audit.jsonl"), nil, func(j *journal) {
		syncFile := j.syncFile
		j.syncFile = func() error {
			if block.Load() {
				once.Do(func() { close(entered); <-release })
			}
			return syncFile()
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(j.close)
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	defer unblock()
	block.Store(true)
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("periodic sync did not start")
	}
	deadline := time.Now().Add(persistenceStallTimeout + time.Second)
	for j.status()["ready"] == true && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := j.status(); got["state"] != "stalled" || got["ready"] != false {
		t.Fatalf("stalled disk reported ready: %v", got)
	}
	unblock()
	if err := j.append([]byte("after-slow-sync\n"), true); err != nil {
		t.Fatal(err)
	}
	if j.status()["ready"] != true {
		t.Fatal("slow but successful disk did not recover")
	}
}

func TestReadinessDoesNotWaitForScenarioDiskLock(t *testing.T) {
	e, err := NewEngine(DefaultConfig(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(e.Close)
	e.scenarioMu.Lock()
	defer e.scenarioMu.Unlock()
	e.scenarioSaving.Store(time.Now().Add(-2 * persistenceStallTimeout).UnixNano())
	done := make(chan map[string]any, 1)
	go func() { done <- e.ReadinessSnapshot() }()
	select {
	case got := <-done:
		if got["ready"] != false || got["checks"].(map[string]bool)["scenarios"] {
			t.Fatalf("stalled scenario persistence reported ready: %v", got)
		}
	case <-time.After(time.Second):
		t.Fatal("readiness waited for a potentially stuck scenario writer")
	}
}

func TestJournalRotationAndCloseHealth(t *testing.T) {
	for _, blocked := range []bool{false, true} {
		t.Run(map[bool]string{false: "normal", true: "blocked"}[blocked], func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "audit.jsonl")
			j, err := newJournal(path, nil, func(j *journal) { j.limit = 2 })
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(j.close)
			if err := j.append([]byte("a\n"), true); err != nil {
				t.Fatal(err)
			}
			if blocked {
				if err := os.Mkdir(path+".previous", 0700); err != nil {
					t.Fatal(err)
				}
			}
			err = j.append([]byte("b\n"), true)
			if blocked {
				if err == nil || j.status()["reason"] != "rotation_failed" {
					t.Fatalf("rotation failure not reported: %v %v", err, j.status())
				}
			} else {
				if err != nil || j.status()["ready"] != true {
					t.Fatalf("normal rotation failed: %v %v", err, j.status())
				}
				previous, err := os.ReadFile(path + ".previous")
				if err != nil || string(previous) != "a\n" {
					t.Fatalf("previous evidence lost: %q %v", previous, err)
				}
			}
			j.close()
			if j.status()["ready"] != false || j.status()["state"] != "closed" {
				t.Fatal("closed journal reported ready")
			}
			if err := j.append([]byte("after-close\n"), true); !errors.Is(err, errJournalClosed) {
				t.Fatalf("closed journal accepted append: %v", err)
			}
		})
	}
}

func probeReadiness(t *testing.T, e *Engine, wantStatus int, check string) {
	t.Helper()
	h := Admin(e, "private-admin-token", "", "127.0.0.1:7777", "127.0.0.1:7778", web.Assets)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:7777/api/ready", nil))
	var body struct {
		Ready  bool            `json:"ready"`
		Checks map[string]bool `json:"checks"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if w.Code != wantStatus || body.Ready != (wantStatus == 200) {
		t.Fatalf("unexpected readiness: %d %s", w.Code, w.Body.String())
	}
	if check != "" && body.Checks[check] {
		t.Fatalf("failed %s check still true: %s", check, w.Body.String())
	}
	for _, private := range []string{e.auditPath, e.tracePath, e.scenarioPath, "private-admin-token", "upstream", "events"} {
		if private != "" && strings.Contains(w.Body.String(), private) {
			t.Fatalf("unauthenticated readiness exposed %q", private)
		}
	}
}

func TestReadinessTracksPersistenceAndShutdown(t *testing.T) {
	for _, kind := range []string{"audit", "trace", "scenarios", "shutdown"} {
		t.Run(kind, func(t *testing.T) {
			e, err := NewEngine(DefaultConfig(), t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(e.Close)
			initial, err := os.ReadFile(e.scenarioPath)
			if err != nil || string(initial) != "[]" {
				t.Fatalf("fresh scenario store not persisted: %q %v", initial, err)
			}
			probeReadiness(t, e, 200, "")
			check := kind
			switch kind {
			case "audit", "trace":
				j := e.auditJournal
				if kind == "trace" {
					j = e.traceJournal
				}
				// A real descriptor failure exercises the production writer and probe together.
				if err := j.file.Close(); err != nil {
					t.Fatal(err)
				}
				if err := j.append([]byte("unwritten\n"), true); err == nil {
					t.Fatal("closed disk file accepted evidence")
				}
			case "scenarios":
				if err := os.Mkdir(e.scenarioPath+".tmp", 0700); err != nil {
					t.Fatal(err)
				}
				if err := e.UpdateAt(e.Config(), "", 1); err == nil {
					t.Fatal("scenario write failure accepted")
				}
			case "shutdown":
				e.BeginShutdown()
				check = "running"
			}
			probeReadiness(t, e, 503, check)
			e.Close()
			probeReadiness(t, e, 503, "running")
		})
	}
}

func TestReadinessRejectsUnwritableInitialScenarioStore(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "scenarios.json.tmp"), 0700); err != nil {
		t.Fatal(err)
	}
	e, err := NewEngine(DefaultConfig(), dir)
	if err == nil {
		e.Close()
		t.Fatal("engine started without proving scenario persistence")
	}
	for _, name := range []string{"events.jsonl", "trace.jsonl"} {
		if err := os.Remove(filepath.Join(dir, name)); err != nil {
			t.Fatalf("startup failure did not close %s: %v", name, err)
		}
	}
}

func TestReadinessConcurrentScenarioFailure(t *testing.T) {
	e, err := NewEngine(DefaultConfig(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(e.Close)
	if err := os.Mkdir(e.scenarioPath+".tmp", 0700); err != nil {
		t.Fatal(err)
	}
	var readers sync.WaitGroup
	for i := 0; i < 8; i++ {
		readers.Go(func() {
			for n := 0; n < 40; n++ {
				e.ReadinessSnapshot()
				e.MetricsSnapshot()
			}
		})
	}
	if err := e.UpdateAt(e.Config(), "", 1); err == nil {
		t.Fatal("scenario fault did not occur")
	}
	readers.Wait()
	probeReadiness(t, e, 503, "scenarios")
}

func TestConfigStorageFailuresHaveHonestHTTPStatus(t *testing.T) {
	for _, partial := range []bool{false, true} {
		t.Run(map[bool]string{false: "config_unchanged", true: "config_applied"}[partial], func(t *testing.T) {
			dir := t.TempDir()
			e, err := NewEngine(DefaultConfig(), filepath.Join(dir, "data"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(e.Close)
			path := filepath.Join(dir, "config.json")
			if !partial {
				if err := os.Mkdir(path+".tmp", 0700); err != nil {
					t.Fatal(err)
				}
			} else if err := os.Mkdir(e.scenarioPath+".tmp", 0700); err != nil {
				t.Fatal(err)
			}
			config := e.Config()
			config.SiteName = "changed-site"
			body, err := json.Marshal(config)
			if err != nil {
				t.Fatal(err)
			}
			r := httptest.NewRequest(http.MethodPut, "http://127.0.0.1:7777/api/config", bytes.NewReader(body))
			r.Header.Set("Authorization", "Bearer test-admin-token")
			r.Header.Set("If-Match", "1")
			w := httptest.NewRecorder()
			Admin(e, "test-admin-token", path, "127.0.0.1:7777", "127.0.0.1:7778", web.Assets).ServeHTTP(w, r)
			if w.Code != 503 || strings.Contains(w.Body.String(), dir) {
				t.Fatalf("incorrect or leaky storage error: %d %s", w.Code, w.Body.String())
			}
			if (e.Config().SiteName == config.SiteName) != partial {
				t.Fatalf("config application status is wrong: %s", w.Body.String())
			}
			want := "当前配置未更改"
			if partial {
				want = "配置已生效"
			}
			if !strings.Contains(w.Body.String(), want) {
				t.Fatalf("response does not explain applied state: %s", w.Body.String())
			}
		})
	}
}

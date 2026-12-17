package hostagent

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestReviewQueueConcurrentAutonomyStatus(t *testing.T) {
	a, _, c := hostAllInTestAgent(t)
	c.Enabled = false
	if err := a.writeAutonomyControl(c); err != nil {
		t.Fatal(err)
	}
	start := make(chan struct{})
	var group sync.WaitGroup
	problems := make(chan error, 3)
	now := time.Now().UTC()
	group.Add(1)
	go func() {
		defer group.Done()
		<-start
		for i := 0; i < 120; i++ {
			a.readGeneration.Add(1)
			a.autonomyTick(now.Add(time.Duration(i) * time.Second))
		}
	}()
	for _, route := range []string{"autonomy", "autonomy/tasks"} {
		group.Add(1)
		go func(route string) {
			defer group.Done()
			<-start
			for i := 0; i < 120; i++ {
				w := httptest.NewRecorder()
				a.serveAutonomy(w, httptest.NewRequest("GET", "/api/v1/"+route, nil), route)
				if w.Code != 200 || !json.Valid(w.Body.Bytes()) {
					problems <- fmt.Errorf("%s: %d", route, w.Code)
					return
				}
			}
		}(route)
	}
	close(start)
	group.Wait()
	close(problems)
	for err := range problems {
		t.Fatal(err)
	}
	t.Log("120 scheduler ticks concurrent with 240 real status and task GET handlers")
}

func TestReviewQueueReadOnlyFilesystemAndRecovery(t *testing.T) {
	if os.Getenv("GITHUB_ACTIONS") != "true" || os.Getenv("DONGHUANG_PRIVATE_MOUNT_PROOF") != "1" {
		t.Skip("disposable isolated runner")
	}
	a, _, c := hostAllInTestAgent(t)
	mount := t.TempDir()
	a.path = filepath.Join(mount, "host-state.json")
	if err := a.writeAutonomyControl(c); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	a.reconcileAutonomyTasksLocked(now)
	p := a.autonomyFile("state")
	old, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	command := func(args ...string) {
		t.Helper()
		out, err := exec.Command("sudo", append([]string{"-n"}, args...)...).CombinedOutput()
		if err != nil {
			t.Fatalf("%s: %s: %v", args[0], out, err)
		}
	}
	command("mount", "--bind", mount, mount)
	mounted := true
	t.Cleanup(func() {
		if mounted {
			command("umount", mount)
		}
	})
	command("mount", "-o", "remount,bind,ro", mount)
	a.state.Alerts = append(a.state.Alerts, Alert{ID: "new-synthetic-alert", Severity: "critical", Kind: "fixture", Summary: "audit the scheduler only"})
	a.readGeneration.Add(1)
	for i := 1; i <= 3; i++ {
		a.reconcileAutonomyTasksLocked(now.Add(time.Duration(i) * time.Second))
		got, err := os.ReadFile(p)
		if err != nil || !bytes.Equal(got, old) || a.autonomyTaskInputs != nil || a.persistence.autonomyFailures.Load() != uint64(i) {
			t.Fatal("failed save changed history, lost retries, or was not counted", err)
		}
		w := httptest.NewRecorder()
		a.serveAutonomy(w, httptest.NewRequest("GET", "/api/v1/autonomy", nil), "autonomy")
		var status map[string]any
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &status) != nil || !strings.Contains(fmt.Sprint(status["error"]), "read-only file system") {
			t.Fatal("real filesystem failure not visible in operator status")
		}
	}
	command("umount", mount)
	mounted = false
	a.reconcileAutonomyTasksLocked(now.Add(4 * time.Second))
	got, err := os.ReadFile(p)
	if err != nil || a.autonomyError != "" || !bytes.Contains(got, []byte("new-synthetic-alert")) || a.autonomyTaskInputs == nil {
		t.Fatal("did not recover on next tick", err)
	}
	t.Log("three real EROFS rejections preserved the file and appeared in status; first writable retry persisted the alert")
}

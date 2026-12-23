package hostagent

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// The input is captured by scripts/audit_kernel_smoke.py from the local kernel.
func TestNativeKernelMarkerThroughSensorAPI(t *testing.T) {
	root := os.Getenv("DONGHUANG_KERNEL_SMOKE")
	if root == "" {
		t.Skip("run via isolated VM audit acceptance")
	}
	cfg := DefaultConfig()
	cfg.Sensors.LearningSeconds = 0
	a, err := New(cfg, t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	if err = a.InitSensors(root); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	a.readWebLogsAt(context.Background(), root, now)
	watched := filepath.Join(root, "sites/a")
	marker := os.Getenv("DONGHUANG_KERNEL_MARKER")
	if marker == "" {
		marker = "dh-comment-only.py"
	}
	if filepath.Base(marker) != marker || marker == "." || marker == ".." {
		t.Fatal("invalid isolated marker name")
	}
	sibling := filepath.Join(root, "sites/b")
	data, err := os.ReadFile(filepath.Join(root, "records"))
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range bytes.Split(data, []byte{'\n'}) {
		if len(row) > 0 {
			if err = a.Process(context.Background(), row, now); err != nil {
				t.Fatal(err)
			}
		}
	}
	found := false
	for _, ev := range a.state.Events {
		if ev.Kind == "web_script_write" && ev.Sensor == "auditd" && ev.AuditID != "" && ev.Path == filepath.Join(watched, marker) {
			found = true
		}
	}
	if !found {
		t.Fatal("marker missing from product audit event store")
	}
	sites := []webSurface{{AssetID: "shared", Root: watched}, {AssetID: "shared", Root: sibling}}
	a.webSurfaces.Store(&sites)
	if a.auditReceivedAt.IsZero() {
		t.Fatal("the records just read do not count as received")
	}
	rr := httptest.NewRecorder()
	a.serveV1(rr, httptest.NewRequest("GET", "/api/v1/sensors", nil), nil)
	var resp struct {
		Sites []webSurface `json:"web_surfaces"`
	}
	if rr.Code != 200 || json.Unmarshal(rr.Body.Bytes(), &resp) != nil || len(resp.Sites) != 2 || resp.Sites[0].AuditState != "kernel_verified" || resp.Sites[1].AuditState != "unverified" {
		t.Fatal("sensor API failed per-site coverage comparison")
	}
}

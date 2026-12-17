package hostagent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"donghuang/internal/inventory"
)

func TestPublishedCoverageMatchesLiveSensorsAndPosture(t *testing.T) {
	agent, _, _, now := checkpointWebAgent(t)
	agent.config.Sensors.ServiceLogs = true
	agent.inventory.Assets = []inventory.Asset{{ID: "web", Protocol: "tcp", Port: 8080, BindScope: "all_interfaces", ObservedType: "nginx"}}
	agent.exposure = &exposureState{views: map[string]listenerView{"http": {Port: 8080, BindScope: "all_interfaces"}}, baselineAt: now}
	agent.fim = fimStatus{State: "active", Watched: 16}
	agent.kernel = kernelStatus{State: "active", CPUs: 4, Events: 6789}
	agent.sensorSources = []SensorSourceStatus{{Path: "/var/log/db.log", Service: "mysql", State: "active"}, {Path: "/var/log/web.log", AssetIDs: []string{"web"}, State: "active"}}
	agent.serviceScan = serviceScanStats{At: now, Files: 19, Matched: 1}
	sites := coverageOf([]webSurface{{AssetID: "web", Config: "site.conf", AccessLogs: []string{"/var/log/web.log"}}, {AssetID: "web", Config: "private.conf", Names: []string{"internal.example"}, LogState: "disabled"}}, agent.sensorSources)
	agent.webSurfaces.Store(&sites)
	gap := []string{"one configuration was unreadable"}
	agent.webSurfaceGaps.Store(&gap)
	publishTestReadModels(t, agent)
	summary := agent.Summary()
	if summary["kernel_events"] != agent.kernel || summary["file_integrity"].(fimStatus).Watched != 16 {
		t.Fatalf("live sensor counts disappeared from summary: kernel=%+v file=%+v", summary["kernel_events"], summary["file_integrity"])
	}
	if summary["exposure"].(map[string]any)["listeners"] != 1 || summary["service_logs"].(map[string]any)["state"] != "active" {
		t.Fatalf("missing listener or service coverage: %v %v", summary["exposure"], summary["service_logs"])
	}
	projection, _, err := agent.capturePlainReadProjection(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	before := projection.webCoverageLocked()
	if len(before.Findings) != 2 || !strings.Contains(before.Detail, "2 个站点") || projection.serviceScan.Files != 19 {
		t.Fatalf("expected one disabled site and one parse gap: %+v", before)
	}
	agent.webSurfaces.Store(&[]webSurface{})
	agent.webSurfaceGaps.Store(nil)
	agent.setKernelState("unavailable", "permission denied", 0, 4)
	agent.setFIMState("unavailable", "fixture", 0, nil, nil)
	if len(projection.webCoverageLocked().Findings) != 2 || projection.kernel.State != "active" || projection.fim.Watched != 16 {
		t.Fatal("a new collection retroactively changed the previous read generation")
	}
	encoded, err := json.Marshal(agent.Summary())
	if err != nil || !strings.Contains(string(encoded), "permission denied") {
		t.Fatal("sensor failure did not reach later snapshot", err)
	}
}

func TestMixedWebCoverageDoesNotHideDisabledSitesBehindUnmappedListener(t *testing.T) {
	agent := &Agent{}
	agent.inventory.Assets = []inventory.Asset{{ID: "api", Port: 8081, Protocol: "tcp", ObservedType: "nodejs", BindScope: "all_interfaces"}}
	agent.webSurfaces.Store(&[]webSurface{{AssetID: "web", Config: "control.conf", Names: []string{"control.example"}, LogState: "disabled"}})
	agent.webSurfaceGaps.Store(&[]string{"configuration scan incomplete"})
	check := agent.webCoverageLocked()
	if len(check.Findings) != 3 {
		t.Fatalf("incomplete findings: %+v", check)
	}
	agent.inventory.Assets = nil
	agent.webSurfaces.Store(&[]webSurface{})
	check = agent.webCoverageLocked()
	if check.State == "pass" || len(check.Findings) == 0 {
		t.Fatal("empty scan masked coverage failure")
	}
}

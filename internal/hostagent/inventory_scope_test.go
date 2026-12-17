package hostagent

import (
	"context"
	"donghuang/internal/inventory"
	"testing"
)

type previewOnlyServiceController struct{}

func (previewOnlyServiceController) Available() bool { return true }
func (previewOnlyServiceController) Can(string) bool { return true }
func (previewOnlyServiceController) Request(context.Context, string, string) error {
	panic("preview must not execute")
}
func (previewOnlyServiceController) Submit(context.Context, map[string]any) error {
	panic("preview must not submit")
}

func TestAssetDetailStopPreviewRequiresKnownScopeAndInstalledHelper(t *testing.T) {
	a := retestAgent(t)
	for _, mode := range []string{"known", "missing_helper", "legacy", "foreign", "protected", "replay"} {
		a.status.Replay = false
		a.services = previewOnlyServiceController{}
		p := inventory.Process{PID: 10, Unit: "nginx.service", ExecutionScope: &inventory.ExecutionScope{ID: "host", Kind: "host", EvidenceID: "scope"}}
		switch mode {
		case "missing_helper":
			a.services = nil
		case "legacy":
			p.ExecutionScope = nil
		case "foreign":
			p.ExecutionScope = &inventory.ExecutionScope{ID: "foreign", Kind: "foreign", EvidenceID: "f"}
		case "protected":
			p.Unit = "sshd.service"
		case "replay":
			a.status.Replay = true
		}
		a.inventory.Assets = []inventory.Asset{{ID: "one", Protocol: "tcp", Port: 8080, Processes: []inventory.Process{p}}}
		detail, ok := a.assetDetail("one")
		if !ok || detail["stop_preview_available"] != (mode == "known") {
			t.Fatal(mode, detail)
		}
	}
}

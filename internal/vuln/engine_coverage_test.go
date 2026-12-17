package vuln

import (
	"context"
	"strings"
	"testing"
	"time"

	"donghuang/internal/intelligence"
	"donghuang/internal/inventory"
)

func TestScanDoesNotCountLocalSocketsAsUnknownNetworkTargets(t *testing.T) {
	s := inventory.Snapshot{
		Status:      "ready",
		CollectedAt: time.Now().UTC(),
		OS:          map[string]string{"ID": "unknown"},
		Assets: []inventory.Asset{
			{ID: "unix", Protocol: "unix", Reachability: "local_only", ObservedType: "unknown"},
			{ID: "tcp", Protocol: "tcp", Reachability: "unverified", ObservedType: "unknown"},
		},
	}
	e := New(t.TempDir())
	defer e.Close()
	out := e.Scan(context.Background(), s, Empty(), Options{Enabled: true, Online: false, IntervalMinutes: 60}, intelligence.Provider{}, false, nil, func(string) {})
	if len(out.Warnings) == 0 || !strings.Contains(out.Warnings[0], "1 个监听资产尚无可确定的软件版本") {
		t.Fatalf("warnings = %#v", out.Warnings)
	}
}

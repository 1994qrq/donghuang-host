package vuln

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"donghuang/internal/inventory"
)

func sharedGroupFixture(count int) ([]Finding, inventory.Snapshot) {
	raw := make([]Finding, 0, count)
	snapshot := inventory.Snapshot{}
	for i := 0; i < count; i++ {
		source := fmt.Sprintf("source-%d", i/2%64)
		component := fmt.Sprintf("%s-bin-%d", source, i%2)
		f := Finding{ID: fmt.Sprintf("finding-%d", i), Vulnerability: fmt.Sprintf("CVE-2099-%05d", i/2), Component: component, SourcePackage: source, Ecosystem: "debian", Installed: "1.0-1", Fixed: "1.0-2", Status: "affected", Severity: "high", Path: "debian", ReasonCode: "distro_unfixed", FirstSeen: time.Unix(1000, 0).UTC(), LastSeen: time.Unix(2000, 0).UTC()}
		f.AssetIDs = []string{"service"}
		f.EvidenceIDs = []string{fmt.Sprintf("evidence-%d", i)}
		f.References = []Reference{{URL: "https://security.example/advisory", SHA256: "original-proof", Excerpt: "Versions before 1.0-2 are affected."}}
		raw = append(raw, f)
		if i < 128 {
			snapshot.Packages = append(snapshot.Packages, inventory.Package{Name: component, Version: "1.0-1", Source: source})
		}
	}
	snapshot.Assets = []inventory.Asset{{ID: "service", Protocol: "tcp", BindScope: "all_interfaces", Packages: snapshot.Packages}}
	return raw, snapshot
}

func groupJSONDigest(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return fmt.Sprintf("%x", sha256.Sum256(b))
}

func TestGroupAllocationPreservesOutputAndInputs(t *testing.T) {
	raw, snapshot := sharedGroupFixture(160)
	before := groupJSONDigest(raw)
	grouped := GroupFindings(raw, snapshot)
	if groupJSONDigest(raw) != before {
		t.Fatal("grouping mutated raw findings")
	}
	// Captured on the original algorithm before changing allocation strategy.
	const golden = "18fad433140eb5c364da32d5eb0a1a09c181b588250b2376b30857cbadc732a6"
	if got := groupJSONDigest(grouped); got != golden {
		t.Fatalf("grouping changed: got %s, want %s", got, golden)
	}
}

func BenchmarkGroupPresentationAllocation(b *testing.B) {
	raw, snapshot := sharedGroupFixture(6000)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if got := GroupFindings(raw, snapshot); len(got) != 3000 {
			b.Fatalf("groups=%d", len(got))
		}
	}
}

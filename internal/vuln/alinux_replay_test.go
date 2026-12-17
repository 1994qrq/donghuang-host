package vuln

import (
	"context"
	"donghuang/internal/inventory"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// Explicit offline replay of a development snapshot; this is not a new native
// collection, deployment, or evidence of the product's live network path.
func TestAlinuxDevelopmentSnapshotConvergenceReplay(t *testing.T) {
	dir, invFile, priorFile := os.Getenv("DONGHUANG_TEST_ALINUX_BUNDLE"), os.Getenv("DONGHUANG_TEST_ALINUX_INVENTORY"), os.Getenv("DONGHUANG_TEST_ALINUX_PREVIOUS")
	if dir == "" || invFile == "" || priorFile == "" {
		t.Skip("offline development snapshot replay not configured")
	}
	var s inventory.Snapshot
	var previous Snapshot
	load := func(path string, out any) {
		t.Helper()
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err = json.Unmarshal(b, out); err != nil {
			t.Fatal(err)
		}
	}
	load(invFile, &s)
	load(priorFile, &previous)
	if len(s.Packages) == 0 || len(previous.Findings) == 0 {
		t.Fatal("empty replay corpus")
	}
	src := Source{}
	byHash := map[string]Source{}
	for _, source := range previous.Sources {
		byHash[source.SHA256] = source
		if source.ID == "alinux:updates" {
			src = source
		}
	}
	if src.State != "ready" {
		t.Fatal("previous advisory source was not verified")
	}
	rowsFile, err := os.Open(filepath.Join(dir, "updateinfo.xml"))
	if err != nil {
		t.Fatal(err)
	}
	defer rowsFile.Close()
	wanted := map[string]bool{}
	for _, p := range s.Packages {
		wanted[p.Name] = true
	}
	rows, _, err := ParseAlinuxUpdateInfo(context.Background(), rowsFile, wanted)
	if err != nil {
		t.Fatal(err)
	}
	origins := map[string]AlinuxOrigin{}
	for _, repo := range []string{"os", "updates"} {
		index := "repomd.xml"
		if repo == "os" {
			index = "baseos-repomd.xml"
		}
		raw, err := os.ReadFile(filepath.Join(dir, index))
		if err != nil {
			t.Fatal(err)
		}
		entry, err := parseAlinuxRepoEntry(raw, "primary")
		if err != nil {
			t.Fatal(err)
		}
		if byHash[entry.Checksum.Value].State != "ready" {
			t.Fatal("primary corpus differs from previous source receipt", repo)
		}
		values, err := validateAlinuxPrimary(context.Background(), filepath.Join(dir, repo+"-primary.xml.gz"), entry, s.Packages)
		if err != nil {
			t.Fatal(err)
		}
		for key, value := range values {
			old := origins[key]
			value.Ambiguous = value.Ambiguous || old.Ambiguous || old.PackageSHA256 != "" && old.PackageSHA256 != value.PackageSHA256
			value.SourceHashes = appendUnique(old.SourceHashes, entry.Checksum.Value)
			value.Repositories = appendUnique(old.Repositories, repo)
			origins[key] = value
		}
	}
	f, c, err := Alinux(context.Background(), rows, src, s, origins)
	if err != nil {
		t.Fatal(err)
	}
	out := Snapshot{Findings: f, Coverage: c, Sources: previous.Sources, InventoryTime: s.CollectedAt}
	finish(&out, previous, s)
	current := map[string]Finding{}
	absorbed := map[string]bool{}
	for _, f := range out.Findings {
		current[f.ID] = f
	}
	for _, c := range out.Coverage {
		for _, id := range c.AbsorbedIDs {
			if c.AbsorbedDigest == "" {
				t.Fatal("absorption missing audit digest")
			}
			absorbed[id] = true
		}
	}
	risk := 0
	for _, old := range previous.Findings {
		now, present := current[old.ID]
		if !present && !absorbed[old.ID] {
			t.Fatal("prior record neither retained nor audited", old.ID, old.Status, old.ReasonCode)
		}
		if historicalRisk(old) {
			risk++
			if absorbed[old.ID] || !present || !NeedsAction(now) {
				t.Fatal("prior risk hidden", old.ID, now)
			}
		}
	}
	if len(absorbed) == 0 {
		t.Fatal("development candidates did not converge")
	}
	t.Logf("OFFLINE REPLAY prior=%d retained=%d absorbed=%d prior_risks_still_actionable=%d", len(previous.Findings), len(out.Findings), len(absorbed), risk)
}

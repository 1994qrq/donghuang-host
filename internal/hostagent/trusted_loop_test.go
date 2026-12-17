package hostagent

import (
	"context"
	"donghuang/internal/intelligence"
	"donghuang/internal/inventory"
	"donghuang/internal/vuln"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestTrustedRetestCannotRebindChangedAsset(t *testing.T) {
	a := retestAgent(t)
	a.inventory.Assets[0].Processes[0].Executable = "/opt/replacement/node"
	r, err := a.RequestRetest("dep", a.revision)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Baseline) != 1 || !r.Baseline[0].ScopeUnknown {
		t.Fatal("lost original evidence binding", r.Baseline)
	}
	rescan(t, a, "ready", vuln.Finding{ID: "dep", Component: "minimist", Installed: "1.2.8", Status: "not_affected", Path: "osv"})
	if got := a.retestForLocked("dep"); got.Outcome == "fixed" {
		t.Fatal("replacement certified original runtime", got)
	}
}

func TestTrustedRetestPreservesUnresolvedHistoryAndEnforcesCapacity(t *testing.T) {
	a := retestAgent(t)
	a.retests = nil
	for i := 0; i < 4*maxRetests; i++ {
		a.retests = append(a.retests, Retest{FindingID: fmt.Sprint(i), Outcome: "pending", Requested: time.Now().Add(-30 * 24 * time.Hour)})
	}
	a.retests[0].Outcome = "unsure"
	a.retests[0].ReasonCode = "legacy_unverified"
	a.retests[0].Original = &RetestOriginal{Outcome: "fixed"}
	if err := a.persistRetestsLocked(); err != nil {
		t.Fatal(err)
	}
	if len(a.retests) != 4*maxRetests {
		t.Fatal("unresolved history pruned", len(a.retests))
	}
	before, _ := os.ReadFile(a.retestFile())
	if _, err := a.RequestRetest("dep", a.revision); err == nil {
		t.Fatal("capacity silently evicted unresolved retest")
	}
	after, _ := os.ReadFile(a.retestFile())
	if string(before) != string(after) {
		t.Fatal("failed request changed history")
	}
}

func TestTrustedRetestProofBoundAndOversizeIsolated(t *testing.T) {
	a := retestAgent(t)
	if _, err := a.RequestRetest("dep", a.revision); err != nil {
		t.Fatal(err)
	}
	if _, err := a.RequestRetest("pkg", a.revision); err != nil {
		t.Fatal(err)
	}
	rescan(t, a, "ready",
		vuln.Finding{ID: "dep", Component: "minimist", Installed: "1.2.8", Status: "not_affected", Path: "osv", References: []vuln.Reference{{Excerpt: strings.Repeat("x", maxRetestRecordBytes+1)}}},
		vuln.Finding{ID: "pkg", Component: "openssl", Installed: "3.0.2", Status: "not_affected", Path: "osv"})
	if got := a.retestForLocked("dep"); got.Outcome != "unsure" || got.ReasonCode != "proof_budget" {
		t.Fatal(got)
	}
	good := a.retestForLocked("pkg")
	if good.Outcome != "fixed" || len(good.Proofs) != 1 {
		t.Fatal(good)
	}
	proof := good.Proofs[0]
	if proof.FindingID != "pkg" || proof.Vulnerability != good.Vulnerability || proof.CollectionID == "" || proof.Conclusion != "not_affected" || proof.ID == proof.CollectionID {
		t.Fatal("proof not bound to original question", proof)
	}
}

func TestTrustedRetestFinishedResultsReleaseCapacityWithoutLosingLegacy(t *testing.T) {
	a := retestAgent(t)
	for i := 0; i < 200; i++ {
		a.retests = append(a.retests, Retest{FindingID: fmt.Sprint(i), Outcome: "still", Requested: time.Now().Add(-30 * 24 * time.Hour), Finished: time.Now().Add(-30 * 24 * time.Hour)})
	}
	if _, err := a.RequestRetest("dep", a.revision); err != nil {
		t.Fatal("old terminal results permanently exhausted capacity", err)
	}
	if len(a.retests) != 1 {
		t.Fatal("old terminal results retained", len(a.retests))
	}
	before, _ := os.ReadFile(a.retestFile())
	a.retests = append(a.retests, Retest{ReasonCode: "history_unavailable"})
	if err := a.persistRetestsLocked(); err == nil {
		t.Fatal("overwrote unverified history")
	}
	after, _ := os.ReadFile(a.retestFile())
	if string(before) != string(after) {
		t.Fatal("original bytes changed")
	}
}

// Real matching pipeline, original distributor-shaped fixture; never substitutes
// a manually injected fixed result for the scanner's decision.
func TestTrustedRetestCollectorLossAndRealVersionFix(t *testing.T) {
	for _, kind := range []string{"missing", "fixed", "disk_only", "runtime_stale", "member_missing"} {
		t.Run(kind, func(t *testing.T) {
			a := retestAgent(t)
			inv := inventory.Snapshot{Status: "ready", CollectedAt: time.Now().UTC(), OS: map[string]string{"ID": "debian", "VERSION_ID": "12"}, Packages: []inventory.Package{{Name: "libfoo", Version: "1.0-1", Source: "foo (1.0-1)", Architecture: "amd64"}}}
			inv.CollectionStatus = map[string]string{"runtime_maps": "complete", "scope_identity": "complete"}
			inv.PackageDBIdentity = "fixture-package-generation"
			inv.ProcessSweep = &inventory.ProcessSweep{Version: 1, State: "complete", StartedAt: inv.CollectedAt.Add(-time.Second), EndedAt: inv.CollectedAt, EvidenceID: "fixture-sweep"}
			if kind == "member_missing" {
				inv.Packages = append(inv.Packages, inventory.Package{Name: "libfoo-extra", Version: "1.0-1", Source: "foo (1.0-1)", Architecture: "amd64"})
			}
			if kind == "runtime_stale" || kind == "fixed" {
				inv.Assets = []inventory.Asset{{ID: "old-socket", Protocol: "tcp", Port: 1234, Packages: []inventory.Package{inv.Packages[0]}, Processes: []inventory.Process{{PID: 10, Executable: "/opt/foo/server", Unit: "foo.service", StartTicks: "100", RuntimeState: "current"}}}}
				inv.Assets[0].Processes[0].ExecutionScope = &inventory.ExecutionScope{ID: "fixture-host", Kind: "host", EvidenceID: "fixture-scope"}
				inv.Assets[0].Processes[0].HostExecutable = true
				inv.ProcessInstances = []string{inventory.RuntimeProcessKey(inv.Assets[0].Processes[0])}
			}
			feed := `{"foo":{"CVE-2099-1234":{"description":"local regression fixture","releases":{"bookworm":{"status":"resolved","fixed_version":"2.0-1","urgency":"high"}}}}}`
			if _, err := a.vulnEngine.Import(context.Background(), "distro", strings.NewReader(feed), inv); err != nil {
				t.Fatal(err)
			}
			options := vuln.DefaultOptions()
			options.Online = false
			options.RecentAI = false
			scan := func(previous vuln.Snapshot) vuln.Snapshot {
				return a.vulnEngine.Scan(context.Background(), inv, previous, options, intelligence.Provider{}, false, &intelligence.Budget{}, func(string) {})
			}
			before := scan(vuln.Empty())
			a.mu.Lock()
			a.inventory = inv
			a.vulnState = before
			a.mu.Unlock()
			publishTestReadModels(t, a)
			a.mu.Lock()
			group := a.groupedVulnerabilitiesLocked().At(0)
			revision := a.revision
			a.mu.Unlock()
			if group.Status != "affected" {
				t.Fatal("positive baseline", group)
			}
			request, err := a.RequestRetest(group.ID, revision)
			if err != nil {
				t.Fatal(err)
			}
			inv.CollectedAt = time.Now().UTC()
			if kind == "missing" {
				inv.Status = "partial"
				inv.Packages = nil
			} else {
				inv.Packages[0].Version, inv.Packages[0].Source = "2.0-1", "foo (2.0-1)"
				if kind == "member_missing" {
					inv.Packages = inv.Packages[:1]
				}
				if kind == "runtime_stale" {
					inv.Assets[0].Packages = []inventory.Package{inv.Packages[0]}
					inv.Assets[0].Processes[0].RuntimeState = "stale"
				}
				if kind == "fixed" {
					inv.Assets[0].Packages = []inventory.Package{inv.Packages[0]}
					inv.Assets[0].Processes[0].PID = 11
					inv.Assets[0].Processes[0].StartTicks = "200"
					inv.ProcessInstances = []string{inventory.RuntimeProcessKey(inv.Assets[0].Processes[0])}
				}
			}
			after := scan(before)
			a.mu.Lock()
			a.inventory = inv
			a.vulnState = after
			a.mu.Unlock()
			a.resolveRetests(after)
			a.mu.Lock()
			got := a.retestForLocked(request.FindingID)
			a.mu.Unlock()
			expected := map[string]string{"missing": "unsure", "fixed": "fixed", "disk_only": "unsure", "runtime_stale": "restart", "member_missing": "unsure"}[kind]
			if got == nil || got.Outcome != expected {
				t.Fatalf("expected %s got %+v; scan=%+v", expected, got, after)
			}
			if kind == "fixed" && (len(got.Proofs) == 0 || len(got.Sources) == 0 || after.State != "partial") {
				t.Fatal("independent proof must pass despite unrelated offline warnings", got, after.State)
			}
			if kind == "member_missing" && len(got.Members) != 2 {
				t.Fatal("group member lost", got)
			}
		})
	}
}

func TestTrustedRetestDiskOnlyProofMigrationPreservesOriginalBytes(t *testing.T) {
	a := retestAgent(t)
	old := Retest{FindingID: "disk-only-v1", Component: "example", Outcome: "fixed", Detail: "old disk proof", Requested: time.Now().UTC(), Finished: time.Now().UTC(), ProofVersion: 1, Proofs: []vuln.Coverage{{Path: "debian", State: "checked", Conclusion: "not_affected", Version: "2.0"}}}
	b, err := json.Marshal([]Retest{old})
	if err != nil {
		t.Fatal(err)
	}
	if err = writeConfigBytes(a.retestFile(), b); err != nil {
		t.Fatal(err)
	}
	a.loadRetests()
	got := a.retestForLocked(old.FindingID)
	if got == nil || got.Outcome != "unsure" || got.ReasonCode != "legacy_disk_only_proof" || got.Original == nil || got.Original.Outcome != "fixed" || len(got.Proofs) != 1 {
		t.Fatal(got)
	}
	backup, err := os.ReadFile(a.retestFile() + ".before-proof-v2-" + sensorID(string(b)))
	if err != nil || string(backup) != string(b) {
		t.Fatal("lost immutable original", err)
	}
	before, _ := os.ReadFile(a.retestFile())
	a.loadRetests()
	after, _ := os.ReadFile(a.retestFile())
	if string(before) != string(after) {
		t.Fatal("migration repeated")
	}
}

func TestTrustedRetestWaitsForEvidenceAfterRequest(t *testing.T) {
	a := retestAgent(t)
	r, err := a.RequestRetest("dep", a.revision)
	if err != nil {
		t.Fatal(err)
	}
	scan := vuln.Snapshot{State: "ready", InventoryTime: r.Requested.Add(-time.Second), Completed: r.Requested.Add(time.Second)}
	a.resolveRetests(scan)
	if got := a.retestForLocked("dep"); got.Outcome != "pending" || !got.Finished.IsZero() {
		t.Fatal(got)
	}
}

func TestTrustedRetestLegacyPreservedAndMigrationIdempotent(t *testing.T) {
	a := retestAgent(t)
	old := Retest{FindingID: "legacy", Component: "foo", Outcome: "fixed", Detail: "旧版本判定", Requested: time.Now().UTC().Add(-time.Hour), Finished: time.Now().UTC()}
	b, _ := json.Marshal([]Retest{old})
	if err := writeConfigBytes(a.retestFile(), b); err != nil {
		t.Fatal(err)
	}
	a.loadRetests()
	got := a.retestForLocked("legacy")
	if got == nil || got.Outcome != "unsure" || got.Original == nil || got.Original.Detail != old.Detail || got.Original.Outcome != "fixed" {
		t.Fatal(got)
	}
	backup, err := os.ReadFile(a.retestFile() + ".before-proof-v1-" + sensorID(string(b)))
	if err != nil || string(backup) != string(b) {
		t.Fatal("original bytes not preserved", err)
	}
	saved, _ := os.ReadFile(a.retestFile())
	a.loadRetests()
	again, _ := os.ReadFile(a.retestFile())
	if string(saved) != string(again) {
		t.Fatal("migration repeated")
	}
}

func TestTrustedRetestStorageFailureCannotPublishFixed(t *testing.T) {
	a := retestAgent(t)
	if _, err := a.RequestRetest("dep", a.revision); err != nil {
		t.Fatal(err)
	}
	blocked := filepath.Join(t.TempDir(), "blocked")
	if err := os.WriteFile(blocked, []byte("not a directory"), 0600); err != nil {
		t.Fatal(err)
	}
	a.path = filepath.Join(blocked, "state.json")
	rescan(t, a, "ready", vuln.Finding{ID: "dep", Component: "minimist", Installed: "1.2.8", Status: "not_affected", Path: "osv"})
	if got := a.retestForLocked("dep"); got.Outcome != "failed" || got.ReasonCode != "storage_failed" {
		t.Fatal(got)
	}
}

func TestTrustedAssessmentOmissionNeverClearsPrevious(t *testing.T) {
	for _, inspect := range []bool{false, true} {
		t.Run(itoa(map[bool]int{false: 0, true: 1}[inspect]), func(t *testing.T) {
			c, model, _ := exploreSetup(t, `{"investigate":[{"tool":"listeners"}]}`, `{"done":true,"findings":[{"id":"old","title":"旧风险","severity":"high","seen":"观察","why":"需核验","based_on":[1]}]}`)
			c.call("POST", "/api/v1/assessment", "")
			c.assessed()
			model.mu.Lock()
			model.script = []string{`{"done":true,"summary":"未重报旧问题"}`}
			if inspect {
				model.script = append([]string{`{"investigate":[{"tool":"listeners"}]}`}, model.script...)
			}
			model.mu.Unlock()
			c.call("POST", "/api/v1/assessment", "")
			view := c.assessed()
			last := view["last"].(map[string]any)
			if len(last["findings"].([]any)) != 1 || postureOf(c.a, "ai_assessment").State == "pass" {
				t.Fatal(view)
			}
			if inspect {
				f := last["findings"].([]any)[0].(map[string]any)
				if f["not_reviewed"] != true || f["lifecycle"] != "unreviewed" {
					t.Fatal(f)
				}
			}
		})
	}
}

func TestTrustedAssessmentCitationDoesNotGrantValidation(t *testing.T) {
	c, _, _ := exploreSetup(t, `{"investigate":[{"tool":"listeners"}]}`, `{"done":true,"findings":[{"id":"claim","title":"已验证远程命令执行","severity":"high","seen":"仅看监听","why":"模型的说法","based_on":[1],"evidence_level":"validated"}]}`)
	c.call("POST", "/api/v1/assessment", "")
	view := c.assessed()
	last := view["last"].(map[string]any)
	f := last["findings"].([]any)[0].(map[string]any)
	if f["evidence_level"] != "inferred" || f["severity"] != "high" {
		t.Fatal(f)
	}
	check := f["checks"].([]any)[0].(map[string]any)
	if check["run_id"] != last["id"] || check["evidence_id"] == "" || check["observed_at"] == "" {
		t.Fatal(check)
	}
	coverage := last["coverage"].([]any)[0].(map[string]any)
	if coverage["state"] != "inventoried" {
		t.Fatal("listing a target is not in-depth inspection", coverage)
	}
}

func TestTrustedAssessmentInterruptedMarkerAndCorruptionVisible(t *testing.T) {
	a := retestAgent(t)
	for _, corrupt := range []bool{false, true} {
		body := []byte(`{"active":{"id":"interrupted","state":"running","started":"2026-11-14T00:00:00Z","findings":[],"log":[]},"last":{"id":"previous","state":"done","findings":[],"log":[]}}`)
		if corrupt {
			body = []byte("broken")
		}
		if err := writeConfigBytes(a.assessFile(), body); err != nil {
			t.Fatal(err)
		}
		a.loadAssessment()
		if a.assess.Attempt == nil || a.assess.Attempt.Error == "" || a.aiAssessmentLocked().State == "pass" {
			t.Fatal(a.assess)
		}
		if !corrupt && (a.assess.Last == nil || a.assess.Last.ID != "previous") {
			t.Fatal("lost last scan", a.assess)
		}
	}
}

func TestTrustedOwnerReviewBindsCurrentEvidenceAndReopens(t *testing.T) {
	c, _, _ := exploreSetup(t, `{"investigate":[{"tool":"listeners"}]}`, `{"done":true,"findings":[{"id":"risk","title":"需核验线索","severity":"high","seen":"观察","why":"需核查","based_on":[1]}]}`)
	c.call("POST", "/api/v1/assessment", "")
	c.assessed()
	f := postureOf(c.a, "ai_assessment").Findings[0]
	reason := "我已核对变更后的配置并完成正常业务请求验证"
	if err := c.a.reviewPosture(f.Key, reason, true, c.a.revision, "intentional", ""); err == nil {
		t.Fatal("AI intentional review accepted without evidence binding")
	}
	if err := c.a.reviewPosture(f.Key, reason, true, c.a.revision, "resolved", "wrong"); err == nil {
		t.Fatal("stale evidence accepted")
	}
	if err := c.a.reviewPosture(f.Key, reason, true, c.a.revision, "resolved", f.ReviewDigest); err != nil {
		t.Fatal(err)
	}
	got := postureOf(c.a, "ai_assessment").Findings[0]
	if got.Accepted == nil || got.ReviewDecision != "resolved" || got.EvidenceLevel != "inferred" || got.Lifecycle != "resolved" {
		t.Fatal("owner decision became system proof or was lost", got)
	}
	c.a.assessMu.Lock()
	c.a.assess.Last.Findings[0].Checks[0].ResultHash = "new-observation"
	c.a.publishAssessmentLocked()
	c.a.assessMu.Unlock()
	got = postureOf(c.a, "ai_assessment").Findings[0]
	if got.Accepted != nil || !strings.Contains(strings.Join(got.Items, " "), "恢复提醒") {
		t.Fatal("new evidence silently suppressed", got)
	}
	if err := c.a.reviewPosture(got.Key, reason, true, c.a.revision, "false_positive", got.ReviewDigest); err != nil {
		t.Fatal(err)
	}
	if err := c.a.AcceptPosture(got.Key, "", false, c.a.revision); err != nil {
		t.Fatal(err)
	}
	if got = postureOf(c.a, "ai_assessment").Findings[0]; got.Accepted != nil {
		t.Fatal("reopen failed", got)
	}
	if err := c.a.reviewPosture(got.Key, reason, true, c.a.revision, "intentional", got.ReviewDigest); err != nil {
		t.Fatal(err)
	}
	c.a.assessMu.Lock()
	c.a.assess.Last.Findings[0].Checks[0].ResultHash = "another-observation"
	c.a.publishAssessmentLocked()
	c.a.assessMu.Unlock()
	if got = postureOf(c.a, "ai_assessment").Findings[0]; got.Accepted != nil {
		t.Fatal("intentional review concealed new evidence", got)
	}
}

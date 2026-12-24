package vuln

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"donghuang/internal/intelligence"
	"donghuang/internal/inventory"
)

// debianHost is a host with one service (web) and one package nothing uses.
type debianHost struct {
	t        *testing.T
	engine   *Engine
	previous Snapshot
	web      string // installed version
	stale    bool   // the service still maps the version before
	pid      int
}

const debianFeed = `{
"web":{
"CVE-2099-0001":{"description":"fixed in 1.1","releases":{"bookworm":{"status":"resolved","fixed_version":"1.1","urgency":"high"}}},
"CVE-2099-0002":{"description":"fixed long ago","releases":{"bookworm":{"status":"resolved","fixed_version":"0.9","urgency":"high"}}},
"CVE-2099-0003":{"description":"no fix yet","releases":{"bookworm":{"status":"open","urgency":"medium"}}}},
"tool":{
"CVE-2099-0004":{"description":"no fix yet","releases":{"bookworm":{"status":"open","urgency":"medium"}}},
"CVE-2099-0005":{"description":"fixed long ago","releases":{"bookworm":{"status":"resolved","fixed_version":"1.0","urgency":"low"}}},
"CVE-2099-0006":{"description":"minor","releases":{"bookworm":{"status":"open","urgency":"unimportant"}}}}}`

func newDebianHost(t *testing.T) *debianHost {
	e := New(t.TempDir())
	t.Cleanup(e.Close)
	h := &debianHost{t: t, engine: e, previous: Empty(), web: "1.0", pid: 100}
	if _, err := e.Import(context.Background(), "distro", strings.NewReader(debianFeed), h.inventory()); err != nil {
		t.Fatal(err)
	}
	return h
}

func (h *debianHost) inventory() inventory.Snapshot {
	now := time.Now().UTC()
	web := inventory.Package{Name: "web", Version: h.web, Architecture: "amd64", Source: "web"}
	tool := inventory.Package{Name: "tool", Version: "2.0", Architecture: "amd64", Source: "tool"}
	p := inventory.Process{PID: h.pid, StartTicks: strconv.Itoa(h.pid * 7), Executable: "/usr/sbin/web", Unit: "web.service", RuntimeState: "current",
		ExecutionScope: &inventory.ExecutionScope{ID: "host-scope", Kind: "host", EvidenceID: "scope"}}
	use := inventory.RuntimeUse{ScopeKind: "host", Package: "web", Architecture: "amd64", State: "current", ProcessCount: 1, EvidenceID: "use"}
	if h.stale {
		p.RuntimeState, use.State, use.Users = "stale", "stale", []string{"web.service"}
	}
	use.Processes = []string{inventory.RuntimeProcessKey(p)}
	complete := map[string]string{}
	for _, scope := range []string{"packages", "owners", "processes", "listeners", "os", "runtime_maps", "scope_identity"} {
		complete[scope] = "complete"
	}
	return inventory.Snapshot{Status: "ready", CollectedAt: now, OS: map[string]string{"ID": "debian", "VERSION_ID": "12"}, CollectionStatus: complete, PackageDBIdentity: "db-" + h.web,
		Packages: []inventory.Package{web, tool}, RuntimeUses: []inventory.RuntimeUse{use}, ProcessInstances: use.Processes,
		ProcessSweep: &inventory.ProcessSweep{Version: 1, State: "complete", StartedAt: now.Add(-time.Second), EndedAt: now, Enumerated: 1, Inspected: 1, HostProcesses: 1, EvidenceID: "sweep"},
		Assets:       []inventory.Asset{{ID: "web-listener", Protocol: "tcp", Port: 80, BindScope: "all_interfaces", EvidenceIDs: []string{"listener"}, Packages: []inventory.Package{web}, Processes: []inventory.Process{p}}}}
}

func (h *debianHost) scan() Snapshot {
	h.t.Helper()
	return h.scanWith(h.inventory())
}

func (h *debianHost) scanWith(s inventory.Snapshot) Snapshot {
	h.t.Helper()
	o := DefaultOptions()
	o.Online = false
	out := h.engine.Scan(context.Background(), s, h.previous, o, intelligence.Provider{}, false, &intelligence.Budget{}, func(string) {})
	if out.State == "error" || out.State == "interrupted" {
		h.t.Fatal(out.State, out.Detail)
	}
	h.previous = out
	return out
}

func findingFor(s Snapshot, id string) *Finding {
	for i := range s.Findings {
		if s.Findings[i].Vulnerability == id {
			return &s.Findings[i]
		}
	}
	return nil
}

func lineFor(t *testing.T, s Snapshot, id string) *SettledPackage {
	t.Helper()
	items, complete := s.Settled.Find(id)
	if !complete || len(items) > 1 {
		t.Fatal(id, items, complete)
	}
	if len(items) == 0 {
		return nil
	}
	return &items[0]
}

func TestOnlyOpenProblemsKeepTheirOwnRecord(t *testing.T) {
	h := newDebianHost(t)
	out := h.scan()
	if len(out.Findings) != 3 {
		t.Fatalf("%+v", out.Findings)
	}
	if f := findingFor(out, "CVE-2099-0001"); f == nil || f.Status != "affected" || WorkClass(*f) != WorkRepair || !NeedsAction(*f) || f.Command == "" {
		t.Fatalf("%+v", f)
	}
	// No fix exists for either; only the one a service uses is worth limiting.
	if f := findingFor(out, "CVE-2099-0003"); f == nil || WorkClass(*f) != WorkAwaiting || !NeedsAction(*f) {
		t.Fatalf("%+v", f)
	}
	if f := findingFor(out, "CVE-2099-0004"); f == nil || WorkClass(*f) != WorkAwaiting || NeedsAction(*f) {
		t.Fatalf("%+v", f)
	}
	for id, kind := range map[string]string{"CVE-2099-0002": SettledFixed, "CVE-2099-0005": SettledFixed, "CVE-2099-0006": SettledUnimportant} {
		if line := lineFor(t, out, id); line == nil || line.Kind != kind || line.Runtime != RuntimeVerified {
			t.Fatal(id, line)
		}
	}
	if line := lineFor(t, out, "CVE-2099-0001"); line != nil {
		t.Fatal("an open problem was reported as settled", line)
	}
	if again := h.scan(); len(again.Findings) != 3 {
		t.Fatalf("a second scan changed the result: %+v", again.Findings)
	}
}

func TestRepairStaysOpenUntilTheOldCopyIsGone(t *testing.T) {
	h := newDebianHost(t)
	h.scan()

	h.web, h.stale = "1.1", true
	out := h.scan()
	f := findingFor(out, "CVE-2099-0001")
	if f == nil || !f.RuntimeStale || f.ReasonCode != "runtime_stale" || WorkClass(*f) != WorkRepair || !NeedsAction(*f) || !f.RepairedAt.IsZero() {
		t.Fatalf("an upgrade without a restart closed the problem: %+v", f)
	}
	if line := lineFor(t, out, "CVE-2099-0002"); line == nil || line.Runtime != RuntimeStale || !slices.Equal(line.Restart, []string{"web.service"}) {
		t.Fatalf("the line does not say what to restart: %+v", line)
	}
	if out.Settled.Summary().Stale != 1 || !slices.ContainsFunc(out.Warnings, func(w string) bool { return strings.Contains(w, "旧文件") }) {
		t.Fatal(out.Settled.Summary(), out.Warnings)
	}

	h.stale, h.pid = false, 200
	out = h.scan()
	if f = findingFor(out, "CVE-2099-0001"); f == nil || f.Status != "not_affected" || f.RepairedAt.IsZero() || WorkClass(*f) != WorkSettled {
		t.Fatalf("the repair is not shown: %+v", f)
	}
	repaired := f.RepairedAt
	if f = findingFor(h.scan(), "CVE-2099-0001"); f == nil || !f.RepairedAt.Equal(repaired) {
		t.Fatalf("the repair date moved: %+v", f)
	}

	for i := range h.previous.Findings {
		if f := &h.previous.Findings[i]; f.Vulnerability == "CVE-2099-0001" {
			f.RepairedAt = f.RepairedAt.Add(-settledHistory - time.Hour)
		}
	}
	out = h.scan()
	if f = findingFor(out, "CVE-2099-0001"); f != nil {
		t.Fatalf("an old repair did not join its package line: %+v", f)
	}
	if line := lineFor(t, out, "CVE-2099-0001"); line == nil || line.Runtime != RuntimeVerified {
		t.Fatal(line)
	}
}

func TestAProblemThatReturnsLosesItsRepairDate(t *testing.T) {
	h := newDebianHost(t)
	h.scan()
	h.web, h.pid = "1.1", 200
	if f := findingFor(h.scan(), "CVE-2099-0001"); f == nil || f.RepairedAt.IsZero() {
		t.Fatalf("%+v", f)
	}
	h.web, h.pid = "1.0", 300
	if f := findingFor(h.scan(), "CVE-2099-0001"); f == nil || f.Status != "affected" || !f.RepairedAt.IsZero() {
		t.Fatalf("%+v", f)
	}
}

func TestFailedFeedKeepsLinesButNotTheirRuntimeProof(t *testing.T) {
	h := newDebianHost(t)
	h.scan()
	h.engine.Dir = t.TempDir()
	h.engine.Fetcher.Dir = h.engine.Dir
	out := h.scan()
	line := lineFor(t, out, "CVE-2099-0002")
	if out.Settled == nil || !out.Settled.Retained || line == nil || line.Runtime != RuntimeUnverified {
		t.Fatalf("%+v %+v", out.Settled, line)
	}
	if f := findingFor(out, "CVE-2099-0001"); f == nil || f.Status != "unknown" || !NeedsAction(*f) {
		t.Fatalf("a failed feed emptied the work list: %+v", f)
	}
}

func TestRemovedPackageLeavesAReceiptThenNothing(t *testing.T) {
	h := newDebianHost(t)
	h.scan()
	without := func() inventory.Snapshot {
		s := h.inventory()
		s.Packages = s.Packages[:1]
		return s
	}
	incomplete := without()
	incomplete.CollectionStatus["packages"] = "partial"
	out := h.scanWith(incomplete)
	if f := findingFor(out, "CVE-2099-0004"); f == nil || f.Status == "removed" {
		t.Fatalf("a partial package list proved a removal: %+v", f)
	}
	out = h.scanWith(without())
	f := findingFor(out, "CVE-2099-0004")
	if f == nil || f.Status != "removed" || f.ReasonCode != "package_removed" || f.LastRemoval == nil || WorkClass(*f) != WorkSettled || f.RepairedAt.After(time.Time{}) {
		t.Fatalf("%+v", f)
	}
	first := f.LastRemoval.CollectedAt
	if f = findingFor(h.scanWith(without()), "CVE-2099-0004"); f == nil || !f.LastRemoval.CollectedAt.Equal(first) {
		t.Fatalf("the removal date moved: %+v", f)
	}
	for i := range h.previous.Findings {
		if r := h.previous.Findings[i].LastRemoval; r != nil {
			r.CollectedAt = r.CollectedAt.Add(-removalHistory - time.Hour)
		}
	}
	kept := h.previous
	if f = findingFor(h.scanWith(without()), "CVE-2099-0004"); f != nil {
		t.Fatalf("an old receipt stayed: %+v", f)
	}
	h.previous = kept
	if f = findingFor(h.scan(), "CVE-2099-0004"); f == nil || f.Status != "affected" {
		t.Fatalf("a reinstalled package was not checked again: %+v", f)
	}
}

func noticeHost(web string, stale bool) inventory.Snapshot {
	h := debianHost{web: web, stale: stale, pid: 100}
	s := h.inventory()
	s.Assets[0].ObservedType = "nginx"
	s.Packages[0].Source, s.Assets[0].Packages[0].Source = "nginx", "nginx"
	return s
}

func noticeMatch(s inventory.Snapshot, previous []Finding, release debRelease) *DistroMatch {
	m := newDistroMatch("debian", Source{SHA256: "feed", Retrieved: time.Now(), State: "imported"}, s, previous)
	if err := m.debian(s.Packages[0], "CVE-2099-0001", "", release); err != nil {
		panic(err)
	}
	return m
}

func TestNewNoticeAnsweredByThePackageLineIsDropped(t *testing.T) {
	fixed := debRelease{Status: "resolved", Fixed: "1.1"}
	notice := func(s inventory.Snapshot) Advisory {
		c := recentComponents(s)[0]
		return Advisory{ID: "CVE-2099-0001", Component: c.Name, Ecosystem: c.Ecosystem, AssetIDs: c.Assets, Versions: c.Facts}
	}
	earlier := func(ad Advisory) Finding {
		f := recentFinding(ad)
		f.Status, f.ReasonCode = "unknown", "ai_pending"
		return f
	}

	s := noticeHost("1.1", false)
	m, ad := noticeMatch(s, nil, fixed), notice(s)
	if kept := m.unanswered([]Advisory{ad}); len(kept) != 0 || len(m.Findings) != 0 {
		t.Fatal("an installed fix still raised a notice", kept, m.Findings)
	}
	if kept := m.settleNotices([]Finding{earlier(ad), {Path: "osv", Component: "nginx", Vulnerability: ad.ID}}); len(kept) != 1 || kept[0].Path != "osv" {
		t.Fatal(kept)
	}
	other := ad
	other.ID = "CVE-2099-0009"
	if kept := m.unanswered([]Advisory{other}); len(kept) != 1 {
		t.Fatal("a notice the feed does not know was dropped")
	}
	unpackaged := ad
	unpackaged.AssetIDs = append([]string{"/opt/nginx"}, ad.AssetIDs...)
	if kept := m.unanswered([]Advisory{unpackaged}); len(kept) != 1 {
		t.Fatal("a service outside the package manager was answered by a package line")
	}

	s = noticeHost("1.0", false)
	m, ad = noticeMatch(s, nil, fixed), notice(s)
	if kept := m.unanswered([]Advisory{ad}); len(kept) != 1 || len(m.Findings) != 1 {
		t.Fatal("an affected version was answered", kept, m.Findings)
	}
	var none *DistroMatch
	if kept := none.unanswered([]Advisory{ad}); len(kept) != 1 {
		t.Fatal(kept)
	}
}

func TestSuspectedNoticeShowsItsRepair(t *testing.T) {
	s := noticeHost("1.1", false)
	c := recentComponents(s)[0]
	ad := Advisory{ID: "CVE-2099-0001", Component: c.Name, Ecosystem: c.Ecosystem, AssetIDs: c.Assets, EvidenceIDs: c.Evidence, Versions: c.Facts, Installed: c.Version}
	before := recentFinding(ad)
	before.Status, before.ReasonCode = "suspected", "upstream_match"
	first := Snapshot{Findings: []Finding{before}}
	finish(&first, Empty(), s)
	before = first.Findings[0]

	scan := func(previous Finding, stale bool) (Snapshot, []Finding) {
		s := noticeHost("1.1", stale)
		m := noticeMatch(s, []Finding{previous}, debRelease{Status: "resolved", Fixed: "1.1"})
		out := Snapshot{Findings: append([]Finding{}, m.Findings...), Sources: []Source{m.source}}
		for _, ad := range m.unanswered([]Advisory{{ID: ad.ID, Component: ad.Component, Ecosystem: ad.Ecosystem, AssetIDs: ad.AssetIDs, EvidenceIDs: ad.EvidenceIDs, Installed: ad.Installed, Versions: recentComponents(s)[0].Facts}}) {
			attachDistro(&ad, out.Findings, true, m)
			out.Findings = append(out.Findings, recentFinding(ad))
		}
		out.Findings = m.settleNotices(out.Findings)
		out.Settled = m.Settled()
		finish(&out, Snapshot{Findings: m.settleNotices([]Finding{previous})}, s)
		return out, GroupFindings(out.Findings, s, out.Coverage)
	}

	out, groups := scan(before, true)
	if len(groups) != 1 || !NeedsAction(groups[0]) {
		t.Fatalf("an old running copy closed a suspected problem: %+v", groups)
	}
	out, groups = scan(before, false)
	if len(out.Findings) != 2 || len(groups) != 1 || NeedsAction(groups[0]) {
		t.Fatalf("the installed fix left the notice open: %+v", groups)
	}
	var notice Finding
	for _, f := range out.Findings {
		if f.Path == "recent_ai" {
			notice = f
		}
	}
	if notice.ReasonCode != "fixed_on_disk" || notice.RepairedAt.IsZero() || notice.NeedsRevalidation {
		t.Fatalf("%+v", notice)
	}
	notice.RepairedAt = notice.RepairedAt.Add(-settledHistory - time.Hour)
	if out, _ = scan(notice, false); len(out.Findings) != 0 || lineFor(t, out, ad.ID) == nil {
		t.Fatalf("%+v", out.Findings)
	}
}

func TestSettledListAnswersNumbersAndNames(t *testing.T) {
	ids := []string{"CVE-2024-3094", "CVE-2024-10086", "CVE-2025-0022", "TEMP-0000000-1A2B3C"}
	packed := packAdvisories(ids)
	for _, id := range ids {
		if !listsAdvisory(packed, id) {
			t.Fatal(id, packed)
		}
	}
	for _, id := range []string{"CVE-2024-309", "CVE-2024-30940", "CVE-2025-3094", "CVE-2024-0086", "TEMP-0000000-1A2B3D"} {
		if listsAdvisory(packed, id) {
			t.Fatal(id, packed)
		}
	}
	s := &SettledPackages{Items: []SettledPackage{
		{Source: "openssl", Packages: []string{"libssl3", "openssl"}, PackageCount: 2, IDs: packed, Advisories: 4},
		{Source: "curl", Packages: []string{"curl"}, PackageCount: 3, IDsOmitted: true, Advisories: 9},
	}}
	if items, complete := s.Search("cve-2024-3094"); len(items) != 1 || items[0].Source != "openssl" || items[0].IDs != "" || complete {
		t.Fatal("a dropped number list must leave the answer open", items, complete)
	}
	if items, complete := s.Search("LIBSSL"); len(items) != 1 || complete {
		t.Fatal(items, complete)
	}
	var none *SettledPackages
	if items, complete := none.Search("x"); items == nil || len(items) != 0 || !complete || none.Summary() != nil {
		t.Fatal(items, complete)
	}
}

func TestSettledListNeverOutgrowsItsBudget(t *testing.T) {
	s := &SettledPackages{}
	for i := 0; i < 300; i++ {
		item := SettledPackage{Source: fmt.Sprintf("source-%d", i), Kind: SettledFixed, PackageCount: 24, Runtime: RuntimeVerified}
		for j := 0; j < 24; j++ {
			item.Packages = append(item.Packages, fmt.Sprintf("a-rather-long-package-name-%d-%d", i, j))
		}
		numbers := []string{}
		for j := 0; j <= i; j++ {
			numbers = append(numbers, fmt.Sprintf("CVE-2024-%d", 10000+j))
		}
		item.IDs, item.Advisories = packAdvisories(numbers), len(numbers)
		s.Items = append(s.Items, item)
	}
	before, _ := json.Marshal(s)
	advisories := s.Summary().Advisories
	for _, limit := range []int{len(before) - 1, len(before) / 2, len(before) / 4} {
		s.fit(limit)
		data, _ := json.Marshal(s)
		if len(data) > limit+len(s.Items)*20 { // the "ids_omitted" marks themselves
			t.Fatal(len(data), limit)
		}
	}
	if len(s.Items) != 300 || s.Summary().Advisories != advisories || s.Items[299].Packages == nil || !s.Items[299].IDsOmitted {
		t.Fatal("shortening lost a package or its count")
	}
	if _, complete := s.Find("CVE-2024-10299"); complete {
		t.Fatal("a shortened list claimed to be complete")
	}
}

func TestAReplacedLibrarySaysNothingAboutOtherPackages(t *testing.T) {
	h := newDebianHost(t)
	h.scan()
	h.web, h.pid = "1.1", 200
	s := h.inventory()
	s.Assets[0].Processes[0].RuntimeState = "stale"
	s.RuntimeUses = append(s.RuntimeUses, inventory.RuntimeUse{ScopeKind: "host", Package: "tool", Architecture: "amd64", State: "stale", ProcessCount: 1, Processes: s.RuntimeUses[0].Processes, Users: []string{"web.service"}, EvidenceID: "use-tool"})
	out := h.scanWith(s)
	if f := findingFor(out, "CVE-2099-0001"); f == nil || f.Status != "not_affected" || f.RuntimeStale {
		t.Fatalf("a proven repair was held back by another package: %+v", f)
	}
	if line := lineFor(t, out, "CVE-2099-0005"); line == nil || line.Runtime != RuntimeStale || !slices.Equal(line.Restart, []string{"web.service"}) {
		t.Fatalf("the package that is really outdated was not named: %+v", line)
	}
	if line := lineFor(t, out, "CVE-2099-0002"); line == nil || line.Runtime != RuntimeVerified {
		t.Fatalf("%+v", line)
	}

	// Without an owner for the replaced file, everything the service uses is in doubt.
	s.RuntimeUses[1] = inventory.RuntimeUse{ScopeKind: "host", State: "unattributed_stale", ProcessCount: 1, Processes: s.RuntimeUses[0].Processes, EvidenceID: "use-unknown"}
	h.previous = Empty()
	h.web = "1.0"
	h.scan()
	out = h.scanWith(s)
	if f := findingFor(out, "CVE-2099-0001"); f == nil || !f.RuntimeStale || !NeedsAction(*f) {
		t.Fatalf("%+v", f)
	}
	if line := lineFor(t, out, "CVE-2099-0002"); line == nil || line.Runtime != RuntimeUnverified {
		t.Fatalf("%+v", line)
	}
}

func TestVerdictsAddedAfterMatchingJoinTheLines(t *testing.T) {
	h := debianHost{web: "1.1", pid: 100}
	m := newDistroMatch("debian", Source{}, h.inventory(), nil)
	finding := func(id, status, code string) Finding {
		return Finding{ID: id, Vulnerability: id, Component: "web", Installed: "1.1", Architecture: "amd64", Path: "debian", Status: status, ReasonCode: code}
	}
	kept := m.settleFindings([]Finding{
		finding("CVE-2099-0011", "not_affected", ""),
		finding("CVE-2099-0012", "unknown", "runtime_stale"),
		finding("CVE-2099-0013", "unknown", "runtime_unverified"),
		finding("CVE-2099-0014", "unknown", "distro_triage"),
		finding("CVE-2099-0015", "affected", "distro_pending"),
	})
	if len(kept) != 2 || kept[0].ReasonCode != "distro_triage" || kept[1].Status != "affected" || m.Settled().Summary().Fixed != 3 {
		t.Fatalf("%+v %+v", kept, m.Settled().Summary())
	}
}

func TestWorkClassSaysWhatCanBeDone(t *testing.T) {
	service := []string{"listener"}
	for name, c := range map[string]struct {
		f                 Finding
		class             string
		action, assistant bool
	}{
		"installable fix":       {Finding{Status: "affected", Fixed: "2", ReasonCode: "distro_confirmed"}, WorkRepair, true, true},
		"restart":               {Finding{Status: "unknown", RuntimeStale: true, ReasonCode: "runtime_stale", Severity: "high"}, WorkRepair, true, true},
		"suspected":             {Finding{Status: "suspected"}, WorkSuspected, true, true},
		"no fix, unused":        {Finding{Status: "affected", ReasonCode: "distro_pending"}, WorkAwaiting, false, false},
		"no fix, exploited":     {Finding{Status: "affected", ReasonCode: "distro_pending", KEV: true}, WorkAwaiting, true, true},
		"no fix, a service":     {Finding{Status: "affected", ReasonCode: "distro_unfixed", AssetIDs: service, DirectAssetIDs: service}, WorkAwaiting, true, true},
		"no fix, a library":     {Finding{Status: "affected", ReasonCode: "distro_unfixed", AssetIDs: service, IndirectAssetIDs: service, Severity: "medium"}, WorkAwaiting, false, false},
		"no fix, bad library":   {Finding{Status: "affected", ReasonCode: "distro_unfixed", AssetIDs: service, IndirectAssetIDs: service, Severity: "high"}, WorkAwaiting, true, true},
		"no fix, old copy":      {Finding{Status: "affected", ReasonCode: "distro_pending", RuntimeStale: true, DirectAssetIDs: service}, WorkAwaiting, true, true},
		"triage":                {Finding{Status: "unknown", ReasonCode: "distro_triage", Severity: "high"}, WorkUndetermined, false, true},
		"triage, low":           {Finding{Status: "unknown", ReasonCode: "distro_triage", Severity: "low"}, WorkUndetermined, false, false},
		"was open":              {Finding{Status: "unknown", ReasonCode: "evidence_missing", NeedsRevalidation: true, Severity: "high"}, WorkUndetermined, true, true},
		"fix installed":         {Finding{Status: "unknown", ReasonCode: "coverage_incomplete", Severity: "high"}, WorkUndetermined, false, false},
		"fixed on disk":         {Finding{Status: "unknown", ReasonCode: "fixed_on_disk", Severity: "high"}, WorkSettled, false, false},
		"rated unimportant":     {Finding{Status: "unknown", ReasonCode: "distro_unimportant", Severity: "high"}, WorkSettled, false, false},
		"verified repair":       {Finding{Status: "not_affected"}, WorkSettled, false, false},
		"removed":               {Finding{Status: "removed"}, WorkSettled, false, false},
		"unlisted, from a feed": {Finding{Status: "unknown", ReasonCode: "", KEV: true}, WorkUndetermined, true, false},
	} {
		c.f.Path = "debian"
		if got := WorkClass(c.f); got != c.class || NeedsAction(c.f) != c.action || WorthInvestigating(&c.f) != c.assistant {
			t.Errorf("%s: %s action=%v assistant=%v", name, got, NeedsAction(c.f), WorthInvestigating(&c.f))
		}
	}
}

func TestPriorityPutsInstallableFixesFirst(t *testing.T) {
	score := func(f Finding, points int) int { f.Path = "debian"; return workPriority(&f, points) }
	fix := score(Finding{Status: "affected", Fixed: "2"}, 40)
	waiting := score(Finding{Status: "affected", ReasonCode: "distro_pending"}, 40)
	if fix != 40 || waiting >= fix || waiting < 1 {
		t.Fatal(fix, waiting)
	}
	if score(Finding{Status: "affected", ReasonCode: "distro_pending"}, severityScore("unknown")+10) >= score(Finding{Status: "affected", Fixed: "2"}, severityScore("unknown")) {
		t.Fatal("an exposed service without a fix hides an upgrade that is ready")
	}
	if score(Finding{Status: "affected", ReasonCode: "distro_pending", KEV: true}, 40) != 40 {
		t.Fatal("an exploited problem lost its place")
	}
	if score(Finding{Status: "not_affected"}, 40) != 0 {
		t.Fatal("a settled record kept a priority")
	}
}

// A kernel is no service: the fix takes hold at the next boot, and a kernel
// already installed only waits for it.
func TestAKernelUpgradeAsksForAReboot(t *testing.T) {
	kernel := Finding{ID: "a", Vulnerability: "CVE-2026-1", Component: "kernel-core", SourcePackage: "kernel", Path: "alinux", Installed: "0:5.10.134-20.3.al8", Fixed: "0:5.10.134-20.4.al8", Status: "affected", ReasonCode: "distro_affected", Severity: "high"}
	kernel.Packages = []PackageAssessment{{Name: "kernel-core", Installed: kernel.Installed, Fixed: kernel.Fixed, Status: "affected"}, {Name: "perf", Installed: kernel.Installed, Fixed: kernel.Fixed, Status: "affected"}}
	running := kernel
	running.ID, running.Path, running.SubjectKind, running.Command, running.Packages = "b", "alinux_kernel", "running_kernel", "sudo dnf upgrade --security kernel-core.x86_64", nil
	waiting := running
	waiting.PendingKernelVersion = kernel.Fixed
	settled := running
	settled.Status, settled.ReasonCode = "not_affected", "distro_confirmed"
	for name, tc := range map[string]struct {
		finding Finding
		command bool
		says    string
	}{
		"installed package": {kernel, true, "重启主机"},
		"running kernel":    {running, true, "重启主机"},
		"fix installed":     {waiting, false, "整机重启"},
		"not affected":      {settled, false, ""},
	} {
		groups := GroupFindings([]Finding{tc.finding}, inventory.Snapshot{})
		if len(groups) != 1 {
			t.Fatalf("%s: %d groups", name, len(groups))
		}
		if g := groups[0]; (g.Command != "") != tc.command || !strings.Contains(g.NextAction, tc.says) || strings.Contains(g.NextAction, "重启服务") {
			t.Errorf("%s: command %q, next action %q", name, g.Command, g.NextAction)
		}
	}
}

// A command that changes nothing teaches an owner to ignore the list, so only
// a fix that can be installed comes with one.
func TestOnlyAnInstallableFixComesWithACommand(t *testing.T) {
	base := Finding{Vulnerability: "CVE-2026-1", Component: "openssl", SourcePackage: "openssl", Path: "debian", Installed: "3.0.2", Fixed: "3.0.2", Severity: "high", Command: "sudo apt-get install --only-upgrade openssl"}
	for name, tc := range map[string]struct {
		change  func(*Finding)
		command bool
		says    string
	}{
		"upgrade available":        {func(f *Finding) { f.Installed, f.Status, f.ReasonCode = "3.0.1", "affected", "distro_affected" }, true, "升级到发行版修复版本"},
		"installed, not proven":    {func(f *Finding) { f.Status, f.ReasonCode = "unknown", "runtime_unverified" }, false, "无需升级"},
		"installed, old copy runs": {func(f *Finding) { f.Status, f.ReasonCode, f.RuntimeStale = "unknown", "runtime_stale", true }, false, "重启关联服务"},
		"no fix published":         {func(f *Finding) { f.Fixed, f.Status, f.ReasonCode = "", "affected", "distro_pending" }, false, ""},
	} {
		f := base
		f.ID = "one"
		tc.change(&f)
		f.Packages = []PackageAssessment{{Name: "openssl", Installed: f.Installed, Fixed: f.Fixed, Status: f.Status}}
		groups := GroupFindings([]Finding{f}, inventory.Snapshot{})
		if len(groups) != 1 {
			t.Fatalf("%s: %d groups", name, len(groups))
		}
		if g := groups[0]; (g.Command != "") != tc.command || !strings.Contains(g.NextAction, tc.says) {
			t.Fatalf("%s: command %q, next action %q", name, g.Command, g.NextAction)
		}
	}
}

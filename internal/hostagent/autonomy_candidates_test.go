package hostagent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"donghuang/internal/inventory"
)

func candidateAsset(workspace, executable string) inventory.Asset {
	return inventory.Asset{ID: "listener-1", Protocol: "tcp", Address: "0.0.0.0", Port: 8080, Processes: []inventory.Process{{WorkingDirectory: workspace, Executable: executable, HostExecutable: true, DependencyState: "complete", ExecutionScope: &inventory.ExecutionScope{Kind: "host"}}}}
}

func candidateSnapshot(now time.Time, assets ...inventory.Asset) inventory.Snapshot {
	return inventory.Snapshot{Status: "ready", CollectedAt: now, Assets: assets,
		CollectionStatus: map[string]string{"processes": "complete", "scope_identity": "complete", "listeners": "complete"},
		ProcessSweep:     &inventory.ProcessSweep{Version: 1, StartedAt: now.Add(-time.Second), EndedAt: now, Enumerated: 2, Inspected: 2, HostProcesses: 2, State: "complete", EvidenceID: "fixture-process-sweep"}}
}

func TestAuthorityCoverageAllowsOnlyExplicitMappingGap(t *testing.T) {
	now := time.Now().UTC()
	valid := func() inventory.Snapshot {
		s := candidateSnapshot(now, candidateAsset("/srv/app", "/usr/bin/python3"))
		s.Status = "partial"
		s.ProcessSweep.Enumerated, s.ProcessSweep.Inspected, s.ProcessSweep.HostProcesses = 190, 116, 116
		s.ProcessSweep.KernelThreads, s.ProcessSweep.Vanished, s.ProcessSweep.LateObserved = 73, 1, 1
		s.ProcessSweep.State, s.ProcessSweep.MapsIncomplete = "partial", 1
		s.ProcessSweep.PartialReasons = []string{"runtime_maps"}
		s.Assets[0].Processes[0].MapsState = "partial"
		return s
	}
	otherPartial := candidateSnapshot(now)
	otherPartial.Status = "partial"
	otherPartial.CollectionStatus["packages"] = "partial"
	for _, s := range []inventory.Snapshot{candidateSnapshot(now), valid(), otherPartial} {
		if !authorityProcessCoverage(s, now) {
			t.Fatalf("verified identities rejected: %+v", s.ProcessSweep)
		}
	}
	tests := map[string]func(*inventory.Snapshot){
		"missing sweep":                func(s *inventory.Snapshot) { s.ProcessSweep = nil },
		"ready does not bypass proof":  func(s *inventory.Snapshot) { s.Status = "ready"; s.ProcessSweep = nil },
		"ready conflicts with partial": func(s *inventory.Snapshot) { s.Status = "ready" },
		"failed snapshot":              func(s *inventory.Snapshot) { s.Status = "failed" },
		"no reasons":                   func(s *inventory.Snapshot) { s.ProcessSweep.PartialReasons = nil },
		"unknown reason":               func(s *inventory.Snapshot) { s.ProcessSweep.PartialReasons = []string{"future_reason"} },
		"identity reason without counter": func(s *inventory.Snapshot) {
			s.ProcessSweep.PartialReasons = []string{"process_identity", "runtime_maps"}
		},
		"enumeration truncated": func(s *inventory.Snapshot) {
			s.ProcessSweep.PartialReasons = []string{"process_enumeration", "runtime_maps"}
		},
		"duplicate reason":                   func(s *inventory.Snapshot) { s.ProcessSweep.PartialReasons = []string{"runtime_maps", "runtime_maps"} },
		"complete conflicts with reasons":    func(s *inventory.Snapshot) { s.ProcessSweep.State = "complete" },
		"no mapping gap":                     func(s *inventory.Snapshot) { s.ProcessSweep.MapsIncomplete = 0 },
		"unreadable":                         func(s *inventory.Snapshot) { s.ProcessSweep.Unreadable = 1; s.ProcessSweep.Enumerated++ },
		"unknown scope":                      func(s *inventory.Snapshot) { s.ProcessSweep.UnknownScopes = 1 },
		"negative counter":                   func(s *inventory.Snapshot) { s.ProcessSweep.Zombies = -1 },
		"negative with conserved count":      func(s *inventory.Snapshot) { s.ProcessSweep.Zombies = -1; s.ProcessSweep.KernelThreads++ },
		"over budget":                        func(s *inventory.Snapshot) { s.ProcessSweep.Enumerated = 8193 },
		"over budget with conserved count":   func(s *inventory.Snapshot) { s.ProcessSweep.KernelThreads += 8100; s.ProcessSweep.Enumerated += 8100 },
		"complete with unexplained maps gap": func(s *inventory.Snapshot) { s.ProcessSweep.State = "complete"; s.ProcessSweep.PartialReasons = nil },
		"count conservation":                 func(s *inventory.Snapshot) { s.ProcessSweep.Enumerated++ },
		"excess maps":                        func(s *inventory.Snapshot) { s.ProcessSweep.MapsIncomplete = s.ProcessSweep.Inspected + 1 },
		"excess host":                        func(s *inventory.Snapshot) { s.ProcessSweep.HostProcesses = s.ProcessSweep.Inspected + 1 },
		"excess late":                        func(s *inventory.Snapshot) { s.ProcessSweep.LateObserved = s.ProcessSweep.Enumerated + 1 },
		"no inspected":                       func(s *inventory.Snapshot) { s.ProcessSweep.Inspected = 0 },
		"version":                            func(s *inventory.Snapshot) { s.ProcessSweep.Version = 2 },
		"no evidence":                        func(s *inventory.Snapshot) { s.ProcessSweep.EvidenceID = "" },
		"no start":                           func(s *inventory.Snapshot) { s.ProcessSweep.StartedAt = time.Time{} },
		"no end":                             func(s *inventory.Snapshot) { s.ProcessSweep.EndedAt = time.Time{} },
		"reversed interval":                  func(s *inventory.Snapshot) { s.ProcessSweep.StartedAt = now.Add(time.Second) },
		"future end":                         func(s *inventory.Snapshot) { s.ProcessSweep.EndedAt = now.Add(2 * time.Minute) },
		"stale sweep": func(s *inventory.Snapshot) {
			s.ProcessSweep.StartedAt = now.Add(-20 * time.Minute)
			s.ProcessSweep.EndedAt = now.Add(-19 * time.Minute)
		},
	}
	for _, source := range []string{"processes", "scope_identity", "listeners"} {
		tests[source+" incomplete"] = func(s *inventory.Snapshot) { s.CollectionStatus[source] = "partial" }
		tests[source+" absent"] = func(s *inventory.Snapshot) { delete(s.CollectionStatus, source) }
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			s := valid()
			mutate(&s)
			if authorityProcessCoverage(s, now) {
				t.Fatal("unverified coverage accepted")
			}
		})
	}
	// Exercise the HTTP copy and listing/file gates, including a candidate whose
	// own maps are partial. No root authority is installed by these GET requests.
	a := authorityTestAgent(t)
	a.sensorRoot = t.TempDir()
	candidateFile(t, a.sensorRoot, "srv/app/app.py", "value = 1\n")
	a.inventory = valid()
	for _, dependency := range []string{"complete", "partial", ""} {
		a.inventory.Assets[0].Processes[0].DependencyState = dependency
		w := httptest.NewRecorder()
		a.serveAutonomy(w, httptest.NewRequest("GET", "/api/v1/autonomy/authorization/candidates", nil), "autonomy/authorization/candidates")
		var view struct {
			Items []authorityCandidate `json:"items"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &view); err != nil || len(view.Items) != 1 {
			t.Fatal(err, w.Body.String())
		}
		if view.Items[0].Available != (dependency == "complete") {
			t.Fatal("dependency proof lost in HTTP facts copy", w.Body.String())
		}
		route := "autonomy/authorization/candidates/" + view.Items[0].ID
		w = httptest.NewRecorder()
		a.serveAutonomy(w, httptest.NewRequest("GET", "/api/v1/"+route, nil), route)
		if (w.Code == 200) != (dependency == "complete") {
			t.Fatal(w.Code, w.Body.String())
		}
	}
}

func TestAuthorityCandidatesBoundToObservedServices(t *testing.T) {
	now := time.Now()
	a := candidateAsset("/srv/orders", "/usr/bin/node")
	b := a
	b.Address = "::"
	b.ID = "listener-2"
	c := authorityCandidates([]inventory.Asset{a, b}, now, now)
	if len(c) != 1 || !c[0].Available || len(c[0].AssetIDs) != 2 || len(c[0].health) != 2 || len(c[0].Ports) != 1 {
		t.Fatalf("%+v", c)
	}
	if c[0].health[0]["address"] != "127.0.0.1" || c[0].health[1]["address"] != "::1" {
		t.Fatal(c[0].health)
	}
	for _, root := range []string{"/", "/home/www", "/www/wwwroot", "/www/server/panel", "/tmp/evil", "/etc/myapp", "/srv/../root", "/srv/a\\b", "/var/lib/docker/app", "/var/log/app", "/home/u/.config/app"} {
		if quickWorkspace(root) {
			t.Fatal("broad/unsafe root accepted", root)
		}
	}
	for _, root := range []string{"/srv/orders", "/home/user/app", "/www/wwwroot/orders"} {
		if !quickWorkspace(root) {
			t.Fatal("specific root rejected", root)
		}
	}
	if authorityCandidates([]inventory.Asset{a}, now.Add(-16*time.Minute), now)[0].Available {
		t.Fatal("stale inventory offered")
	}
	if authorityCandidates([]inventory.Asset{a}, now.Add(2*time.Minute), now)[0].Available {
		t.Fatal("future inventory offered")
	}
	oldID := authorityCandidates([]inventory.Asset{a}, now, now)[0].ID
	a.Processes[0].Unit = "app-v2.service"
	if authorityCandidates([]inventory.Asset{a}, now, now)[0].ID == oldID {
		t.Fatal("changed service kept old candidate ID")
	}
	a.Processes[0].Unit = ""
	b.Processes = []inventory.Process{{WorkingDirectory: "/srv/orders", Executable: "/usr/bin/python3", HostExecutable: true, DependencyState: "complete", ExecutionScope: &inventory.ExecutionScope{Kind: "host"}}}
	if authorityCandidates([]inventory.Asset{a, b}, now, now)[0].Available {
		t.Fatal("shared unrelated cwd offered")
	}
	a.Processes[0].ExecutionScope.Kind = "container"
	if authorityCandidates([]inventory.Asset{a}, now, now)[0].Available {
		t.Fatal("container paths offered as host")
	}
}

func TestAuthorityCandidatesRequireLocalHealthEvidence(t *testing.T) {
	a := candidateAsset("/srv/orders", "/usr/bin/node")
	a.Address = "192.0.2.12"
	c := authorityCandidates([]inventory.Asset{a}, time.Now(), time.Now())
	if c[0].Available || !strings.Contains(c[0].Reason, "回环") {
		t.Fatal(c)
	}
	a = candidateAsset("/srv/orders", "/usr/bin/docker-proxy")
	if authorityCandidates([]inventory.Asset{a}, time.Now(), time.Now())[0].Available {
		t.Fatal("proxy granted application authority")
	}
	a = candidateAsset("/srv/orders", "/usr/bin/node")
	a.Processes[0].Unit = "management-panel.service"
	if authorityCandidates([]inventory.Asset{a}, time.Now(), time.Now())[0].Available {
		t.Fatal("protected unit on recognized runtime offered")
	}
}

func TestAuthorityCandidateEnumerationBounds(t *testing.T) {
	root := t.TempDir()
	for i := 0; i < 140; i++ {
		candidateFile(t, root, fmt.Sprintf("srv/app/source-%03d.py", i), "pass\n")
	}
	a := authorityCandidates([]inventory.Asset{candidateAsset("/srv/app", "/usr/bin/python3")}, time.Now(), time.Now())[0]
	files, truncated, _, err := quickCandidateFiles(context.Background(), root, a, false)
	if err != nil || len(files) != 48 || !truncated {
		t.Fatal(err, len(files), truncated)
	}
	for _, file := range []string{"app.MJS", "app.CJS", "app.JS", "app.PY", "auth.json", "env.json", "service-account.json"} {
		if quickFileKind(file) != "" {
			t.Fatal("unsupported/sensitive file offered", file)
		}
	}
	if quickFileKind("authorization.js") != "node_syntax" {
		t.Fatal("authentication source code was confused with credential files")
	}
}

func TestAuthorityEnumerationTimeoutKeepsSingleWorker(t *testing.T) {
	release := make(chan struct{})
	entered := make(chan struct{})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	_, err := runAuthorityEnumeration(ctx, func() authorityFileResult { close(entered); <-release; return authorityFileResult{} })
	if err == nil {
		t.Fatal("stalled enumeration did not return within budget")
	}
	<-entered
	_, err = runAuthorityEnumeration(context.Background(), func() authorityFileResult { t.Error("second worker launched"); return authorityFileResult{} })
	if err == nil {
		t.Fatal("second stalled worker accepted")
	}
	close(release)
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		_, err = runAuthorityEnumeration(context.Background(), func() authorityFileResult { return authorityFileResult{} })
		if err == nil {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("slot not released after real worker exit")
}

func candidateFile(t *testing.T, root, relative, content string) {
	t.Helper()
	file := filepath.Join(root, filepath.FromSlash(relative))
	if e := os.MkdirAll(filepath.Dir(file), 0755); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(file, []byte(content), 0644); e != nil {
		t.Fatal(e)
	}
}

func TestAuthorityFileSuggestionsAreBoundedAndNeverExecute(t *testing.T) {
	root := t.TempDir()
	for file, text := range map[string]string{"srv/app/package.json": `{"type":"module"}`, "srv/app/server.js": `throw new Error("do not execute");`, "srv/app/src/routes.mjs": "export const safe = true;", "srv/app/src/data.json": "{}", "srv/app/.env.json": "{}", "srv/app/credentials.json": "{}", "srv/app/package-lock.json": "{}", "srv/app/node_modules/x/index.js": "bad", "srv/app/uploads/file.py": "bad", "srv/app/config.toml": "x=1", "srv/app/worker.py": "print('no')"} {
		candidateFile(t, root, file, text)
	}
	a := authorityCandidates([]inventory.Asset{candidateAsset("/srv/app", "/usr/bin/node")}, time.Now(), time.Now())[0]
	files, truncated, _, err := quickCandidateFiles(context.Background(), root, a, false)
	if err != nil || truncated {
		t.Fatal(err, truncated)
	}
	got := map[string]authorityCandidateFile{}
	for _, file := range files {
		got[file.Path] = file
	}
	if len(got) != 4 {
		t.Fatalf("unexpected candidates: %+v", got)
	}
	if got["/srv/app/server.js"].Check["module_type"] != "module" || got["/srv/app/server.js"].Check["executable"] != "/usr/bin/node" {
		t.Fatal(got)
	}
	candidateFile(t, root, "srv/app/package.json", `{"name":"without explicit mode"}`)
	files, _, _, err = quickCandidateFiles(context.Background(), root, a, true)
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		if file.Path == "/srv/app/server.js" {
			t.Fatal("ambiguous js offered")
		}
	}
	for _, text := range []string{`{"TYPE":"module"}`, `{"type":"commonjs","Type":"module"}`} {
		candidateFile(t, root, "srv/app/package.json", text)
		files, _, _, e := quickCandidateFiles(context.Background(), root, a, true)
		if e != nil {
			t.Fatal(e)
		}
		for _, f := range files {
			if f.Path == "/srv/app/server.js" {
				t.Fatal("case-folded type accepted")
			}
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, _, e := quickCandidateFiles(ctx, root, a, true); e == nil {
		t.Fatal("canceled enumeration completed")
	}
}

func TestAuthoritySuggestionsRejectLinksAndArbitraryBrowserPaths(t *testing.T) {
	root := t.TempDir()
	candidateFile(t, root, "srv/app/settings.json", "{}")
	a := authorityTestAgent(t)
	a.sensorRoot = root
	a.inventory = candidateSnapshot(time.Now(), candidateAsset("/srv/app", "/usr/bin/python3"))
	w := httptest.NewRecorder()
	a.serveAutonomy(w, httptest.NewRequest("GET", "/api/v1/autonomy/authorization/candidates", nil), "autonomy/authorization/candidates")
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	var view struct {
		Items []authorityCandidate `json:"items"`
	}
	if e := json.Unmarshal(w.Body.Bytes(), &view); e != nil || len(view.Items) != 1 {
		t.Fatal(e, w.Body.String())
	}
	w = httptest.NewRecorder()
	route := "autonomy/authorization/candidates/" + view.Items[0].ID
	a.serveAutonomy(w, httptest.NewRequest("GET", "/api/v1/"+route, nil), route)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "settings.json") {
		t.Fatal(w.Code, w.Body.String())
	}
	a.inventory.Status = "partial"
	a.inventory.CollectionStatus["processes"] = "partial"
	w = httptest.NewRecorder()
	a.serveAutonomy(w, httptest.NewRequest("GET", "/api/v1/"+route, nil), route)
	if w.Code == 200 || !strings.Contains(w.Body.String(), "不完整") {
		t.Fatal("incomplete process inventory accepted", w.Body.String())
	}
	a.inventory.Status = "ready"
	a.inventory.CollectionStatus["processes"] = "complete"
	for _, test := range []struct{ target, route string }{{"/api/v1/" + route + "?path=/etc", route}, {"/api/v1/" + route + "/../../etc", route + "/../../etc"}} {
		w = httptest.NewRecorder()
		a.serveAutonomy(w, httptest.NewRequest("GET", test.target, nil), test.route)
		if w.Code == 200 {
			t.Fatal("browser selected arbitrary path")
		}
	}
	link := filepath.Join(root, "srv", "linked")
	if e := os.Symlink(filepath.Join(root, "srv", "app"), link); e != nil {
		t.Log("symlink case unavailable:", e)
		return
	}
	c := authorityCandidates([]inventory.Asset{candidateAsset("/srv/linked", "/usr/bin/python3")}, time.Now(), time.Now())[0]
	if _, _, _, e := quickCandidateFiles(context.Background(), root, c, true); e == nil {
		t.Fatal("symlink workspace accepted")
	}
}

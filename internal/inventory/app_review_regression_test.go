package inventory

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestVenvAbsoluteSymlinkMatchesKernelExecutableWithinRoot(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("requires Linux absolute symlink semantics; native suite must run it")
	}
	base := t.TempDir()
	if err := os.MkdirAll(filepath.Join(base, "base/bin"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(base, "venv/bin"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(base, "base/bin/python3.12"), []byte("fixture"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/base/bin/python3.12", filepath.Join(base, "venv/bin/python3.12")); err != nil {
		t.Skip("test host cannot create symlinks", err)
	}
	root, err := os.OpenRoot(base)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	actual, err := root.Stat("base/bin/python3.12")
	if err != nil {
		t.Fatal(err)
	}
	if !appInvocationMatches(root, "/venv/bin/python3.12", actual) {
		t.Fatal("absolute symlink venv rejected despite matching actual executable")
	}
	if err := os.WriteFile(filepath.Join(base, "base/bin/other"), []byte("other"), 0755); err != nil {
		t.Fatal(err)
	}
	other, err := root.Stat("base/bin/other")
	if err != nil {
		t.Fatal(err)
	}
	if appInvocationMatches(root, "/venv/bin/python3.12", other) {
		t.Fatal("invocation accepted a different executable")
	}
}

func TestPnpmVirtualStoreIncludesTransitiveLocations(t *testing.T) {
	r := appTestRoot(t, map[string]string{
		"app/node_modules/.pnpm/express@4.0.0/node_modules/express/package.json": `{"name":"express","version":"4.0.0"}`,
		"app/node_modules/.pnpm/express@4.0.0/node_modules/qs/package.json":      `{"name":"qs","version":"6.0.0"}`,
	})
	c := newAppCollector(context.Background(), "host")
	c.deferred = true
	t.Cleanup(c.close)
	c.collect(r, ExecutionScope{ID: "s", Kind: "host"}, "npm", "/app/node_modules", "/app")
	c.drain()
	found := false
	for _, e := range c.environments {
		for _, d := range e.Dependencies {
			found = found || d.Name == "qs"
		}
	}
	if !found {
		t.Fatal("pnpm transitive metadata missing")
	}
}

func TestPrimaryPythonEnvironmentPrecedesNodeNestedBudget(t *testing.T) {
	files := map[string]string{"venv/lib/python3.12/site-packages/demo.dist-info/METADATA": "Name: demo\nVersion: 1.0\n\n"}
	for i := 0; i < 130; i++ {
		base := fmt.Sprintf("app/node_modules/p%d", i)
		files[base+"/package.json"] = fmt.Sprintf(`{"name":"p%d","version":"1.0.0"}`, i)
		files[base+"/node_modules/.keep"] = ""
	}
	r := appTestRoot(t, files)
	c := newAppCollector(context.Background(), "host")
	c.deferred = true
	t.Cleanup(c.close)
	scope := ExecutionScope{ID: "s", Kind: "host"}
	node := c.collect(r, scope, "npm", "/app/node_modules", "/app")
	python := c.collect(r, scope, "PyPI", "/venv/lib/python3.12/site-packages", "/venv")
	c.drain()
	_, receipt := c.snapshot(nil)
	if python == nil || len(python.Dependencies) != 1 {
		t.Fatal("nested Node locations starved already discovered Python")
	}
	if node.PositionState != "partial" || receipt.State != "partial" || !contains(node.Gaps, "nested_location_not_collected") {
		t.Fatal("nested budget silently looked complete", node.Gaps, receipt)
	}
}

func TestPythonPrefixVersionInfoAndDebianLocalPackages(t *testing.T) {
	r := appTestRoot(t, map[string]string{
		"app/.venv/pyvenv.cfg": "version_info = 3.12.10.final.0\n",
		"app/.venv/lib/python3.12/site-packages/demo.dist-info/METADATA":  "Name: demo\nVersion: 1.0\n\n",
		"usr/local/lib/python3.12/dist-packages/local.dist-info/METADATA": "Name: local\nVersion: 1.0\n\n",
		"usr/.keep": "",
	})
	c := newAppCollector(context.Background(), "host")
	scope := ExecutionScope{ID: "s", Kind: "host"}
	found := map[string]bool{}
	add := func(e *AppEnvironment) {
		if e != nil {
			for _, d := range e.Dependencies {
				found[d.Name] = true
			}
		}
	}
	c.discoverPythonPrefix(r, scope, "/app/.venv", "", add)
	c.discoverPythonPrefix(r, scope, "/usr", "3.12", add)
	if !found["demo"] || !found["local"] {
		t.Fatal(found, c.gaps)
	}
}

func TestDiscoverySamplesCannotCrowdOutInterpreterAssociation(t *testing.T) {
	r := appTestRoot(t, map[string]string{"app/node_modules/a/package.json": `{"name":"a","version":"1.0.0"}`})
	c := newAppCollector(context.Background(), "host")
	e := c.collect(r, ExecutionScope{ID: "s", Kind: "host"}, "npm", "/app/node_modules", "/app")
	for i := 1; i <= 300; i++ {
		c.accept(Process{PID: i, StartTicks: "1", Executable: "/bin/sh"}, []appBinding{{id: e.ID, kind: "discovery_only"}}, false, "boot")
	}
	c.accept(Process{PID: 400, StartTicks: "1", Executable: "/bin/node", RuntimeState: "stale"}, []appBinding{{id: e.ID, kind: "cwd_candidate"}}, true, "boot")
	found := false
	for _, a := range e.Associations {
		if a.PID == 400 {
			found = true
			if a.RuntimeState == "stale" {
				t.Fatal("unrelated stale mapping blamed on app")
			}
		}
	}
	if !found || e.DiscoveryCount != 300 || len(e.Associations) != 9 {
		t.Fatal(e.Associations, e.DiscoveryCount)
	}
}

func TestDeletedApplicationMappingKeepsOldCodeEvidence(t *testing.T) {
	r := appTestRoot(t, map[string]string{"app/lib/python3.12/site-packages/a.dist-info/METADATA": "Name: a\nVersion: 1.0\n\n"})
	c := newAppCollector(context.Background(), "host")
	scope := ExecutionScope{ID: "s", Kind: "host"}
	e := c.collect(r, scope, "PyPI", "/app/lib/python3.12/site-packages", "/app")
	p := Process{PID: 1, StartTicks: "1", Executable: "/bin/python3", ExecutionScope: &scope, mappings: []runtimeMapping{{Path: e.Path + "/a/ext.so", Deleted: true, Major: 8, Minor: 1, Inode: 10}}}
	c.accept(p, c.mappingBindings(r, p), false, "boot")
	if len(e.Associations) != 1 || e.Associations[0].Kind != "maps_loaded_deleted" || e.Associations[0].RuntimeState != "stale" || e.Associations[0].MappingIdentity == "" {
		t.Fatal(e.Associations)
	}
}

func TestBrokenLockDoesNotInvalidateInstalledMetadataPosition(t *testing.T) {
	r := appTestRoot(t, map[string]string{"app/package-lock.json": "broken", "app/node_modules/a/package.json": `{"name":"a","version":"1.0.0"}`})
	e := newAppCollector(context.Background(), "host").collect(r, ExecutionScope{ID: "s", Kind: "host"}, "npm", "/app/node_modules", "/app")
	if e.PositionState != "complete" || len(e.OriginGaps) == 0 || len(e.Dependencies) != 1 || e.Dependencies[0].Origin != "unknown" {
		t.Fatal(e)
	}
	if origin, err := pythonMetadataOrigin("pip", nil); err != nil || origin != "index_unspecified" {
		t.Fatal("pip installer invented public index", origin, err)
	}
}

package inventory

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func appTestRoot(t *testing.T, files map[string]string) *os.Root {
	t.Helper()
	base := t.TempDir()
	for name, body := range files {
		file := filepath.Join(base, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(file), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(body), 0644); err != nil {
			t.Fatal(err)
		}
	}
	r, err := os.OpenRoot(base)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close() })
	return r
}

func TestApplicationInstallIdentitySurvivesUpgradeAndSeparatesEnvironments(t *testing.T) {
	r := appTestRoot(t, map[string]string{"app/a/node_modules/demo/package.json": `{"name":"demo","version":"1.0.0"}`, "app/b/node_modules/demo/package.json": `{"name":"demo","version":"2.0.0"}`})
	scope := ExecutionScope{ID: "scope-a", Kind: "host"}
	c := newAppCollector(context.Background(), "host")
	a := c.collect(r, scope, "npm", "/app/a/node_modules", "/app/a")
	b := c.collect(r, scope, "npm", "/app/b/node_modules", "/app/b")
	if a == nil || b == nil || len(a.Dependencies) != 1 || len(b.Dependencies) != 1 {
		t.Fatal(a, b)
	}
	if a.Dependencies[0].ID == b.Dependencies[0].ID {
		t.Fatal("same name merged across environments")
	}
	f, err := r.OpenFile("app/a/node_modules/demo/package.json", os.O_WRONLY|os.O_TRUNC, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.WriteString(`{"name":"demo","version":"3.0.0"}`)
	f.Close()
	if err != nil {
		t.Fatal(err)
	}
	newer := newAppCollector(context.Background(), "host").collect(r, scope, "npm", "/app/a/node_modules", "/app/a")
	if newer.Dependencies[0].ID != a.Dependencies[0].ID || newer.Dependencies[0].EvidenceID == a.Dependencies[0].EvidenceID {
		t.Fatal("upgrade changed stable identity or kept stale evidence")
	}
}

func TestPythonMetadataConflictAndOriginRemainVisible(t *testing.T) {
	r := appTestRoot(t, map[string]string{
		"venv/lib/python3.12/site-packages/demo-1.dist-info/METADATA":       "Name: Demo_Pkg\r\nVersion: 1.0\r\n\r\nVersion: 99.0\r\n",
		"venv/lib/python3.12/site-packages/demo-1.dist-info/INSTALLER":      "pip\n",
		"venv/lib/python3.12/site-packages/demo-2.dist-info/METADATA":       "Name: demo-pkg\nVersion: 2.0\n\n",
		"venv/lib/python3.12/site-packages/local.dist-info/METADATA":        "Name: local\nVersion: 1.0\n\n",
		"venv/lib/python3.12/site-packages/local.dist-info/INSTALLER":       "pip\n",
		"venv/lib/python3.12/site-packages/local.dist-info/direct_url.json": `{"url":"file:///private/path","dir_info":{"editable":true}}`,
		"venv/lib/python3.12/site-packages/startup.pth":                     "import os\n",
	})
	e := newAppCollector(context.Background(), "host").collect(r, ExecutionScope{ID: "scope", Kind: "host"}, "PyPI", "/venv/lib/python3.12/site-packages", "/venv")
	if e == nil || e.PositionState != "partial" || e.SearchPathState != "unverified" || len(e.Dependencies) != 2 {
		t.Fatal(e)
	}
	for _, d := range e.Dependencies {
		if d.NormalizedName == "demo-pkg" && (d.State != "conflict" || d.Version != "1.0") {
			t.Fatal(d)
		}
		if d.NormalizedName == "local" && d.Origin != "non_index" {
			t.Fatal(d)
		}
	}
	if !contains(e.SearchPathGaps, "executable_pth_not_evaluated") {
		t.Fatal(e.SearchPathGaps)
	}
}

func TestApplicationCollectionNeverHidesBadJSONOrBudget(t *testing.T) {
	r := appTestRoot(t, map[string]string{"app/node_modules/a/package.json": `{"name":"a","version":"1.0.0","VERSION":"9.0.0"}`, "app/node_modules/b/package.json": `{"name":"b","version":"1.0.0"}`})
	c := newAppCollector(context.Background(), "host")
	e := c.collect(r, ExecutionScope{ID: "scope", Kind: "host"}, "npm", "/app/node_modules", "/app")
	if e == nil || e.PositionState != "partial" || !contains(e.Gaps, "package_metadata_invalid") {
		t.Fatal(e)
	}
	limited := newAppCollector(context.Background(), "host")
	limited.directoryEntries = 1
	e = limited.collect(r, ExecutionScope{ID: "scope", Kind: "host"}, "npm", "/app/node_modules", "/app")
	if e == nil || e.PositionState != "partial" || !contains(e.Gaps, "directory_entry_budget") {
		t.Fatal("truncated directory became complete", e)
	}
}

func TestNpmIndexOriginRequiresMatchingLockEntry(t *testing.T) {
	r := appTestRoot(t, map[string]string{
		"app/node_modules/a/package.json": `{"name":"a","version":"1.0.0"}`,
		"app/node_modules/b/package.json": `{"name":"b","version":"1.0.0"}`,
		"app/package-lock.json":           `{"packages":{"node_modules/a":{"version":"1.0.0","resolved":"https://registry.npmjs.org/a/-/a-1.0.0.tgz"},"node_modules/b":{"version":"1.0.0","resolved":"https://registry.npmjs.org/b/-/b-1.0.0.tgz","link":true}}}`,
	})
	e := newAppCollector(context.Background(), "host").collect(r, ExecutionScope{ID: "scope", Kind: "host"}, "npm", "/app/node_modules", "/app")
	if e == nil || len(e.Dependencies) != 2 {
		t.Fatal(e)
	}
	for _, d := range e.Dependencies {
		if d.Name == "a" && d.Origin != "index_metadata" || d.Name == "b" && d.Origin != "non_index" {
			t.Fatal(d)
		}
	}
}

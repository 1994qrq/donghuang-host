package inventory

import (
	"os"
	"path/filepath"
	"testing"
)

func TestInstalledDependencyOverridesDeclaration(t *testing.T) {
	dir := t.TempDir()
	put := func(name, value string) {
		p := filepath.Join(dir, name)
		os.MkdirAll(filepath.Dir(p), 0700)
		os.WriteFile(p, []byte(value), 0600)
	}
	put("app/package.json", `{"dependencies":{"minimist":"^1.2.0","declared-only":"1.0.0"}}`)
	put("app/node_modules/minimist/package.json", `{"name":"minimist","version":"1.2.5"}`)
	put("app/package-lock.json", `{"packages":{"node_modules/minimist":{"version":"1.2.8"},"../../secret":{"version":"1.0.0"}}}`)
	r, e := os.OpenRoot(dir)
	if e != nil {
		t.Fatal(e)
	}
	defer r.Close()
	deps := dependencies(r, "/app")
	actual, declared := false, false
	for _, d := range deps {
		if d.Name == "minimist" {
			actual = d.Version == "1.2.5" && d.VersionKind == "installed"
		}
		if d.Name == "declared-only" {
			declared = d.VersionKind == "declared_range"
		}
	}
	if !actual || !declared || len(deps) != 2 {
		t.Fatal(deps)
	}
}
func TestRuntimeDeletedMappings(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "proc/1"), 0700)
	os.WriteFile(filepath.Join(dir, "proc/1/maps"), []byte("1000-2000 r-xp 0000 08:01 100 /usr/lib/libssl.so.3 (deleted)\n2000-3000 r-xp 0000 00:00 200 /memfd:jit (deleted)\n"), 0600)
	r, e := os.OpenRoot(dir)
	if e != nil {
		t.Fatal(e)
	}
	defer r.Close()
	state, evidence, mapped := runtimeFiles(r, "proc/1/", "/usr/bin/node")
	if state != "stale" || len(evidence) == 0 || len(mapped) == 0 {
		t.Fatal(state, evidence, mapped)
	}
	state, _, _ = runtimeFiles(r, "proc/2/", "/usr/bin/node")
	if state != "unknown" {
		t.Fatal("missing maps reported current", state)
	}
}

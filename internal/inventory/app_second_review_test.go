package inventory

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestPythonPrefixAbsoluteSymlinkIsDiscovered(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("native Linux symlink semantics")
	}
	base := t.TempDir()
	site := filepath.Join(base, "real/lib/python3.12/site-packages")
	if err := os.MkdirAll(site, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(base, "real/pyvenv.cfg"), []byte("version = 3.12.10\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/real", filepath.Join(base, "venv")); err != nil {
		t.Fatal(err)
	}
	r, err := os.OpenRoot(base)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	c := newAppCollector(context.Background(), "host")
	found := []string{}
	c.discoverPythonPrefix(r, ExecutionScope{ID: "s", Kind: "host"}, "/venv", "", func(e *AppEnvironment) {
		if e != nil {
			found = append(found, e.Path)
		}
	})
	if len(found) != 1 || found[0] != "/real/lib/python3.12/site-packages" {
		t.Fatal(found, c.gaps)
	}
}

func TestPythonLocalLib64AndPipOverridesDirectoryHint(t *testing.T) {
	r := appTestRoot(t, map[string]string{
		"usr/local/lib64/python3.12/site-packages/demo-1.0.dist-info/METADATA": "Name: demo\nVersion: 1.0\n\n",
		"usr/lib/python3.12/site-packages/demo-1.0.dist-info/METADATA":         "Name: demo\nVersion: 1.0\n\n",
		"usr/lib/python3.12/site-packages/demo-1.0.dist-info/INSTALLER":        "pip\n",
	})
	c := newAppCollector(context.Background(), "host")
	c.discoverPythonPrefix(r, ExecutionScope{ID: "s", Kind: "host"}, "/usr", "3.12", func(*AppEnvironment) {})
	local, pip := false, false
	for _, e := range c.environments {
		if e.Path == "/usr/local/lib64/python3.12/site-packages" && len(e.Dependencies) == 1 {
			local = true
		}
		if e.Path == "/usr/lib/python3.12/site-packages" && len(e.Dependencies) == 1 && e.Dependencies[0].Origin == "index_unspecified" {
			pip = true
		}
	}
	if !local || !pip {
		t.Fatalf("local_lib64=%v pip_origin=%v", local, pip)
	}
}

func TestApplicationMappingAggregationRetainsDeletedEvidence(t *testing.T) {
	c := newAppCollector(context.Background(), "host")
	e := &AppEnvironment{ID: "e", Path: "/venv/lib/python3.12/site-packages"}
	c.environments[e.ID] = e
	p := Process{PID: 101, StartTicks: "1", Executable: "/bin/python3"}
	bindings := []appBinding{}
	for i := 0; i < 300; i++ {
		bindings = append(bindings, appBinding{id: e.ID, kind: "maps_loaded", mappingPath: fmt.Sprintf("/lib-%03d.so", i), mappingIdentity: fmt.Sprint(i)})
	}
	bindings = append(bindings, appBinding{id: e.ID, kind: "maps_loaded_deleted", mappingPath: "/old.so", mappingIdentity: "old"})
	c.accept(p, bindings, true, "boot")
	if len(e.Associations) > 2 {
		t.Fatalf("one process consumed %d mapping slots", len(e.Associations))
	}
	deleted := false
	for _, a := range e.Associations {
		deleted = deleted || a.Kind == "maps_loaded_deleted"
	}
	if !deleted {
		t.Fatal("deleted code evidence lost")
	}
	if len(e.StaleProcesses) != 1 || e.StaleProcesses[0].LivenessKey == "" {
		t.Fatal("deleted process liveness lost")
	}
	first, _ := c.snapshot(nil)
	hash := first[0].Associations[0].EvidenceID
	e.Associations[0].MappingCount++
	second, _ := c.snapshot(nil)
	if second[0].Associations[0].EvidenceID == hash {
		t.Fatal("aggregate mapping count absent from evidence hash")
	}
}

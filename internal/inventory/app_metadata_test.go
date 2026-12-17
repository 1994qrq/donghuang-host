package inventory

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPythonInstalledMetadataDoesNotReadDescriptionAsVersion(t *testing.T) {
	dir := t.TempDir()
	metadata := filepath.Join(dir, "app/.venv/lib/python3.12/site-packages/demo-1.0.dist-info/METADATA")
	if err := os.MkdirAll(filepath.Dir(metadata), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(metadata, []byte("Metadata-Version: 2.1\r\nName: demo\r\nVersion: 1.0\r\n\r\nVersion: 99.0\r\n"), 0644); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	deps := pythonDependencies(root, "/app", "/usr/bin/python3.12")
	if len(deps) != 1 || deps[0].Version != "1.0" {
		t.Fatal("description overwritten installed version", deps)
	}
}

func TestPythonInstalledMetadataRejectsDuplicateIdentity(t *testing.T) {
	dir := t.TempDir()
	metadata := filepath.Join(dir, "app/.venv/lib/python3.12/site-packages/demo-1.0.dist-info/METADATA")
	if err := os.MkdirAll(filepath.Dir(metadata), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(metadata, []byte("Metadata-Version: 2.1\nName: demo\nVersion: 1.0\nVersion: 99.0\n\n"), 0644); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if deps := pythonDependencies(root, "/app", "/usr/bin/python3.12"); len(deps) != 0 {
		t.Fatal("conflicting identity was silently accepted", deps)
	}
}

func TestPythonSingleFileEggMetadataIsCollected(t *testing.T) {
	dir := t.TempDir()
	metadata := filepath.Join(dir, "app/.venv/lib/python3.12/site-packages/demo.egg-info")
	if err := os.MkdirAll(filepath.Dir(metadata), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(metadata, []byte("Metadata-Version: 1.2\nName: demo\nVersion: 1.0\n\n"), 0644); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if deps := pythonDependencies(root, "/app", "/usr/bin/python3.12"); len(deps) != 1 || deps[0].Version != "1.0" {
		t.Fatal("single-file egg-info lost", deps)
	}
}

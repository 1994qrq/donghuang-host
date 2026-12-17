package inventory

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPHPBinaryEvidenceRequiresELFAndConsistentMetadata(t *testing.T) {
	for _, tc := range []struct {
		name, binary, header, config string
		verified                     bool
	}{
		{"valid", "\x7fELFxxxX-Powered-By: PHP/8.2.28\x00", "8.2.28", "8.2.28", true},
		{"header_only", "\x7fELFno-version", "8.2.28", "8.2.28", false},
		{"script_spoof", "#!/bin/sh\nX-Powered-By: PHP/8.2.28\x00", "8.2.28", "8.2.28", false},
		{"conflict", "\x7fELFxxxX-Powered-By: PHP/8.2.28\x00", "8.2.29", "8.2.28", false},
		{"multiple", "\x7fELFX-Powered-By: PHP/8.2.28\x00X-Powered-By: PHP/8.2.29\x00", "8.2.28", "8.2.28", false},
		{"prerelease", "\x7fELFX-Powered-By: PHP/8.2.28RC1\x00", "8.2.28", "8.2.28", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, root, pd, proc := phpProbeFixture(t, tc.binary, tc.header, tc.config)
			p := newRuntimeProbeContext(context.Background(), root, nil).inspectPHP(pd, proc, proc.Executable)
			if (p.build.VersionState == "corroborated") != tc.verified {
				t.Fatalf("%+v", p.build)
			}
			if tc.verified && (len(p.build.SHA256) != 64 || p.build.Version != "8.2.28") {
				t.Fatal(p.build)
			}
		})
	}
}

func phpProbeFixture(t *testing.T, binary, header, config string) (string, *os.Root, *processDirectory, Process) {
	t.Helper()
	dir := t.TempDir()
	for name, value := range map[string]string{"proc/42/root/opt/php/bin/php": binary, "proc/42/root/opt/php/include/php/main/php_version.h": "#define PHP_VERSION \"" + header + "\"\n", "proc/42/root/opt/php/bin/php-config": "version=\"" + config + "\"\n"} {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Link(filepath.Join(dir, "proc/42/root/opt/php/bin/php"), filepath.Join(dir, "proc/42/exe")); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	pd, err := openProcessDirectory(root, 42, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pd.close)
	p := Process{PID: 42, StartTicks: "123", Executable: "/opt/php/bin/php", ExecutionScope: runtimeTestScope("host", "fixture-scope"), MapsState: "complete", RuntimeState: "current"}
	return dir, root, pd, p
}

func TestRuntimeFactsChangeEvidenceWithoutExportingIdentity(t *testing.T) {
	a := Asset{ID: "x", Processes: []Process{{PID: 42, Executable: "/private/php/sbin/php-fpm", SourceRuntime: &SourceRuntime{Component: "php", State: "verified", Version: "8.2.28", PID: 42, StartTicks: "secret-ticks", SHA256: "hash", EvidenceID: "evidence"}}}}
	before := EvidenceHash(a)
	a.Processes[0].SourceRuntime.Version = "8.2.29"
	if before == EvidenceHash(a) {
		t.Fatal("runtime version not in evidence hash")
	}
	out := (Snapshot{Assets: []Asset{a}}).OutboundAssets()[0]["process_evidence"].([]map[string]any)[0]["source_runtime"]
	b, _ := json.Marshal(out)
	if strings.Contains(string(b), "secret-ticks") || strings.Contains(string(b), "\"pid\"") {
		t.Fatal("identity leaked")
	}
}

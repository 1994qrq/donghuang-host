package inventory

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func runtimeTestScope(kind, id string) *ExecutionScope {
	return &ExecutionScope{Kind: kind, ID: id, EvidenceID: "scope-evidence"}
}

func TestRuntimeSubjectsSeparateIdentityFromMutableObservations(t *testing.T) {
	a, class, persistent := runtimeSubject("php", "/opt/php/bin/php", "machine-a", runtimeTestScope("host", "namespace-1"), "bound")
	b, _, again := runtimeSubject("php", "/opt/php/bin/php", "machine-a", runtimeTestScope("host_derived", "namespace-2"), "bound")
	if a == "" || a != b || class != "host" || !persistent || !again {
		t.Fatal("host installation changed with a private mount namespace")
	}
	for _, input := range []struct {
		path, host, kind, binding string
	}{
		{"/opt/php/bin/php", "machine-b", "host", "bound"},
		{"/opt/php/sbin/php-fpm", "machine-a", "host", "bound"},
		{"/opt/php/bin/php", "machine-a", "host_derived", "isolated"},
		{"/opt/php/bin/php", "machine-a", "foreign", "isolated"},
	} {
		key, _, _ := runtimeSubject("php", input.path, input.host, runtimeTestScope(input.kind, "namespace-1"), input.binding)
		if key == a {
			t.Fatal("different installation borrowed host identity", input)
		}
	}
	key, _, persistent := runtimeSubject("php", "/opt/php/bin/php", "", runtimeTestScope("host", "namespace-1"), "bound")
	if key != "" || persistent {
		t.Fatal("missing machine identity granted persistence")
	}
}

func TestRuntimeHostKeyIsDomainSeparatedAndRejectsMissingIdentity(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "etc"), 0700); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if runtimeHostKey(root) != "" {
		t.Fatal("missing identity accepted")
	}
	for _, value := range []string{strings.Repeat("0", 32), "invalid"} {
		if err := os.WriteFile(filepath.Join(dir, "etc/machine-id"), []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
		if runtimeHostKey(root) != "" {
			t.Fatal("invalid identity accepted")
		}
	}
	machine := strings.Repeat("1", 32)
	if err := os.WriteFile(filepath.Join(dir, "etc/machine-id"), []byte(machine), 0600); err != nil {
		t.Fatal(err)
	}
	key := runtimeHostKey(root)
	if len(key) != 64 || strings.Contains(key, machine) || key != runtimeHostKey(root) {
		t.Fatal("unstable or raw machine identity")
	}
}

func runtimeFixtureRow(pid int, version string) collectedProcess {
	return collectedProcess{Process: Process{PID: pid, StartTicks: "100", Executable: "/opt/php/bin/php", ExecutionScope: runtimeTestScope("host", "ns"), RuntimeState: "current"}, listenerState: "complete", runtimeCandidates: []runtimeCandidate{{component: "php", path: "/opt/php/bin/php", prefix: "/opt/php", binding: "bound", ownershipEligible: true, bootID: "boot", codeState: "current", build: RuntimeBuild{Version: version, VersionState: "corroborated", Method: "fixture", SHA256: version, FileIdentity: version}}}}
}

func runtimeFixtureSnapshot() Snapshot {
	return Snapshot{Status: "ready", PackageDBIdentity: "db", Assets: []Asset{}, CollectionStatus: map[string]string{"packages": "complete", "owners": "complete", "listeners": "complete", "source_runtime": "complete"}, ProcessSweep: &ProcessSweep{Clock: ProcessClock{Verified: true, BootID: "boot"}}}
}

func TestNonListeningRuntimeIsNotInventedAsANetworkAsset(t *testing.T) {
	s := runtimeFixtureSnapshot()
	assembleRuntimeComponents(&s, []collectedProcess{runtimeFixtureRow(1, "8.2.28")}, nil, "machine", func(string, string) {})
	if len(s.Assets) != 0 || len(s.RuntimeComponents) != 1 {
		t.Fatal(s)
	}
	c := s.RuntimeComponents[0]
	if len(c.AssetIDs) != 0 || c.ListenerState != "complete" || c.Ownership != "unowned" || c.State != "consistent" || !c.Persistent || c.EvidenceID == "" {
		t.Fatal(c)
	}
	row := runtimeFixtureRow(1, "8.2.28")
	row.listenerState = "partial"
	s = runtimeFixtureSnapshot()
	assembleRuntimeComponents(&s, []collectedProcess{row}, nil, "machine", func(string, string) {})
	if s.RuntimeComponents[0].ListenerState != "partial" || !contains(s.RuntimeComponents[0].Gaps, "listener_association_incomplete") {
		t.Fatal("unknown listener association became no exposure")
	}
}

func TestRuntimeOwnershipFailureCannotMasqueradeAsSourceInstallation(t *testing.T) {
	for _, scope := range []string{"packages", "owners"} {
		s := runtimeFixtureSnapshot()
		s.CollectionStatus[scope] = "partial"
		assembleRuntimeComponents(&s, []collectedProcess{runtimeFixtureRow(1, "8.2.28")}, nil, "machine", func(string, string) {})
		if s.RuntimeComponents[0].Ownership != "unknown" {
			t.Fatal(scope, "failure treated as unowned")
		}
	}
	s := runtimeFixtureSnapshot()
	s.PackageDBIdentity = ""
	assembleRuntimeComponents(&s, []collectedProcess{runtimeFixtureRow(1, "8.2.28")}, nil, "machine", func(string, string) {})
	if s.RuntimeComponents[0].Ownership != "unknown" {
		t.Fatal("missing database generation treated as unowned")
	}
	s = runtimeFixtureSnapshot()
	owners := map[string][]Package{"/opt/php/bin/php": {{Name: "php-cli", Version: "distro-backport"}}}
	assembleRuntimeComponents(&s, []collectedProcess{runtimeFixtureRow(1, "8.2.28")}, owners, "machine", func(string, string) {})
	if s.RuntimeComponents[0].Ownership != "package" || len(s.RuntimeComponents[0].Packages) != 1 {
		t.Fatal("package ownership lost")
	}
}

func TestRuntimeMixedWorkersRetainOldInstanceAndVersion(t *testing.T) {
	s := runtimeFixtureSnapshot()
	old := runtimeFixtureRow(1, "8.2.28")
	fresh := runtimeFixtureRow(2, "8.2.29")
	old.runtimeCandidates[0].codeState = "exe_replaced"
	old.runtimeCandidates[0].build.VersionState = "hint"
	old.runtimeCandidates[0].build.ReasonCode = "runtime_stale"
	old.runtimeCandidates[0].ownershipEligible = false
	assembleRuntimeComponents(&s, []collectedProcess{old, fresh}, nil, "machine", func(string, string) {})
	if len(s.RuntimeComponents) != 1 {
		t.Fatal("upgrade split installation identity")
	}
	c := s.RuntimeComponents[0]
	if c.State != "stale" || c.Ownership != "unknown" || c.InstanceCount != 2 || len(c.Builds) != 2 || !contains(c.Gaps, "concurrent_versions") {
		t.Fatal(c)
	}
}

func TestRuntimeCountedReadStopsWithoutOverreading(t *testing.T) {
	c := &runtimeProbeContext{ctx: context.Background(), remaining: 4}
	r := &runtimeCountedReader{probe: c, r: strings.NewReader("test"), length: 4}
	data, err := io.ReadAll(r)
	if err != nil || string(data) != "test" || c.remaining != 0 {
		t.Fatal(data, err, c.remaining)
	}
	c = &runtimeProbeContext{ctx: context.Background(), remaining: 3}
	r = &runtimeCountedReader{probe: c, r: strings.NewReader("test"), length: 4}
	data, err = io.ReadAll(r)
	if !errors.Is(err, errSourceRuntimeBudget) || string(data) != "tes" || c.remaining != 0 {
		t.Fatal(data, err, c.remaining)
	}
}

func TestMetadataSnapshotValidatesAndHashesOneRead(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "opt/php/include/php/main")
	if err := os.MkdirAll(path, 0700); err != nil {
		t.Fatal(err)
	}
	header := []byte("#define PHP_VERSION \"8.2.28\"\n")
	if err := os.WriteFile(filepath.Join(path, "php_version.h"), header, 0600); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	calls := 0
	meta := readPHPMeta(root, "/opt/php/bin/php", func(root *os.Root, path string, max int64) ([]byte, error) { calls++; return read(root, path, max) })
	if calls != 1 || meta.version != "8.2.28" || meta.reason != "" || meta.digest == "" || !meta.sameHostView(root) {
		t.Fatal(calls, meta)
	}
	other := t.TempDir()
	otherPath := filepath.Join(other, "opt/php/include/php/main")
	if err := os.MkdirAll(otherPath, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(otherPath, "php_version.h"), header, 0600); err != nil {
		t.Fatal(err)
	}
	otherRoot, err := os.OpenRoot(other)
	if err != nil {
		t.Fatal(err)
	}
	defer otherRoot.Close()
	if meta.sameHostView(otherRoot) {
		t.Fatal("identical bytes in a private installation borrowed host identity")
	}
}

func TestUnboundOldWorkerBlocksComparableHostInstallation(t *testing.T) {
	s := runtimeFixtureSnapshot()
	old, current := runtimeFixtureRow(1, "8.2.28"), runtimeFixtureRow(2, "8.2.29")
	old.Process.ExecutionScope = runtimeTestScope("host_derived", "private-ns")
	old.runtimeCandidates[0].binding = "unknown"
	old.runtimeCandidates[0].ownershipEligible = false
	old.runtimeCandidates[0].codeState = "exe_replaced"
	old.runtimeCandidates[0].build.VersionState = "hint"
	assembleRuntimeComponents(&s, []collectedProcess{old, current}, nil, "machine", func(string, string) {})
	if len(s.RuntimeComponents) != 2 {
		t.Fatal("unproven version was merged into the host")
	}
	found := false
	for _, c := range s.RuntimeComponents {
		if c.ScopeClass == "host" {
			found = true
			if c.State == "consistent" || !contains(c.Gaps, "unbound_same_path_instance") {
				t.Fatal("old worker disappeared from uncertainty", c)
			}
		} else if c.ScopeClass == "isolated" {
			t.Fatal("missing evidence was treated as proven isolation")
		}
	}
	if !found {
		t.Fatal("host installation disappeared")
	}
}

func TestMissingHostIdentityStillGroupsWorkers(t *testing.T) {
	s := runtimeFixtureSnapshot()
	rows := []collectedProcess{}
	for pid := 1; pid <= 150; pid++ {
		rows = append(rows, runtimeFixtureRow(pid, "8.2.28"))
	}
	assembleRuntimeComponents(&s, rows, nil, "", func(string, string) {})
	if len(s.RuntimeComponents) != 1 {
		t.Fatal("one unbound installation became one component per worker")
	}
	c := s.RuntimeComponents[0]
	if c.Persistent || c.InstanceCount != 150 || !contains(c.Gaps, "instance_budget") || !contains(c.Gaps, "subject_identity_missing") {
		t.Fatal(c)
	}
}

func TestRepeatedUnrecognisedBinaryReadsOncePerCollection(t *testing.T) {
	dir := t.TempDir()
	proc := filepath.Join(dir, "proc/42")
	if err := os.MkdirAll(proc, 0700); err != nil {
		t.Fatal(err)
	}
	data := []byte("\x7fELF" + strings.Repeat("x", 1<<20))
	if err := os.WriteFile(filepath.Join(proc, "exe"), data, 0600); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	pd, err := openProcessDirectory(root, 42, false)
	if err != nil {
		t.Fatal(err)
	}
	defer pd.close()
	c := newRuntimeProbeContext(context.Background(), root, nil)
	p := runtimeFixtureRow(42, "unused").Process
	for i := 0; i < 50; i++ {
		candidate := c.inspectPHP(pd, p, "/opt/php/bin/php")
		if candidate.build.ReasonCode != "binary_version_unverified" {
			t.Fatal(candidate.build)
		}
	}
	if used := sourceRuntimeByteBudget - c.remaining; used != int64(len(data)) {
		t.Fatal("negative result reread the same bytes", used, len(data))
	}
	if len(c.current.bytes) != 1 || len(c.objects) != 1 {
		t.Fatal("negative cache did not retain bounded identity")
	}
	next := newRuntimeProbeContext(context.Background(), root, nextRuntimeCache(c))
	next.inspectPHP(pd, p, "/opt/php/bin/php")
	if sourceRuntimeByteBudget-next.remaining != int64(len(data)) {
		t.Fatal("negative result was incorrectly trusted across scans")
	}
}

func TestPackageOwnershipDoesNotHideRuntimeGaps(t *testing.T) {
	for _, kind := range []string{"lib_replaced", "mapping_stale", "missing_scope", "listener_unknown", "metadata_missing"} {
		t.Run(kind, func(t *testing.T) {
			s := runtimeFixtureSnapshot()
			row := runtimeFixtureRow(1, "8.2.28")
			switch kind {
			case "lib_replaced":
				row.runtimeCandidates[0].codeState = "lib_replaced"
			case "mapping_stale":
				row.Process.RuntimeState = "stale"
			case "missing_scope":
				row.Process.ExecutionScope = nil
			case "listener_unknown":
				row.listenerState = "partial"
			case "metadata_missing":
				row.runtimeCandidates[0].build.VersionState = "hint"
				row.runtimeCandidates[0].build.ReasonCode = "metadata_missing"
			}
			warned := false
			assembleRuntimeComponents(&s, []collectedProcess{row}, map[string][]Package{"/opt/php/bin/php": {{Name: "php-cli", Version: "8.2.28"}}}, "machine", func(scope, _ string) { warned = warned || scope == "source_runtime" })
			c := s.RuntimeComponents[0]
			if kind == "metadata_missing" {
				if c.State != "package_managed" || warned {
					t.Fatal("optional source headers invalidated distributor identity", c)
				}
			} else if c.State == "package_managed" || !warned {
				t.Fatal("package ownership hid a real coverage gap", c)
			}
		})
	}
}

//go:build linux

package inventory

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPHPProbeSeparatesELFVersionFromReplacedMappings(t *testing.T) {
	dir, root, pd, p := phpProbeFixture(t, "\x7fELFtestX-Powered-By: PHP/8.2.28\x00", "8.2.28", "8.2.28")
	c := newRuntimeProbeContext(context.Background(), root, nil)
	for _, tc := range []struct{ path, code string }{
		{"/usr/lib64/libldap.so", "current"},
		{"/opt/php/lib/extensions/soap.so", "lib_replaced"},
	} {
		p.RuntimeState = "stale"
		p.mappings = []runtimeMapping{{Path: tc.path, Deleted: true}}
		r := c.inspectPHP(pd, p, p.Executable)
		if r.build.VersionState != "corroborated" || r.build.Version != "8.2.28" || r.codeState != tc.code {
			t.Fatal(tc, r)
		}
	}
	// The pinned executable remains the old inode after disk replacement.
	exe := filepath.Join(dir, "proc/42/root/opt/php/bin/php")
	if err := os.Rename(exe, exe+".old"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(exe, []byte("\x7fELFtestX-Powered-By: PHP/8.2.29\x00"), 0600); err != nil {
		t.Fatal(err)
	}
	r := newRuntimeProbeContext(context.Background(), root, nextRuntimeCache(c)).inspectPHP(pd, p, p.Executable)
	if r.build.Version != "8.2.28" || r.build.VersionState == "corroborated" || r.codeState != "exe_replaced" {
		t.Fatal("replacement lost old executable identity", r)
	}
}

func TestPHPCollectorRejectsChangedStartIdentity(t *testing.T) {
	dir, root, pd, _ := phpProbeFixture(t, "\x7fELFtestX-Powered-By: PHP/8.2.28\x00", "8.2.28", "8.2.28")
	// inspectProcess resolves an executable link before pinning its local evidence.
	if err := os.Remove(filepath.Join(dir, "proc/42/exe")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("root/opt/php/bin/php", filepath.Join(dir, "proc/42/exe")); err != nil {
		t.Fatal(err)
	}
	stat := func(start string) []byte { return []byte("42 (php) S " + strings.Repeat("0 ", 18) + start + "\n") }
	if err := os.WriteFile(filepath.Join(dir, "proc/42/stat"), stat("123"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := pd.stat(); err != nil {
		t.Fatal(err)
	}
	changed := false
	warn := func(scope, _ string) {
		if scope == "listeners" && !changed {
			changed = true
			if err := os.WriteFile(filepath.Join(dir, "proc/42/stat"), stat("124"), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	_, state := inspectProcess(context.Background(), root, false, 42, "", nil, nil, &processBudgets{}, &scanCache{}, warn)
	if !changed || state != "changed" {
		t.Fatal("collector accepted a changed PID start identity", changed, state)
	}
}

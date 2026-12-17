package inventory

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// These are verified builds of official historical sources, not arbitrary
// binaries discovered by the product. The program only sleeps in an isolated VM.
func TestNativePHPNonListeningRuntime(t *testing.T) {
	if os.Getenv("DONGHUANG_TEST_PHP_RUNTIME_NATIVE") != "1" {
		t.Skip("explicit disposable PHP runtime lab required")
	}
	host, err := os.ReadFile("/etc/hostname")
	if err != nil || strings.TrimSpace(string(host)) != "donghuang-alinux3-lab" {
		t.Fatal("refusing to launch runtime fixtures outside disposable lab")
	}
	for _, fixture := range []struct{ version, sha string }{
		{"8.2.28", "9c6c735dd0bb44b80d8153f45232ecc7307ae3bc99cb8a332b4b4cbd1e79e573"},
		{"8.2.29", "295a13940b4ff13ac5eb74d3834cda1c7cc177c26084924206c8233446e0d925"},
	} {
		t.Run(fixture.version, func(t *testing.T) {
			binary := filepath.Join("/home/devuser/dh-m2-runtime", "stage-"+fixture.version, "opt/dh-m2-runtime/current/bin/php")
			bytes, err := os.ReadFile(binary)
			if err != nil {
				t.Fatal(err)
			}
			sum := sha256.Sum256(bytes)
			if hex.EncodeToString(sum[:]) != fixture.sha {
				t.Fatal("fixture build digest changed; do not execute")
			}
			bytes = nil
			cmd := exec.Command(binary, "-n", "-r", "sleep(180);")
			cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C", "LC_ALL=C"}
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
			deadline := time.Now().Add(5 * time.Second)
			for {
				path, _ := os.Readlink(filepath.Join("/proc", strconv.Itoa(cmd.Process.Pid), "exe"))
				if path == binary {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("fixture did not enter known executable")
				}
				time.Sleep(10 * time.Millisecond)
			}
			s, err := Scan(context.Background(), "/")
			if err != nil {
				t.Fatal(err)
			}
			found := false
			for _, c := range s.RuntimeComponents {
				if c.Executable != binary {
					continue
				}
				found = true
				if c.State != "consistent" || !c.Persistent || c.Ownership != "unowned" || len(c.AssetIDs) != 0 || len(c.Instances) != 1 || len(c.Builds) != 1 {
					t.Fatalf("native non-listener not independently covered: %+v", c)
				}
				build := c.Builds[0]
				if build.Version != fixture.version || build.VersionState != "corroborated" || build.SHA256 != fixture.sha || build.MetadataDigest == "" {
					t.Fatalf("native version evidence mismatch: %+v", build)
				}
				t.Logf("native PHP %s: non-listener, ownership=%s, version_state=%s, binary_sha256=%s, subject=%s", fixture.version, c.Ownership, build.VersionState, build.SHA256, c.SubjectKey)
			}
			if !found {
				t.Fatalf("native PHP CLI missing, collection=%+v warnings=%v", s.RuntimeCollection, s.Warnings)
			}
		})
	}
}

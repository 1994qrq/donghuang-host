//go:build linux

package inventory

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// Unlike extractor fixtures, this executes only explicitly built lab artifacts,
// then runs the product's full inventory collector against /proc and package DB.
func TestNativeM2CNonListeningRuntimeCollector(t *testing.T) {
	if os.Getenv("DONGHUANG_TEST_M2C_COLLECTOR") != "1" {
		t.Skip("isolated prepared lab only")
	}
	host, err := os.Hostname()
	if err != nil || host != "donghuang-alinux3-lab" || os.Geteuid() != 0 {
		t.Fatal("wrong native lab or privileges")
	}
	root := "/home/devuser/dh-m2c"
	for _, tc := range []struct {
		label, component, version, prefix, exe, sha string
		objects                                     int
	}{
		{"python-shared", "python", "3.12.10", "stage-python-3.12.10-shared/opt/dh-m2c/python/current", "python3.12", "b28e54c13ca75899ced5bd620dac1f6216785c952ede6177706b45bf518347bc", 2},
		{"python-static", "python", "3.12.11", "stage-python-3.12.11-static/opt/dh-m2c/python/current", "python3.12", "75048e8fa798a2465ad9cf02c33c2a78707cf4ad94294caf691d1abc7d23898a", 1},
		{"node", "nodejs", "22.16.0", "stage-node-22.16.0", "node", "8142d37c6f2f372ef040419e7a111a6baf17df89f8078d02447d6c639ae20c1d", 1},
	} {
		t.Run(tc.label, func(t *testing.T) {
			prefix := filepath.Join(root, tc.prefix)
			exe := filepath.Join(prefix, "bin", tc.exe)
			f, e := os.Open(exe)
			if e != nil {
				t.Fatal(e)
			}
			h := sha256.New()
			_, e = io.Copy(h, f)
			f.Close()
			if e != nil || hex.EncodeToString(h.Sum(nil)) != tc.sha {
				t.Fatal("fixture checksum mismatch", e)
			}
			start := func() (*exec.Cmd, func()) {
				args := []string{"-c", "import time; print('ready', flush=True); time.sleep(180)"}
				if tc.component == "nodejs" {
					args = []string{"-e", "console.log('ready'); setInterval(()=>{},1000)"}
				}
				cmd := exec.Command(exe, args...)
				cmd.Env = append(os.Environ(), "LD_LIBRARY_PATH="+filepath.Join(prefix, "lib"), "PYTHONHOME="+prefix)
				cmd.Stderr = os.Stderr
				pipe, e := cmd.StdoutPipe()
				if e != nil {
					t.Fatal(e)
				}
				if e = cmd.Start(); e != nil {
					t.Fatal(e)
				}
				stopped := false
				stop := func() {
					if !stopped {
						cmd.Process.Kill()
						cmd.Wait()
						stopped = true
					}
				}
				t.Cleanup(stop)
				ready := make(chan string, 1)
				go func() {
					s := bufio.NewScanner(pipe)
					if s.Scan() {
						ready <- s.Text()
					} else {
						ready <- ""
					}
				}()
				select {
				case line := <-ready:
					if line != "ready" {
						t.Fatal("fixture failed to start")
					}
				case <-time.After(10 * time.Second):
					t.Fatal("fixture startup timeout")
				}
				return cmd, stop
			}
			collector := &Collector{}
			cmd, stop := start()
			for round := 0; round < 2; round++ {
				s, e := collector.Scan(context.Background(), "/")
				if e != nil {
					t.Fatal(e)
				}
				var found *RuntimeComponent
				for i := range s.RuntimeComponents {
					c := &s.RuntimeComponents[i]
					for _, p := range c.Instances {
						if p.PID == cmd.Process.Pid && c.Component == tc.component {
							found = c
						}
					}
				}
				if found == nil {
					t.Fatal("nonlistener missing from product runtime inventory", s.CollectionStatus)
				}
				if len(found.AssetIDs) != 0 || found.Ownership != "unowned" || len(found.Builds) != 1 || found.Builds[0].Version != tc.version || found.Builds[0].VersionState != "corroborated" || len(found.Builds[0].CodeObjects) != tc.objects {
					t.Fatalf("bad collected runtime: %+v", found)
				}
				if round == 0 && !contains(found.Gaps, "clock_history_partial") {
					t.Fatal("invented pre-observation load proof", found.Gaps)
				}
				if round == 1 {
					if !RuntimeGenerationComplete(found.Builds[0], found.Instances[0]) {
						t.Fatalf("new process did not acquire generation proof: %+v", found)
					}
					if tc.component == "python" {
						if found.StandardLibraryState != "unverified" || len(found.Gaps) != 1 || found.Gaps[0] != "python_stdlib_unverified" {
							t.Fatalf("stdlib limitation missing: %+v", found)
						}
					} else if found.State != "consistent" || len(found.Gaps) != 0 {
						t.Fatalf("unexpected runtime gap: %+v", found)
					}
				}
				t.Logf("product-inventory fixture=%s round=%d version=%s code_objects=%d state=%s gaps=%v bytes_read=%d", tc.label, round, found.Builds[0].Version, len(found.Builds[0].CodeObjects), found.State, found.Gaps, s.RuntimeCollection.BytesRead)
				if round == 0 {
					stop()
					time.Sleep(16 * time.Second)
					cmd, stop = start()
				}
			}
			stop()
		})
	}
}

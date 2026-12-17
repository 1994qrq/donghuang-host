//go:build linux

package vuln

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"donghuang/internal/intelligence"
	"donghuang/internal/inventory"
)

var appArtifactHashes = map[string]string{
	"minimist-1.2.5.tgz":                  "a1800ce4d39356e96497bd09a41fad0033a13dd8eeb469008333547505ce4350",
	"minimist-1.2.8.tgz":                  "350a76c115b393c19d24654834261e5dc9f0e8cc5e08f3937fa80140f3e4ce83",
	"urllib3-1.26.5-py2.py3-none-any.whl": "753a0374df26658f99d826cfe40394a686d05985786d946fbe4165b5148f5a7c",
	"urllib3-2.5.0-py3-none-any.whl":      "e6b01673c0fa6a13e374b50871808eb3bf7046c4b125b216f6bf1cc604cff0dc",
}

func appNativeArtifact(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("/home/devuser/dh-m2d/artifacts", name))
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(b)
	if hex.EncodeToString(h[:]) != appArtifactHashes[name] {
		t.Fatal("fixture artifact checksum mismatch", name)
	}
	return b
}

func appNativeExtract(t *testing.T, data []byte, destination string, wheel bool) {
	t.Helper()
	total, files := int64(0), 0
	put := func(name string, reader io.Reader, size int64) {
		if !wheel {
			name = strings.TrimPrefix(name, "package/")
		}
		if name == "" || name == "package" {
			return
		}
		if filepath.IsAbs(name) || filepath.Clean(name) != name || strings.Contains(name, "..") || strings.ContainsAny(name, "\\\x00") || size > 2<<20 || size < 0 {
			t.Fatal("invalid fixture member")
		}
		total += size
		files++
		if total > 8<<20 || files > 512 {
			t.Fatal("fixture extraction budget")
		}
		file := filepath.Join(destination, name)
		if err := os.MkdirAll(filepath.Dir(file), 0755); err != nil {
			t.Fatal(err)
		}
		f, err := os.OpenFile(file, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0644)
		if err != nil {
			t.Fatal(err)
		}
		n, err := io.Copy(f, io.LimitReader(reader, size+1))
		f.Close()
		if err != nil || n != size {
			t.Fatal("fixture member read", err, n, size)
		}
	}
	if wheel {
		z, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
		if err != nil {
			t.Fatal(err)
		}
		for _, file := range z.File {
			if file.FileInfo().IsDir() {
				continue
			}
			if !file.Mode().IsRegular() {
				t.Fatal("fixture link rejected")
			}
			r, e := file.Open()
			if e != nil {
				t.Fatal(e)
			}
			put(file.Name, r, int64(file.UncompressedSize64))
			r.Close()
		}
	} else {
		gz, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		defer gz.Close()
		tr := tar.NewReader(gz)
		for {
			header, e := tr.Next()
			if e == io.EOF {
				break
			}
			if e != nil {
				t.Fatal(e)
			}
			if header.Typeflag == tar.TypeDir {
				continue
			}
			if header.Typeflag != tar.TypeReg {
				t.Fatal("fixture archive link rejected")
			}
			put(header.Name, tr, header.Size)
		}
	}
}

func TestNativeApplicationEnvironmentLifecycle(t *testing.T) {
	if os.Getenv("DONGHUANG_TEST_APP_LIFECYCLE") != "1" {
		t.Skip("explicit prepared isolated lab only")
	}
	host, _ := os.Hostname()
	if host != "donghuang-alinux3-lab" || os.Geteuid() != 0 {
		t.Fatal("wrong isolated host or privileges")
	}
	output := os.Getenv("DONGHUANG_APP_LIFECYCLE_OUTPUT")
	if !strings.HasPrefix(output, "/home/devuser/dh-m2d/app-lifecycle-") || filepath.Clean(output) != output {
		t.Fatal("dedicated output required")
	}
	if err := os.Mkdir(output, 0700); err != nil {
		t.Fatal("preserve previous evidence", err)
	}
	node := "/home/devuser/dh-m2c/stage-node-22.16.0/bin/node"
	pythonPrefix := "/home/devuser/dh-m2c/stage-python-3.12.10-shared/opt/dh-m2c/python/current"
	python := filepath.Join(pythonPrefix, "bin/python3.12")
	for executable, want := range map[string]string{node: "8142d37c6f2f372ef040419e7a111a6baf17df89f8078d02447d6c639ae20c1d", python: "b28e54c13ca75899ced5bd620dac1f6216785c952ede6177706b45bf518347bc"} {
		f, e := os.Open(executable)
		if e != nil {
			t.Fatal(e)
		}
		h := sha256.New()
		_, e = io.Copy(h, f)
		f.Close()
		if e != nil || hex.EncodeToString(h.Sum(nil)) != want {
			t.Fatal("untrusted prepared interpreter fixture")
		}
	}
	nodeA, nodeB, pyA := filepath.Join(output, "node-a"), filepath.Join(output, "node-b"), filepath.Join(output, "python-a")
	for _, dir := range []string{nodeA, nodeB, filepath.Join(pyA, "bin"), filepath.Join(pyA, "lib/python3.12/site-packages"), filepath.Join(output, "old-artifacts")} {
		if err := os.MkdirAll(dir, 0755); err != nil {
			t.Fatal(err)
		}
	}
	installNode := func(root, version, label string) {
		target := filepath.Join(root, "node_modules/minimist")
		if _, err := os.Stat(target); err == nil {
			if e := os.Rename(target, filepath.Join(output, "old-artifacts", label)); e != nil {
				t.Fatal(e)
			}
		}
		appNativeExtract(t, appNativeArtifact(t, "minimist-"+version+".tgz"), target, false)
		lock := fmt.Sprintf(`{"lockfileVersion":3,"packages":{"node_modules/minimist":{"version":%q,"resolved":%q}}}`, version, "https://registry.npmjs.org/minimist/-/minimist-"+version+".tgz")
		if err := os.WriteFile(filepath.Join(root, "package-lock.json"), []byte(lock), 0644); err != nil {
			t.Fatal(err)
		}
	}
	installPython := func(version, label string) {
		target := filepath.Join(pyA, "lib/python3.12/site-packages")
		if _, err := os.Stat(filepath.Join(target, "urllib3")); err == nil {
			if e := os.Rename(target, filepath.Join(output, "old-artifacts", label)); e != nil {
				t.Fatal(e)
			}
		}
		name := "urllib3-" + version + "-py3-none-any.whl"
		if version == "1.26.5" {
			name = "urllib3-1.26.5-py2.py3-none-any.whl"
		}
		appNativeExtract(t, appNativeArtifact(t, name), target, true)
	}
	installNode(nodeA, "1.2.5", "node-a-original")
	installNode(nodeB, "1.2.5", "node-b-original")
	installPython("1.26.5", "python-original")
	if err := os.Symlink(python, filepath.Join(pyA, "bin/python3.12")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pyA, "pyvenv.cfg"), []byte("home = "+filepath.Join(pythonPrefix, "bin")+"\nversion = 3.12.10\ninclude-system-site-packages = false\n"), 0644); err != nil {
		t.Fatal(err)
	}
	start := func(kind, root string) (*exec.Cmd, func()) {
		executable, args := node, []string{"-e", "console.log('ready');setInterval(()=>{},1000)"}
		if kind == "python" {
			executable = filepath.Join(root, "bin/python3.12")
			args = []string{"-I", "-c", fmt.Sprintf("import sys,time; assert sys.prefix == %q, sys.prefix; print('ready',flush=True); time.sleep(1800)", root)}
		}
		cmd := exec.Command(executable, args...)
		cmd.Dir = root
		cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C", "LD_LIBRARY_PATH=" + filepath.Join(pythonPrefix, "lib")}
		cmd.Stderr = os.Stderr
		pipe, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err = cmd.Start(); err != nil {
			t.Fatal(err)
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
			scanner := bufio.NewScanner(pipe)
			if scanner.Scan() {
				ready <- scanner.Text()
			} else {
				ready <- ""
			}
		}()
		select {
		case line := <-ready:
			if line != "ready" {
				t.Fatal("prepared fixture failed", kind, line)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("fixture start timeout")
		}
		return cmd, stop
	}
	_, stopNode := start("node", nodeA)
	_, stopOther := start("node", nodeB)
	defer stopOther()
	_, stopPython := start("python", pyA)
	collector := &inventory.Collector{}
	engine := New(filepath.Join(output, "engine"))
	defer engine.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()
	previous := Empty()
	last := time.Time{}
	selected := map[string]map[string]bool{}
	subjects := map[string]string{}
	for _, stage := range []string{"01-before", "02-upgraded-old-alive", "03-restarted"} {
		if stage == "02-upgraded-old-alive" {
			installNode(nodeA, "1.2.8", "node-a-upgraded-backup")
			installPython("2.5.0", "python-upgraded-backup")
		}
		if stage == "03-restarted" {
			stopNode()
			stopPython()
			_, stopNode = start("node", nodeA)
			_, stopPython = start("python", pyA)
		}
		if delay := time.Until(last.Add(16 * time.Second)); delay > 0 {
			time.Sleep(delay)
		}
		s, err := collector.Scan(ctx, "/")
		if err != nil {
			t.Fatal(err)
		}
		last = s.CollectedAt
		out := engine.Scan(ctx, s, previous, Options{Enabled: true, Online: true, FeedDoHFallback: true}, intelligence.Provider{}, false, nil, func(message string) { t.Log(stage, message) })
		for name, value := range map[string]any{stage + "-inventory.private.json": s, stage + "-vulnerabilities.private.json": out} {
			b, e := json.Marshal(value)
			if e != nil {
				t.Fatal(e)
			}
			f, e := os.OpenFile(filepath.Join(output, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
			if e != nil {
				t.Fatal(e)
			}
			_, e = f.Write(b)
			f.Close()
			if e != nil {
				t.Fatal(e)
			}
		}
		for label, root := range map[string]string{"node-a": nodeA, "node-b": nodeB, "python-a": pyA} {
			matches := []Finding{}
			var env *inventory.AppEnvironment
			for i := range s.AppEnvironments {
				e := &s.AppEnvironments[i]
				if e.Path == filepath.Join(root, "node_modules") || e.Path == filepath.Join(root, "lib/python3.12/site-packages") {
					env = e
					break
				}
			}
			if env == nil || env.PositionState != "complete" {
				t.Fatal("actual nonlistener environment missing/incomplete", label, env, s.AppCollection)
			}
			for _, a := range env.Associations {
				if len(a.AssetIDs) > 0 {
					t.Fatal("nonlistener invented listener association")
				}
			}
			for _, f := range out.Findings {
				if containsString(f.AppEnvironmentIDs, env.ID) && (f.Component == "minimist" || f.Component == "urllib3") {
					matches = append(matches, f)
				}
			}
			if len(matches) == 0 {
				t.Fatal("real OSV returned no fixture findings", label)
			}
			if subjects[label] == "" {
				subjects[label] = matches[0].AppInstallationID
			}
			for _, f := range matches {
				if f.AppInstallationID != subjects[label] {
					t.Fatal("install subject changed", label)
				}
			}
			if stage == "01-before" {
				selected[label] = map[string]bool{}
				for _, f := range matches {
					if f.DiskAssessment == "affected" {
						selected[label][f.Vulnerability] = true
					}
				}
				if len(selected[label]) == 0 {
					t.Fatal("no real positive version matches", label)
				}
			}
			if stage != "01-before" && label != "node-b" {
				excluded := 0
				for _, f := range matches {
					if selected[label][f.Vulnerability] && f.DiskAssessment == "not_affected" {
						excluded++
						if f.Status == "not_affected" {
							t.Fatal("metadata exclusion became whole-app repair")
						}
						if stage == "02-upgraded-old-alive" && f.RuntimeAssessment != "stale" {
							t.Fatal("old process obligation lost", label, f.ID)
						}
					}
				}
				if excluded == 0 {
					t.Fatal("no prior issue deterministically excluded after package upgrade", label)
				}
			}
			if label == "node-b" {
				for id := range selected[label] {
					found := false
					for _, f := range matches {
						found = found || f.Vulnerability == id && f.DiskAssessment == "affected"
					}
					if !found {
						t.Fatal("sibling upgrade cleared unchanged installation", id)
					}
				}
			}
			t.Logf("real application stage=%s subject=%s package=%s findings=%d position=%s", stage, label, subjects[label], len(matches), env.PositionState)
		}
		previous = out
	}
	stopNode()
	stopPython()
}

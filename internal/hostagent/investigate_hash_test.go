package hostagent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestInvestigationLargeBinaryComputesFullFingerprint(t *testing.T) {
	a, _ := newConfiguredAgent(t)
	root := t.TempDir()
	a.sensorRoot = root
	file, err := os.Create(filepath.Join(root, "php-fpm"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = file.Write([]byte("\x7fELF")); err != nil {
		t.Fatal(err)
	}
	if err = file.Truncate(59546424); err != nil {
		t.Fatal(err)
	}
	file.Close()
	f, err := os.Open(filepath.Join(root, "php-fpm"))
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		t.Fatal(err)
	}
	f.Close()
	want := hex.EncodeToString(h.Sum(nil))
	for _, tool := range []string{"read_file", "file_info"} {
		result, check := a.runCheck(checkRequest{Tool: tool, Path: "/php-fpm"}, newAliaser(nil, nil))
		if check.Failed || result["sha256_state"] != "complete" || result["sha256"] != want || strings.Contains(check.Result, "未计算 SHA256") {
			t.Fatalf("%s: %+v %+v", tool, result, check)
		}
	}
}

func TestInvestigationFileHashRejectsChangedOrPartialIdentity(t *testing.T) {
	root := t.TempDir()
	name := filepath.Join(root, "binary")
	if err := os.WriteFile(name, []byte("abcd"), 0600); err != nil {
		t.Fatal(err)
	}
	fs, err := os.OpenRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	defer fs.Close()
	info, err := fs.Lstat("binary")
	if err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256([]byte("abcd"))
	if got := fileHash(fs, "/binary", info, 4); got != hex.EncodeToString(want[:]) {
		t.Fatal("stable file digest", got)
	}
	if err := os.WriteFile(name, []byte("abcdefghi"), 0600); err != nil {
		t.Fatal(err)
	}
	if got := fileHash(fs, "/binary", info, 4); got != "" {
		t.Fatal("partial digest accepted", got)
	}
	newInfo, _ := fs.Lstat("binary")
	if err := os.Rename(name, name+".old"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, []byte("abcdefghi"), 0600); err != nil {
		t.Fatal(err)
	}
	if got := fileHash(fs, "/binary", newInfo, 32); got != "" {
		t.Fatal("replacement identity accepted", got)
	}
}

func TestInvestigationSecretFileInfoWithholdsFingerprint(t *testing.T) {
	a, _ := newConfiguredAgent(t)
	root := t.TempDir()
	a.sensorRoot = root
	if err := os.MkdirAll(filepath.Join(root, "etc"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "etc/shadow"), []byte("fixture-private-value"), 0600); err != nil {
		t.Fatal(err)
	}
	result, check := a.runCheck(checkRequest{Tool: "file_info", Path: "/etc/shadow"}, newAliaser(nil, nil))
	if check.Failed || result["sha256_state"] != "withheld" || result["sha256"] != nil {
		t.Fatal(result, check)
	}
}

func TestInvestigationOriginalSecretDirectoryAliasIsWithheld(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("absolute root-relative directory symlink requires Linux")
	}
	a, _ := newConfiguredAgent(t)
	root := t.TempDir()
	a.sensorRoot = root
	for _, dir := range []string{"home/operator", "public"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "public/region"), []byte("private-configuration"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/public", filepath.Join(root, "home/operator/.aws")); err != nil {
		t.Fatal(err)
	}
	result, check := a.runCheck(checkRequest{Tool: "file_info", Path: "/home/operator/.aws/region"}, newAliaser(nil, nil))
	if check.Failed || result["sha256_state"] != "withheld" || result["sha256"] != nil {
		t.Fatal(result, check)
	}
}

func TestInvestigationFileHashRejectsSameSizeRewriteWithRestoredMtime(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("requires native inode-change time")
	}
	root := t.TempDir()
	name := filepath.Join(root, "binary")
	if err := os.WriteFile(name, []byte("abcd"), 0600); err != nil {
		t.Fatal(err)
	}
	fs, err := os.OpenRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	defer fs.Close()
	before, err := fs.Lstat("binary")
	if err != nil {
		t.Fatal(err)
	}
	_, beforeChange := sensorFileOwner(before)
	deadline := time.Now().Add(2 * time.Second)
	var after os.FileInfo
	for {
		if err := os.WriteFile(name, []byte("wxyz"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(name, before.ModTime(), before.ModTime()); err != nil {
			t.Fatal(err)
		}
		after, err = fs.Lstat("binary")
		if err != nil {
			t.Fatal(err)
		}
		_, changed := sensorFileOwner(after)
		if !changed.Equal(beforeChange) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("fixture could not observe a changed inode timestamp")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !os.SameFile(before, after) || before.Size() != after.Size() || !before.ModTime().Equal(after.ModTime()) {
		t.Fatal("fixture did not preserve inode, size and mtime")
	}
	if got := fileHash(fs, "/binary", before, 32); got != "" {
		t.Fatal("ctime-changing rewrite accepted", got)
	}
	if got := hashFileContext(context.Background(), fs, "/binary", before, nil); got.State != "changed" || got.Sum != "" {
		t.Fatal("streaming hash accepted ctime-changing rewrite", got)
	}
}

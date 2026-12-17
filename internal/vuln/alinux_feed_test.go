package vuln

import (
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func alinuxTestBundle(t *testing.T) ([]byte, []byte, alinuxRepoEntry) {
	t.Helper()
	plain := []byte(`<updates>` + alinuxTestUpdate("ALINUX3-SA-2099:0001", "security", "Alibaba Cloud Linux 3", alinuxTestRef, alinuxTestPackage) + `</updates>`)
	var buffer bytes.Buffer
	writer := gzip.NewWriter(&buffer)
	if _, err := writer.Write(plain); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	compressed := buffer.Bytes()
	entry := alinuxRepoEntry{Type: "updateinfo", Checksum: alinuxChecksum{Type: "sha256", Value: hash(compressed)}, OpenChecksum: alinuxChecksum{Type: "sha256", Value: hash(plain)}, Size: int64(len(compressed)), Timestamp: time.Now().Unix()}
	entry.Location.Href = "repodata/" + entry.Checksum.Value + "-updateinfo.xml.gz"
	return plain, compressed, entry
}

func alinuxTestIndex(entry alinuxRepoEntry) []byte {
	return []byte(fmt.Sprintf(`<repomd xmlns="http://linux.duke.edu/metadata/repo"><data type="updateinfo"><checksum type="%s">%s</checksum><open-checksum type="%s">%s</open-checksum><location href="%s"/><size>%d</size><open-size>%d</open-size><timestamp>%d</timestamp></data></repomd>`, entry.Checksum.Type, entry.Checksum.Value, entry.OpenChecksum.Type, entry.OpenChecksum.Value, entry.Location.Href, entry.Size, entry.OpenSize, entry.Timestamp))
}

func TestAlinuxSourceIndexAndExpansionVerification(t *testing.T) {
	plain, compressed, entry := alinuxTestBundle(t)
	for _, sized := range []bool{false, true} {
		item := entry
		if sized {
			item.OpenSize = int64(len(plain))
		}
		parsed, err := parseAlinuxRepoMetadata(alinuxTestIndex(item))
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(t.TempDir(), "updateinfo.gz")
		if err := os.WriteFile(path, compressed, 0600); err != nil {
			t.Fatal(err)
		}
		rows, _, err := validateAlinuxPayload(context.Background(), path, parsed, nil)
		if err != nil || len(rows) != 1 {
			t.Fatal(rows, err)
		}
	}
}

func TestAlinuxRejectsSourceChainViolations(t *testing.T) {
	_, compressed, base := alinuxTestBundle(t)
	for _, name := range []string{"traversal", "foreign_url", "different_filename_hash", "sha1", "huge", "huge_open", "duplicate", "trailing", "directive"} {
		t.Run(name, func(t *testing.T) {
			entry := base
			switch name {
			case "traversal":
				entry.Location.Href = "../updateinfo.xml.gz"
			case "foreign_url":
				entry.Location.Href = "https://example.invalid/updateinfo.xml.gz"
			case "different_filename_hash":
				entry.Location.Href = "repodata/" + strings.Repeat("0", 64) + "-updateinfo.xml.gz"
			case "sha1":
				entry.Checksum.Type = "sha1"
			case "huge":
				entry.Size = alinuxCompressedLimit + 1
			case "huge_open":
				entry.OpenSize = alinuxXMLLimit + 1
			}
			body := alinuxTestIndex(entry)
			if name == "duplicate" {
				root := `<repomd xmlns="http://linux.duke.edu/metadata/repo">`
				record := strings.TrimSuffix(strings.TrimPrefix(string(body), root), `</repomd>`)
				body = []byte(root + record + record + `</repomd>`)
			}
			if name == "trailing" {
				body = append(body, body...)
			}
			if name == "directive" {
				body = append([]byte(`<!DOCTYPE repomd>`), body...)
			}
			if _, err := parseAlinuxRepoMetadata(body); err == nil {
				t.Fatal("invalid source chain accepted")
			}
		})
	}
	for _, name := range []string{"compressed_hash", "expanded_hash", "short_open", "truncated_gzip"} {
		t.Run(name, func(t *testing.T) {
			entry := base
			data := append([]byte{}, compressed...)
			switch name {
			case "compressed_hash":
				entry.Checksum.Value = strings.Repeat("0", 64)
			case "expanded_hash":
				entry.OpenChecksum.Value = strings.Repeat("0", 64)
			case "short_open":
				entry.OpenSize = 8
			case "truncated_gzip":
				data = data[:len(data)-5]
				entry.Size = int64(len(data))
				entry.Checksum.Value = hash(data)
			}
			path := filepath.Join(t.TempDir(), "updateinfo.gz")
			if err := os.WriteFile(path, data, 0600); err != nil {
				t.Fatal(err)
			}
			rows, _, err := validateAlinuxPayload(context.Background(), path, entry, nil)
			if err == nil || rows != nil {
				t.Fatal("unverified payload produced records", rows, err)
			}
		})
	}
}

func TestAlinuxAllowlistOnlyAdmitsVerifiedRepositoryPaths(t *testing.T) {
	good := []string{alinuxUpdatesBase + "repodata/repomd.xml", alinuxUpdatesBase + "repodata/" + strings.Repeat("a", 64) + "-updateinfo.xml.gz"}
	bad := []string{"http://mirrors.aliyun.com/alinux/3/updates/x86_64/repodata/repomd.xml", alinuxUpdatesBase + "repodata/../secret", alinuxUpdatesBase + "repodata/repomd.xml?redirect=evil", strings.Replace(good[0], "x86_64", "aarch64", 1), "https://mirrors.aliyun.com/ubuntu/", strings.Replace(good[0], "repodata/", "repodata%2f", 1)}
	for _, u := range good {
		if !AllowedURL(u) {
			t.Fatal("valid source rejected", u)
		}
	}
	for _, u := range bad {
		if AllowedURL(u) {
			t.Fatal("unverified source accepted", u)
		}
	}
}

// Uses a locally saved official corpus, never a network download during unit tests.
func TestOfficialAlinuxSourceChain(t *testing.T) {
	dir := os.Getenv("DONGHUANG_TEST_ALINUX_BUNDLE")
	if dir == "" {
		t.Skip("official repomd/updateinfo corpus not configured")
	}
	index, err := os.ReadFile(filepath.Join(dir, "repomd.xml"))
	if err != nil {
		t.Fatal(err)
	}
	entry, err := parseAlinuxRepoMetadata(index)
	if err != nil {
		t.Fatal(err)
	}
	rows, stats, err := validateAlinuxPayload(context.Background(), filepath.Join(dir, "updateinfo.xml.gz"), entry, nil)
	if err != nil || len(rows) == 0 {
		t.Fatal("official compressed/expanded chain rejected", stats, err)
	}
	t.Logf("official compressed=%d sha256=%s updates=%d retained=%d", entry.Size, entry.Checksum.Value, stats.Updates, len(rows))
}

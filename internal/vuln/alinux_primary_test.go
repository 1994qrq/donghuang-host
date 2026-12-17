package vuln

import (
	"bytes"
	"compress/gzip"
	"context"
	"donghuang/internal/inventory"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func primaryFixture() (string, inventory.Package) {
	p := inventory.Package{Name: "example", Version: "0:1.0-1.al8", Architecture: "x86_64", Source: "example", SourceRPM: "example-1.0-1.al8.src.rpm", BuildTime: 100, InstalledSize: 1000}
	row := `<package type="rpm"><name>example</name><arch>x86_64</arch><version epoch="0" ver="1.0" rel="1.al8"/><checksum type="sha256">` + strings.Repeat("a", 64) + `</checksum><time build="100"/><size installed="1000"/><format><rpm:sourcerpm>example-1.0-1.al8.src.rpm</rpm:sourcerpm></format></package>`
	return `<metadata xmlns="` + primaryNamespace + `" xmlns:rpm="` + rpmNamespace + `" packages="1">` + row + `</metadata>`, p
}

func TestAlinuxPrimaryMatchesBuildIdentityNotNameAlone(t *testing.T) {
	xml, p := primaryFixture()
	for _, field := range []string{"valid", "build", "size", "source", "arch", "version"} {
		t.Run(field, func(t *testing.T) {
			changed := p
			switch field {
			case "build":
				changed.BuildTime++
			case "size":
				changed.InstalledSize++
			case "source":
				changed.SourceRPM = "example-1.0-1.al8.other.src.rpm"
			case "arch":
				changed.Architecture = "i686"
			case "version":
				changed.Version = "0:1.0-2.al8"
			}
			got, err := parseAlinuxPrimary(context.Background(), strings.NewReader(xml), []inventory.Package{changed})
			if err != nil {
				t.Fatal(err)
			}
			if (len(got) == 1) != (field == "valid") {
				t.Fatal(field, got)
			}
		})
	}
}

func TestAlinuxPrimaryDiscardsAllOnBrokenChecksumOrTail(t *testing.T) {
	xml, p := primaryFixture()
	for _, mode := range []string{"valid", "open_hash", "compressed_hash", "truncated", "extra_root", "directive"} {
		t.Run(mode, func(t *testing.T) {
			plain := xml
			if mode == "truncated" {
				plain = strings.TrimSuffix(plain, "</metadata>")
			}
			if mode == "extra_root" {
				plain += xml
			}
			if mode == "directive" {
				plain = "<!DOCTYPE metadata>" + plain
			}
			var b bytes.Buffer
			w := gzip.NewWriter(&b)
			w.Write([]byte(plain))
			w.Close()
			entry := alinuxRepoEntry{Size: int64(b.Len()), OpenSize: int64(len(plain)), Checksum: alinuxChecksum{Type: "sha256", Value: hash(b.Bytes())}, OpenChecksum: alinuxChecksum{Type: "sha256", Value: hash([]byte(plain))}}
			if mode == "open_hash" {
				entry.OpenChecksum.Value = strings.Repeat("0", 64)
			}
			if mode == "compressed_hash" {
				entry.Checksum.Value = strings.Repeat("0", 64)
			}
			file := filepath.Join(t.TempDir(), "primary.gz")
			if err := os.WriteFile(file, b.Bytes(), 0600); err != nil {
				t.Fatal(err)
			}
			got, err := validateAlinuxPrimary(context.Background(), file, entry, []inventory.Package{p})
			if mode == "valid" {
				if err != nil || len(got) != 1 {
					t.Fatal(got, err)
				}
			} else if err == nil || got != nil {
				t.Fatal("partial origins escaped integrity validation", got, err)
			}
		})
	}
}

func TestOfficialAlinuxPrimaryIdentityCoverage(t *testing.T) {
	dir := os.Getenv("DONGHUANG_TEST_ALINUX_BUNDLE")
	inventoryPath := os.Getenv("DONGHUANG_TEST_ALINUX_INVENTORY")
	if dir == "" || inventoryPath == "" {
		t.Skip("official corpus and native inventory not configured")
	}
	raw, err := os.ReadFile(inventoryPath)
	if err != nil {
		t.Fatal(err)
	}
	var s inventory.Snapshot
	if err = json.Unmarshal(raw, &s); err != nil || len(s.Packages) == 0 {
		t.Fatal("native package inventory absent", err)
	}
	seen := map[string]bool{}
	for _, repo := range []string{"os", "updates"} {
		file := "repomd.xml"
		if repo == "os" {
			file = "baseos-repomd.xml"
		}
		raw, err := os.ReadFile(filepath.Join(dir, file))
		if err != nil {
			t.Fatal(err)
		}
		entry, err := parseAlinuxRepoEntry(raw, "primary")
		if err != nil {
			t.Fatal(err)
		}
		origins, err := validateAlinuxPrimary(context.Background(), filepath.Join(dir, repo+"-primary.xml.gz"), entry, s.Packages)
		if err != nil {
			t.Fatal(err)
		}
		for key, origin := range origins {
			if !origin.Ambiguous {
				seen[key] = true
			}
		}
		t.Logf("official repository=%s exact_build_members=%d compressed_bytes=%d", repo, len(origins), entry.Size)
	}
	if len(seen) == 0 {
		t.Fatal("official repositories matched no native build")
	}
	t.Logf("official exact builds=%d native installed=%d", len(seen), len(s.Packages))
}

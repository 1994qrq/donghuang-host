package vuln

import (
	"bytes"
	"compress/gzip"
	"context"
	"donghuang/internal/inventory"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func kernelPrimaryFixture() (string, inventory.Package, []AlinuxAdvisory) {
	xml, p := primaryFixture()
	xml = strings.ReplaceAll(xml, "example-1.0-1.al8.src.rpm", "kernel-1.0-1.al8.src.rpm")
	xml = strings.ReplaceAll(xml, "<name>example</name>", "<name>kernel-core</name>")
	xml = strings.Replace(xml, "<format>", `<location href="Packages/k/kernel-core-1.0-1.al8.x86_64.rpm"/><format>`, 1)
	p.Name, p.Source, p.SourceRPM = "kernel-core", "kernel", "kernel-1.0-1.al8.src.rpm"
	p.Vendor, p.Signature = "Alibaba Cloud", "RSA/SHA256, Key ID 53fe0598cac33616"
	rows := []AlinuxAdvisory{{ID: "ALINUX3-SA-2099:0001", Type: "security", Release: "Alibaba Cloud Linux 3", CVEs: []string{"CVE-2099-1234"}, Packages: []AlinuxPackage{{Name: p.Name, Epoch: "0", Version: "1.0", Release: "1.al8", Arch: "x86_64", Filename: "kernel-core-1.0-1.al8.x86_64.rpm"}}}}
	return xml, p, rows
}

func TestAlinuxKernelPrimaryMatchesOnlyKernelAndExactThresholdFile(t *testing.T) {
	xml, p, rows := kernelPrimaryFixture()
	for _, mode := range []string{"valid", "other_source", "different_filename", "foreign_location"} {
		t.Run(mode, func(t *testing.T) {
			body := xml
			switch mode {
			case "other_source":
				body = strings.ReplaceAll(body, "kernel-1.0-1.al8.src.rpm", "third-party-1.0-1.al8.src.rpm")
			case "different_filename":
				body = strings.ReplaceAll(body, "Packages/k/kernel-core-1.0-1.al8.x86_64.rpm", "Packages/k/unrelated.rpm")
			case "foreign_location":
				body = strings.ReplaceAll(body, "Packages/k/kernel-core-1.0-1.al8.x86_64.rpm", "https://example.invalid/kernel-core-1.0-1.al8.x86_64.rpm")
			}
			packages, request := kernelRequest([]inventory.Package{p}, rows)
			data, err := parseAlinuxPrimaryData(context.Background(), strings.NewReader(body), packages, request)
			if err != nil {
				t.Fatal(err)
			}
			if mode == "valid" {
				if len(data.Origins) != 1 || len(data.Thresholds) != 1 {
					t.Fatal(data)
				}
			} else if len(data.Thresholds) != 0 {
				t.Fatal("invalid threshold filename accepted", data)
			}
			if mode == "other_source" && len(data.Origins) != 0 {
				t.Fatal("another source family admitted")
			}
		})
	}
}

type kernelCatalogTransport struct{ bodies map[string][]byte }

func (t kernelCatalogTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	b, ok := t.bodies[r.URL.Path]
	status := 200
	if !ok {
		status = 404
	}
	return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(b)), ContentLength: int64(len(b)), Request: r}, nil
}

func TestAlinuxKernelDerivedCacheIncludesAdvisoryAndThresholdInputs(t *testing.T) {
	xml, p, rows := kernelPrimaryFixture()
	var buffer bytes.Buffer
	z := gzip.NewWriter(&buffer)
	z.Write([]byte(xml))
	z.Close()
	entry := alinuxRepoEntry{Type: "primary", Checksum: alinuxChecksum{Type: "sha256", Value: hash(buffer.Bytes())}, OpenChecksum: alinuxChecksum{Type: "sha256", Value: hash([]byte(xml))}, Size: int64(buffer.Len()), OpenSize: int64(len(xml)), Timestamp: time.Now().Unix()}
	entry.Location.Href = "repodata/" + entry.Checksum.Value + "-primary.xml.gz"
	index := strings.Replace(string(alinuxTestIndex(entry)), `type="updateinfo"`, `type="primary"`, 1)
	base := "/alinux/3/plus/x86_64/"
	f := Fetcher{Dir: t.TempDir(), Client: &http.Client{Transport: kernelCatalogTransport{map[string][]byte{base + "repodata/repomd.xml": []byte(index), base + entry.Location.Href: buffer.Bytes()}}}}
	call := func(adSHA string, ads []AlinuxAdvisory, wantCached bool, wantThresholds int) {
		t.Helper()
		origins, proofs, sources, err := f.AlinuxKernelOrigins(context.Background(), []inventory.Package{p}, ads, adSHA)
		if err != nil || len(origins) != 1 || len(proofs) != wantThresholds {
			t.Fatal(origins, proofs, err)
		}
		last := sources[len(sources)-1]
		if strings.Contains(last.Detail, "派生缓存命中=true") != wantCached {
			t.Fatal("unexpected cache decision", last.Detail)
		}
		for _, proof := range proofs {
			if proof.SourceSHA256 != entry.Checksum.Value {
				t.Fatal("threshold provenance not bound", proof)
			}
		}
	}
	call("ad-one", rows, false, 1)
	call("ad-one", rows, true, 1)
	call("ad-two", rows, false, 1)
	rows[0].Packages = append([]AlinuxPackage{}, rows[0].Packages...)
	rows[0].Packages[0].Filename = "kernel-core-1.0-2.al8.x86_64.rpm"
	rows[0].Packages[0].Release = "2.al8"
	call("ad-two", rows, false, 0)
	packages, request := kernelRequest([]inventory.Package{p}, rows)
	key := kernelDerivedKey(entry, packages, request, "ad-two")
	cache := filepath.Join(f.Dir, "derived-"+key+".json")
	if err := os.WriteFile(cache, []byte(`{"broken":true}`), 0600); err != nil {
		t.Fatal(err)
	}
	call("ad-two", rows, false, 0)
}

func TestAlinuxPlusKernelRequiresSameBranchAndVerifiedFix(t *testing.T) {
	_, p, rows := kernelPrimaryFixture()
	s := inventory.Snapshot{OS: map[string]string{"ID": "alinux", "VERSION_ID": "3"}, Packages: []inventory.Package{p}}
	src := Source{State: "ready", SHA256: strings.Repeat("a", 64), Retrieved: time.Now()}
	sha := strings.Repeat("c", 64)
	origins := map[string]AlinuxOrigin{alinuxPackageKey(p): {PackageSHA256: strings.Repeat("b", 64), SourceHashes: []string{sha}, Repositories: []string{"plus-kernel"}}}
	for _, mode := range []string{"matched", "missing", "conflict", "other_branch", "other_release_scheme"} {
		t.Run(mode, func(t *testing.T) {
			ad := rows[0]
			ad.Packages = append([]AlinuxPackage{}, ad.Packages...)
			if mode == "other_branch" {
				ad.Packages[0].Version = "2.0"
			}
			if mode == "other_release_scheme" {
				ad.Packages[0].Release = "1.vendor.al8"
			}
			key := kernelThresholdKey(ad.Packages[0].Name, ad.Packages[0].EVR(), ad.Packages[0].Arch, ad.Packages[0].Filename)
			proofs := map[string]AlinuxThresholdProof{key: {PackageSHA256: strings.Repeat("d", 64), SourceSHA256: sha, SourcePackage: "kernel"}}
			if mode == "missing" {
				proofs = nil
			}
			if mode == "conflict" {
				proof := proofs[key]
				proof.Ambiguous = true
				proofs[key] = proof
			}
			f, _, err := Alinux(context.Background(), []AlinuxAdvisory{ad}, src, s, origins, AlinuxMatchOptions{OriginComplete: true, KernelCatalogComplete: true, KernelThresholds: proofs})
			if err != nil || len(f) != 1 {
				t.Fatal(f, err)
			}
			if (f[0].Status == "not_affected") != (mode == "matched") {
				t.Fatal("unproved kernel fix accepted", mode, f[0])
			}
			if (mode == "other_branch" || mode == "other_release_scheme") && f[0].Fixed != "" {
				t.Fatal("suggested another branch fix", f[0])
			}
		})
	}
}

func TestOfficialAlinuxPlusKernelPrimary(t *testing.T) {
	dir, invFile := os.Getenv("DONGHUANG_TEST_ALINUX_BUNDLE"), os.Getenv("DONGHUANG_TEST_ALINUX_INVENTORY")
	if dir == "" || invFile == "" {
		t.Skip("official corpus and native inventory not configured")
	}
	var s inventory.Snapshot
	raw, err := os.ReadFile(invFile)
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(raw, &s); err != nil {
		t.Fatal(err)
	}
	xml, err := os.Open(filepath.Join(dir, "updateinfo.xml"))
	if err != nil {
		t.Fatal(err)
	}
	defer xml.Close()
	rows, _, err := ParseAlinuxUpdateInfo(context.Background(), xml, nil)
	if err != nil {
		t.Fatal(err)
	}
	packages, request := kernelRequest(s.Packages, rows)
	raw, err = os.ReadFile(filepath.Join(dir, "plus-repomd.xml"))
	if err != nil {
		t.Fatal(err)
	}
	entry, err := parseAlinuxRepoEntry(raw, "kernel-primary")
	if err != nil {
		t.Fatal(err)
	}
	data, err := validateAlinuxPrimaryData(context.Background(), filepath.Join(dir, "plus-primary.xml.gz"), entry, packages, request)
	if err != nil {
		t.Fatal(err)
	}
	if len(data.Origins) == 0 || len(data.Thresholds) == 0 {
		t.Fatal("real kernel member or threshold unmatched")
	}
	t.Logf("official plus records=%d compressed=%d expanded=%d exact_installed_kernel_builds=%d verified_fix_files=%d", data.Records, entry.Size, entry.OpenSize, len(data.Origins), len(data.Thresholds))
}

type cancelPrimaryReader struct {
	reader *strings.Reader
	cancel context.CancelFunc
	read   int
}

func (r *cancelPrimaryReader) Read(p []byte) (int, error) {
	n, err := r.reader.Read(p)
	r.read += n
	if r.read > 32768 {
		r.cancel()
	}
	return n, err
}

func TestAlinuxPrimaryCancellationInsideOneLargePackage(t *testing.T) {
	xml, p, _ := kernelPrimaryFixture()
	xml = strings.Replace(xml, "</package>", strings.Repeat("<file>/usr/src/kernel/include/example.h</file>", 50000)+"</package>", 1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := &cancelPrimaryReader{reader: strings.NewReader(xml), cancel: cancel}
	data, err := parseAlinuxPrimaryData(ctx, r, []inventory.Package{p}, alinuxPrimaryRequest{KernelOnly: true})
	if !errors.Is(err, context.Canceled) || data != nil || r.read >= len(xml)/2 {
		t.Fatal("large package ignored cancellation", err, r.read, len(xml))
	}
}

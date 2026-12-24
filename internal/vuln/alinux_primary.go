package vuln

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"os"
	"path"
	"strconv"
	"strings"
	"time"

	"donghuang/internal/inventory"
	"donghuang/internal/workload"
)

// The indexes only ever grow, and one that no longer fits leaves its packages
// unchecked. In December 2026 the kernel index held 31.8 MB, 218 MB expanded and
// 7.6 million tokens, and gained up to 8% a month. It is read as a stream, so
// room for it costs time and not memory.
const (
	alinuxPrimaryLimit          int64 = 256 << 20
	alinuxKernelPrimaryLimit    int64 = 768 << 20
	alinuxKernelCompressedLimit int64 = 96 << 20
	alinuxPrimaryTokens               = 16_000_000
	alinuxKernelPrimaryTokens         = 32_000_000
)

const primaryNamespace = "http://linux.duke.edu/metadata/common"
const rpmNamespace = "http://linux.duke.edu/metadata/rpm"

type AlinuxOrigin struct {
	PackageSHA256 string   `json:"package_sha256"`
	SourceHashes  []string `json:"source_hashes"`
	Repositories  []string `json:"repositories"`
	Ambiguous     bool     `json:"ambiguous"`
}

type AlinuxThresholdProof struct {
	PackageSHA256 string `json:"package_sha256"`
	SourceSHA256  string `json:"source_sha256"`
	SourcePackage string `json:"source_package"`
	Ambiguous     bool   `json:"ambiguous"`
}

type alinuxPrimaryData struct {
	Origins    map[string]AlinuxOrigin         `json:"origins"`
	Thresholds map[string]AlinuxThresholdProof `json:"thresholds"`
	Records    int                             `json:"records"`
}

type alinuxPrimaryRequest struct {
	KernelOnly    bool
	ThresholdKeys map[string]bool
}

func kernelThresholdKey(name, version, arch, filename string) string {
	return identity("kernel-threshold", name, version, arch, filename)
}

func primaryFilename(raw string) string {
	if raw == "" || len(raw) > 1024 || strings.ContainsAny(raw, "\\%?#:\x00\r\n") || strings.HasPrefix(raw, "/") || path.Clean(raw) != raw || strings.HasPrefix(raw, "../") {
		return ""
	}
	return path.Base(raw)
}

func alinuxPackageKey(p inventory.Package) string {
	return identity(p.Name, p.Version, p.Architecture, p.SourceRPM, strconv.FormatInt(p.BuildTime, 10), strconv.FormatInt(p.InstalledSize, 10))
}

func rpmSourceName(source string) string {
	if !strings.HasSuffix(source, ".src.rpm") {
		return ""
	}
	name := strings.TrimSuffix(source, ".src.rpm")
	for n := 0; n < 2; n++ {
		i := strings.LastIndexByte(name, '-')
		if i <= 0 {
			return ""
		}
		name = name[:i]
	}
	return name
}

func parseAlinuxPrimary(ctx context.Context, input io.Reader, installed []inventory.Package) (map[string]AlinuxOrigin, error) {
	data, err := parseAlinuxPrimaryData(ctx, input, installed, alinuxPrimaryRequest{})
	if err != nil {
		return nil, err
	}
	return data.Origins, nil
}

func parseAlinuxPrimaryData(ctx context.Context, input io.Reader, installed []inventory.Package, request alinuxPrimaryRequest) (*alinuxPrimaryData, error) {
	wanted := map[string]bool{}
	for _, p := range installed {
		wanted[alinuxPackageKey(p)] = true
	}
	out := map[string]AlinuxOrigin{}
	data := &alinuxPrimaryData{Origins: out, Thresholds: map[string]AlinuxThresholdProof{}}
	maxExpanded, maxTokens := alinuxPrimaryLimit, alinuxPrimaryTokens
	if request.KernelOnly {
		maxExpanded, maxTokens = alinuxKernelPrimaryLimit, alinuxKernelPrimaryTokens
	}
	limited := &io.LimitedReader{R: input, N: maxExpanded + 1}
	validator := &alinuxTokenReader{decoder: xml.NewDecoder(limited), namespace: primaryNamespace, extraNamespace: rpmNamespace, maxTokens: maxTokens, ctx: ctx}
	d := xml.NewTokenDecoder(validator)
	started, ended, count := false, false, 0
	for {
		token, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		switch t := token.(type) {
		case xml.StartElement:
			if !started {
				if t.Name.Local != "metadata" || t.Name.Space != primaryNamespace {
					return nil, fmt.Errorf("invalid primary root")
				}
				started = true
				continue
			}
			if ended || t.Name.Local != "package" || t.Name.Space != primaryNamespace || validator.depth != 2 {
				return nil, fmt.Errorf("invalid primary structure")
			}
			if count%32 == 0 {
				if err := workload.Checkpoint(ctx, "流式核对 Alinux 官方包版本成员关系"); err != nil {
					return nil, err
				}
			}
			count++
			if count > 100000 {
				return nil, fmt.Errorf("primary package budget exceeded")
			}
			var row struct {
				Name    string `xml:"http://linux.duke.edu/metadata/common name"`
				Arch    string `xml:"http://linux.duke.edu/metadata/common arch"`
				Version struct {
					Epoch   string `xml:"epoch,attr"`
					Version string `xml:"ver,attr"`
					Release string `xml:"rel,attr"`
				} `xml:"http://linux.duke.edu/metadata/common version"`
				Checksum alinuxChecksum `xml:"http://linux.duke.edu/metadata/common checksum"`
				Location struct {
					Href string `xml:"href,attr"`
				} `xml:"http://linux.duke.edu/metadata/common location"`
				Time struct {
					Build int64 `xml:"build,attr"`
				} `xml:"http://linux.duke.edu/metadata/common time"`
				Size struct {
					Installed int64 `xml:"installed,attr"`
				} `xml:"http://linux.duke.edu/metadata/common size"`
				Format struct {
					SourceRPM string `xml:"http://linux.duke.edu/metadata/rpm sourcerpm"`
				} `xml:"http://linux.duke.edu/metadata/common format"`
			}
			if err := d.DecodeElement(&row, &t); err != nil {
				return nil, err
			}
			if len(row.Name) > 151 || len(row.Arch) > 32 || len(row.Format.SourceRPM) > 512 {
				return nil, fmt.Errorf("primary identity exceeds budget")
			}
			p := inventory.Package{Name: row.Name, Architecture: row.Arch, Version: row.Version.Epoch + ":" + row.Version.Version + "-" + row.Version.Release, Source: rpmSourceName(row.Format.SourceRPM), SourceRPM: row.Format.SourceRPM, BuildTime: row.Time.Build, InstalledSize: row.Size.Installed}
			key := alinuxPackageKey(p)
			filename := primaryFilename(row.Location.Href)
			thresholdKey := kernelThresholdKey(p.Name, p.Version, p.Architecture, filename)
			memberWanted := wanted[key]
			thresholdWanted := request.KernelOnly && filename != "" && request.ThresholdKeys[thresholdKey]
			if request.KernelOnly && (p.Source != "kernel" || p.SourceRPM != "kernel-"+row.Version.Version+"-"+row.Version.Release+".src.rpm") {
				continue
			}
			if (!memberWanted && !thresholdWanted) || p.Source == "" || p.BuildTime <= 0 || p.InstalledSize < 0 {
				continue
			}
			if _, err := ParseRPMEVR(p.Version); err != nil || row.Checksum.Type != "sha256" || !alinuxDigest.MatchString(row.Checksum.Value) {
				return nil, fmt.Errorf("invalid official package identity")
			}
			if memberWanted {
				origin := out[key]
				origin.Ambiguous = origin.Ambiguous || origin.PackageSHA256 != "" && origin.PackageSHA256 != row.Checksum.Value
				origin.PackageSHA256 = row.Checksum.Value
				out[key] = origin
			}
			if thresholdWanted {
				proof := data.Thresholds[thresholdKey]
				proof.Ambiguous = proof.Ambiguous || proof.PackageSHA256 != "" && proof.PackageSHA256 != row.Checksum.Value
				proof.PackageSHA256, proof.SourcePackage = row.Checksum.Value, p.Source
				data.Thresholds[thresholdKey] = proof
			}
		case xml.EndElement:
			if t.Name.Local != "metadata" || validator.depth != 0 {
				return nil, fmt.Errorf("invalid primary end")
			}
			ended = true
		case xml.CharData:
			if strings.TrimSpace(string(t)) != "" {
				return nil, fmt.Errorf("unexpected primary text")
			}
		}
	}
	if !started || !ended || count == 0 || limited.N <= 0 {
		return nil, fmt.Errorf("primary truncated or exceeds budget")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	data.Records = count
	return data, nil
}

func validateAlinuxPrimary(ctx context.Context, path string, entry alinuxRepoEntry, installed []inventory.Package) (map[string]AlinuxOrigin, error) {
	data, err := validateAlinuxPrimaryData(ctx, path, entry, installed, alinuxPrimaryRequest{})
	if err != nil {
		return nil, err
	}
	return data.Origins, nil
}

func validateAlinuxPrimaryData(ctx context.Context, path string, entry alinuxRepoEntry, installed []inventory.Package, request alinuxPrimaryRequest) (*alinuxPrimaryData, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	compressedCap, maxExpanded := int64(alinuxCompressedLimit), alinuxPrimaryLimit
	if request.KernelOnly {
		compressedCap, maxExpanded = alinuxKernelCompressedLimit, alinuxKernelPrimaryLimit
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() != entry.Size || info.Size() > compressedCap || entry.OpenSize > maxExpanded {
		return nil, fmt.Errorf("primary compressed size mismatch")
	}
	sum, err := fileHash(path)
	if err != nil {
		return nil, err
	}
	if sum != entry.Checksum.Value {
		return nil, fmt.Errorf("primary compressed hash mismatch")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	z, err := gzip.NewReader(f)
	if err != nil {
		return nil, err
	}
	defer z.Close()
	limit := maxExpanded
	if entry.OpenSize > 0 {
		limit = entry.OpenSize
	}
	bounded := &io.LimitedReader{R: z, N: limit + 1}
	h := sha256.New()
	data, err := parseAlinuxPrimaryData(ctx, io.TeeReader(bounded, h), installed, request)
	if err != nil {
		return nil, err
	}
	if bounded.N <= 0 || entry.OpenSize > 0 && limit+1-bounded.N != entry.OpenSize {
		return nil, fmt.Errorf("primary expanded size mismatch")
	}
	if entry.OpenChecksum.Value == "" || hex.EncodeToString(h.Sum(nil)) != entry.OpenChecksum.Value {
		return nil, fmt.Errorf("primary expanded hash mismatch")
	}
	return data, nil
}

// AlinuxOrigins verifies exact package membership, not install-time signature
// verification or filesystem integrity. A matching vendor alone is insufficient.
func (f *Fetcher) AlinuxOrigins(ctx context.Context, arch string, installed []inventory.Package) (map[string]AlinuxOrigin, []Source) {
	result := map[string]AlinuxOrigin{}
	sources := []Source{}
	if arch != "x86_64" {
		return result, sources
	}
	for _, repo := range []string{"os", "updates"} {
		base := "https://mirrors.aliyun.com/alinux/3/" + repo + "/x86_64/"
		indexURL := base + "repodata/repomd.xml"
		for attempt := 0; attempt < 2; attempt++ {
			workload.Release(ctx)
			path, index, err := f.Get(ctx, "alinux:"+repo+"-primary-index", indexURL, 1<<20, 6*time.Hour)
			if err != nil || index.State != "ready" {
				sources = append(sources, index)
				break
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				index.State, index.Detail = "error", err.Error()
				sources = append(sources, index)
				break
			}
			entry, err := parseAlinuxRepoEntry(bytes.TrimSpace(raw), "primary")
			if err != nil {
				f.invalidate(indexURL)
				index.State, index.Detail = "error", err.Error()
				sources = append(sources, index)
				break
			}
			index.Published = time.Unix(entry.Timestamp, 0).UTC()
			sources = append(sources, index)
			u := base + entry.Location.Href
			path, source, err := f.Get(ctx, "alinux:"+repo+"-primary", u, alinuxCompressedLimit, 14*24*time.Hour)
			if attempt == 0 && (err != nil || source.State != "ready") && strings.Contains(source.Detail, "HTTP 404") {
				f.invalidate(indexURL)
				continue
			}
			if err == nil && source.State == "ready" {
				var origins map[string]AlinuxOrigin
				origins, err = validateAlinuxPrimary(ctx, path, entry, installed)
				if err == nil {
					for key, value := range origins {
						old := result[key]
						value.Ambiguous = value.Ambiguous || old.Ambiguous || old.PackageSHA256 != "" && old.PackageSHA256 != value.PackageSHA256
						value.SourceHashes = appendUnique(old.SourceHashes, source.SHA256)
						value.Repositories = appendUnique(old.Repositories, repo)
						result[key] = value
					}
					source.Records = len(origins)
					source.Published = index.Published
					source.Detail = "官方仓库精确 NEVRA 与源码包成员核验；不代替安装文件完整性校验"
				}
				workload.Release(ctx)
			}
			if err != nil {
				f.invalidate(u)
				source.State, source.Detail = "error", err.Error()
			}
			sources = append(sources, source)
			break
		}
	}
	return result, sources
}

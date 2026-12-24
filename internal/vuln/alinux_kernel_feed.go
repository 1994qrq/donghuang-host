package vuln

import (
	"context"
	"donghuang/internal/inventory"
	"donghuang/internal/workload"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Bump for parser, provenance, or budget-policy changes; verdicts are not cached.
const alinuxKernelDerivedVersion = "kernel-primary-v1"
const alinuxKernelDerivedLimit int64 = 2 << 20

type alinuxKernelDerived struct {
	Key    string             `json:"key"`
	Digest string             `json:"digest"`
	Data   *alinuxPrimaryData `json:"data"`
}

func kernelRequest(installed []inventory.Package, rows []AlinuxAdvisory) ([]inventory.Package, alinuxPrimaryRequest) {
	packages := []inventory.Package{}
	names := map[string]bool{}
	for _, p := range installed {
		if p.Source == "kernel" {
			packages = append(packages, p)
			names[p.Name] = true
		}
	}
	sort.Slice(packages, func(i, j int) bool { return alinuxPackageKey(packages[i]) < alinuxPackageKey(packages[j]) })
	request := alinuxPrimaryRequest{KernelOnly: true, ThresholdKeys: map[string]bool{}}
	for _, ad := range rows {
		for _, p := range ad.Packages {
			if !names[p.Name] || p.Arch != "x86_64" || p.Filename == "" || len(p.Filename) > 512 || p.Filename != p.Name+"-"+p.Version+"-"+p.Release+"."+p.Arch+".rpm" {
				continue
			}
			if _, err := ParseRPMEVR(p.EVR()); err != nil {
				continue
			}
			request.ThresholdKeys[kernelThresholdKey(p.Name, p.EVR(), p.Arch, p.Filename)] = true
		}
	}
	return packages, request
}

func kernelDerivedKey(entry alinuxRepoEntry, packages []inventory.Package, request alinuxPrimaryRequest, advisorySHA string) string {
	keys := []string{}
	for key := range request.ThresholdKeys {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	encoded, _ := json.Marshal(struct {
		Packages   []inventory.Package
		Thresholds []string
	}{packages, keys})
	return identity(alinuxKernelDerivedVersion, entry.Checksum.Value, entry.OpenChecksum.Value, advisorySHA, hash(encoded))
}

func readKernelDerived(path, key string, packages []inventory.Package, request alinuxPrimaryRequest) *alinuxPrimaryData {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > alinuxKernelDerivedLimit {
		return nil
	}
	b, err := io.ReadAll(io.LimitReader(f, alinuxKernelDerivedLimit+1))
	if err != nil || int64(len(b)) > alinuxKernelDerivedLimit {
		return nil
	}
	var cached alinuxKernelDerived
	if json.Unmarshal(b, &cached) != nil || cached.Key != key || cached.Data == nil || cached.Data.Origins == nil || cached.Data.Thresholds == nil || cached.Data.Records <= 0 || cached.Data.Records > 100000 {
		return nil
	}
	encoded, err := json.Marshal(cached.Data)
	if err != nil || hash(encoded) != cached.Digest {
		return nil
	}
	wanted := map[string]bool{}
	for _, p := range packages {
		wanted[alinuxPackageKey(p)] = true
	}
	for id, origin := range cached.Data.Origins {
		if !wanted[id] || !alinuxDigest.MatchString(origin.PackageSHA256) {
			return nil
		}
	}
	for id, proof := range cached.Data.Thresholds {
		if !request.ThresholdKeys[id] || proof.SourcePackage != "kernel" || !alinuxDigest.MatchString(proof.PackageSHA256) {
			return nil
		}
	}
	return cached.Data
}

func writeKernelDerived(path, key string, data *alinuxPrimaryData) {
	encoded, err := json.Marshal(data)
	if err != nil {
		return
	}
	cached := alinuxKernelDerived{Key: key, Digest: hash(encoded), Data: data}
	b, err := json.Marshal(cached)
	if err != nil || int64(len(b)) > alinuxKernelDerivedLimit {
		return
	}
	_ = writeJSON(path, cached)
}

// The vendor publishes kernel builds in plus and the corresponding security
// records in updates. Only the explicitly matched kernel source family crosses
// that boundary; all other plus packages remain outside this path's coverage.
func (f *Fetcher) AlinuxKernelOrigins(ctx context.Context, installed []inventory.Package, rows []AlinuxAdvisory, advisorySHA string) (map[string]AlinuxOrigin, map[string]AlinuxThresholdProof, []Source, error) {
	packages, request := kernelRequest(installed, rows)
	if len(packages) == 0 {
		return map[string]AlinuxOrigin{}, map[string]AlinuxThresholdProof{}, nil, nil
	}
	const base = "https://mirrors.aliyun.com/alinux/3/plus/x86_64/"
	indexURL := base + "repodata/repomd.xml"
	sources := []Source{}
	for attempt := 0; attempt < 2; attempt++ {
		workload.Release(ctx)
		indexPath, index, err := f.Get(ctx, "alinux:plus-kernel-index", indexURL, 1<<20, 6*time.Hour)
		if err != nil || index.State != "ready" {
			return nil, nil, append(sources, index), fmt.Errorf("plus内核构建索引不可用")
		}
		raw, err := os.ReadFile(indexPath)
		if err != nil {
			return nil, nil, append(sources, index), err
		}
		entry, err := parseAlinuxRepoEntry(raw, "kernel-primary")
		if err != nil {
			f.invalidate(indexURL)
			index.State, index.Detail = "error", err.Error()
			return nil, nil, append(sources, index), err
		}
		index.Published = time.Unix(entry.Timestamp, 0).UTC()
		sources = append(sources, index)
		u := base + entry.Location.Href
		path, source, err := f.Get(ctx, "alinux:plus-kernel-primary", u, alinuxKernelCompressedLimit, 14*24*time.Hour)
		if attempt == 0 && (err != nil || source.State != "ready") && strings.Contains(source.Detail, "HTTP 404") {
			f.invalidate(indexURL)
			continue
		}
		if err != nil || source.State != "ready" {
			return nil, nil, append(sources, source), fmt.Errorf("plus内核构建内容不可用")
		}
		key := kernelDerivedKey(entry, packages, request, advisorySHA)
		cachePath := filepath.Join(f.Dir, "derived-"+key+".json")
		data := readKernelDerived(cachePath, key, packages, request)
		cached := data != nil
		if data == nil {
			data, err = validateAlinuxPrimaryData(ctx, path, entry, packages, request)
			workload.Release(ctx)
			if err != nil {
				f.invalidate(u)
				source.State, source.Detail = "error", err.Error()
				return nil, nil, append(sources, source), err
			}
			writeKernelDerived(cachePath, key, data)
		}
		for id, origin := range data.Origins {
			origin.SourceHashes = []string{source.SHA256}
			origin.Repositories = []string{"plus-kernel"}
			data.Origins[id] = origin
		}
		for id, proof := range data.Thresholds {
			proof.SourceSHA256 = source.SHA256
			data.Thresholds[id] = proof
		}
		source.Published = index.Published
		source.Records = len(data.Origins)
		source.Detail = fmt.Sprintf("仅核验中央公告明确列出的kernel源码包族；压缩%.1f/%d MiB，展开%.1f/%d MiB，本机匹配%d，修复阈值匹配%d，派生缓存命中=%t", float64(entry.Size)/(1<<20), alinuxKernelCompressedLimit>>20, float64(entry.OpenSize)/(1<<20), alinuxKernelPrimaryLimit>>20, len(data.Origins), len(data.Thresholds), cached)
		if entry.Size > alinuxKernelCompressedLimit*85/100 || entry.OpenSize > alinuxKernelPrimaryLimit*85/100 {
			source.Detail += "；接近读取预算，增长超限会显示来源失败，预算调整需版本更新与复测"
		}
		sources = append(sources, source)
		return data.Origins, data.Thresholds, sources, nil
	}
	return nil, nil, sources, fmt.Errorf("plus内核镜像同步尚未完成")
}

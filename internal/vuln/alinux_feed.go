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
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"donghuang/internal/workload"
)

const alinuxUpdatesBase = "https://mirrors.aliyun.com/alinux/3/updates/x86_64/"
const alinuxCompressedLimit = 16 << 20

var alinuxMetadataPath = regexp.MustCompile(`^repodata/([0-9a-f]{64})-updateinfo\.xml\.gz$`)
var alinuxPrimaryPath = regexp.MustCompile(`^repodata/([0-9a-f]{64})-primary\.xml\.gz$`)
var alinuxDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)

type alinuxChecksum struct {
	Type  string `xml:"type,attr"`
	Value string `xml:",chardata"`
}
type alinuxRepoEntry struct {
	Type         string         `xml:"type,attr"`
	Checksum     alinuxChecksum `xml:"checksum"`
	OpenChecksum alinuxChecksum `xml:"open-checksum"`
	Location     struct {
		Href string `xml:"href,attr"`
	} `xml:"location"`
	Timestamp int64 `xml:"timestamp"`
	Size      int64 `xml:"size"`
	OpenSize  int64 `xml:"open-size"`
}

func allowedAlinuxURL(u *url.URL) bool {
	if u.Hostname() != "mirrors.aliyun.com" || u.RawQuery != "" || u.EscapedPath() != u.Path {
		return false
	}
	for _, repo := range []string{"updates", "os", "plus"} {
		path := strings.TrimPrefix(u.Path, "/alinux/3/"+repo+"/x86_64/")
		if path == u.Path {
			continue
		}
		return path == "repodata/repomd.xml" || alinuxPrimaryPath.MatchString(path) || repo == "updates" && alinuxMetadataPath.MatchString(path)
	}
	return false
}

func parseAlinuxRepoMetadata(raw []byte) (alinuxRepoEntry, error) {
	return parseAlinuxRepoEntry(raw, "updateinfo")
}

func parseAlinuxRepoEntry(raw []byte, kind string) (alinuxRepoEntry, error) {
	kernelPrimary := kind == "kernel-primary"
	if kernelPrimary {
		kind = "primary"
	}
	if kind != "primary" && kind != "updateinfo" {
		return alinuxRepoEntry{}, fmt.Errorf("unsupported Alinux metadata kind")
	}
	var document struct {
		XMLName xml.Name
		Entries []alinuxRepoEntry `xml:"data"`
	}
	if len(raw) == 0 || len(raw) > 1<<20 {
		return alinuxRepoEntry{}, fmt.Errorf("Alinux 索引超出大小限制")
	}
	decoder := xml.NewTokenDecoder(&alinuxTokenReader{decoder: xml.NewDecoder(bytes.NewReader(raw)), namespace: "http://linux.duke.edu/metadata/repo"})
	if err := decoder.Decode(&document); err != nil {
		return alinuxRepoEntry{}, err
	}
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return alinuxRepoEntry{}, err
		}
		switch t := token.(type) {
		case xml.Comment, xml.ProcInst:
			continue
		case xml.CharData:
			if strings.TrimSpace(string(t)) == "" {
				continue
			}
		}
		return alinuxRepoEntry{}, fmt.Errorf("Alinux 索引含有额外内容")
	}
	if document.XMLName.Local != "repomd" || document.XMLName.Space != "http://linux.duke.edu/metadata/repo" {
		return alinuxRepoEntry{}, fmt.Errorf("Alinux 索引格式不受支持")
	}
	var entry alinuxRepoEntry
	count := 0
	for _, candidate := range document.Entries {
		if candidate.Type == kind {
			entry = candidate
			count++
		}
	}
	if count != 1 {
		return entry, fmt.Errorf("该仓库没有唯一的 %s 元数据源", kind)
	}
	entry.Checksum.Value = strings.TrimSpace(entry.Checksum.Value)
	entry.OpenChecksum.Value = strings.TrimSpace(entry.OpenChecksum.Value)
	match := alinuxMetadataPath.FindStringSubmatch(entry.Location.Href)
	expandedLimit := int64(alinuxXMLLimit)
	compressedLimit := int64(alinuxCompressedLimit)
	if kind == "primary" {
		match = alinuxPrimaryPath.FindStringSubmatch(entry.Location.Href)
		expandedLimit = alinuxPrimaryLimit
	}
	if kernelPrimary {
		compressedLimit, expandedLimit = alinuxKernelCompressedLimit, alinuxKernelPrimaryLimit
	}
	if entry.Checksum.Type != "sha256" || !alinuxDigest.MatchString(entry.Checksum.Value) || len(match) != 2 || match[1] != entry.Checksum.Value {
		return entry, fmt.Errorf("Alinux 索引路径或 SHA256 摘要链无效")
	}
	if entry.OpenChecksum.Value != "" && (entry.OpenChecksum.Type != "sha256" || !alinuxDigest.MatchString(entry.OpenChecksum.Value)) {
		return entry, fmt.Errorf("Alinux 展开摘要格式不受支持")
	}
	// The official updateinfo entry currently omits open-size. Absence is not
	// a zero-byte document: enforce the hard expansion cap in that case.
	if entry.Size <= 0 || entry.Size > compressedLimit || entry.OpenSize < 0 || entry.OpenSize > expandedLimit || entry.Timestamp <= 0 {
		return entry, fmt.Errorf("Alinux 索引尺寸或时间无效/超出预算")
	}
	return entry, nil
}

func validateAlinuxPayload(ctx context.Context, path string, entry alinuxRepoEntry, wanted map[string]bool) ([]AlinuxAdvisory, AlinuxMetadataStats, error) {
	stats := AlinuxMetadataStats{}
	info, err := os.Stat(path)
	if err != nil {
		return nil, stats, err
	}
	if !info.Mode().IsRegular() || info.Size() != entry.Size || info.Size() > alinuxCompressedLimit {
		return nil, stats, fmt.Errorf("Alinux 压缩公告尺寸不符")
	}
	sum, err := fileHash(path)
	if err != nil {
		return nil, stats, err
	}
	if sum != entry.Checksum.Value {
		return nil, stats, fmt.Errorf("Alinux 压缩公告 SHA256 不符")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, stats, err
	}
	defer file.Close()
	reader, err := gzip.NewReader(file)
	if err != nil {
		return nil, stats, err
	}
	defer reader.Close()
	limit := int64(alinuxXMLLimit)
	if entry.OpenSize > 0 {
		limit = entry.OpenSize
	}
	bounded := &io.LimitedReader{R: reader, N: limit + 1}
	digest := sha256.New()
	rows, stats, err := ParseAlinuxUpdateInfo(ctx, io.TeeReader(bounded, digest), wanted)
	if err != nil {
		return nil, stats, err
	}
	consumed := limit + 1 - bounded.N
	if bounded.N == 0 || entry.OpenSize > 0 && consumed != entry.OpenSize {
		return nil, stats, fmt.Errorf("Alinux 展开公告尺寸不符")
	}
	if entry.OpenChecksum.Value != "" && hex.EncodeToString(digest.Sum(nil)) != entry.OpenChecksum.Value {
		return nil, stats, fmt.Errorf("Alinux 展开公告 SHA256 不符")
	}
	return rows, stats, nil
}

// AlinuxFeed authenticates the metadata chain before any parsed record can be
// returned to the matcher. It uses HTTPS trust, not an implied GPG signature.
func (f *Fetcher) AlinuxFeed(ctx context.Context, arch string, wanted map[string]bool) ([]AlinuxAdvisory, []Source, AlinuxMetadataStats, error) {
	stats := AlinuxMetadataStats{}
	if arch != "x86_64" {
		return nil, nil, stats, fmt.Errorf("该 Alinux 架构的公告源尚未核验")
	}
	indexURL := alinuxUpdatesBase + "repodata/repomd.xml"
	sources := []Source{}
	for attempt := 0; attempt < 2; attempt++ {
		workload.Release(ctx)
		indexPath, indexSource, err := f.Get(ctx, "alinux:updates-index", indexURL, 1<<20, time.Minute)
		if err != nil || indexSource.State != "ready" {
			sources = append(sources, indexSource)
			return nil, sources, stats, fmt.Errorf("Alinux 公告索引不可用或过期")
		}
		raw, err := os.ReadFile(indexPath)
		if err != nil {
			return nil, append(sources, indexSource), stats, err
		}
		entry, err := parseAlinuxRepoMetadata(raw)
		if err != nil {
			f.invalidate(indexURL)
			indexSource.State, indexSource.Detail = "error", err.Error()
			return nil, append(sources, indexSource), stats, err
		}
		published := time.Unix(entry.Timestamp, 0).UTC()
		indexSource.Published = published
		if time.Since(published) > 7*24*time.Hour || published.After(time.Now().Add(5*time.Minute)) {
			indexSource.State, indexSource.Detail = "stale", "Alinux 索引发布超过7天或来源时间异常，不能确认最新修复范围"
			return nil, append(sources, indexSource), stats, fmt.Errorf("Alinux 公告索引时效未通过核验")
		}
		sources = append(sources, indexSource)
		payloadURL := alinuxUpdatesBase + entry.Location.Href
		payloadPath, payloadSource, err := f.Get(ctx, "alinux:updates", payloadURL, alinuxCompressedLimit, 14*24*time.Hour)
		if attempt == 0 && (err != nil || payloadSource.State != "ready") && strings.Contains(payloadSource.Detail, "HTTP 404") {
			f.invalidate(indexURL)
			continue
		}
		if err != nil || payloadSource.State != "ready" {
			sources = append(sources, payloadSource)
			return nil, sources, stats, fmt.Errorf("Alinux 压缩公告不可用或过期")
		}
		if err = workload.Checkpoint(ctx, "校验 Alinux 公告摘要并解析已安装组件"); err != nil {
			return nil, append(sources, payloadSource), stats, err
		}
		rows, parsedStats, err := validateAlinuxPayload(ctx, payloadPath, entry, wanted)
		workload.Release(ctx)
		stats = parsedStats
		if err != nil {
			f.invalidate(payloadURL)
			payloadSource.State, payloadSource.Detail = "error", err.Error()
			return nil, append(sources, payloadSource), stats, err
		}
		payloadSource.Published, payloadSource.Checked = published, indexSource.Checked
		payloadSource.Records = stats.Updates
		payloadSource.Detail = "官方更新索引、压缩及展开摘要校验通过；仅覆盖已发布修复"
		sources = append(sources, payloadSource)
		return rows, sources, stats, nil
	}
	return nil, sources, stats, fmt.Errorf("Alinux 镜像同步尚未完成")
}

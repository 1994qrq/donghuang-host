package vuln

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"donghuang/internal/storage"
	"donghuang/internal/workload"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const osvQueryURL = "https://api.osv.dev/v1/querybatch"

func (f *Fetcher) PostJSON(ctx context.Context, raw string, payload, out any) (Source, error) {
	now := f.now()
	src := Source{ID: "osv-query", URL: raw, State: "error", Retrieved: now, Checked: now}
	if raw != osvQueryURL {
		return src, errors.New("POST source rejected")
	}
	b, e := json.Marshal(payload)
	if e != nil || len(b) > 256<<10 {
		return src, errors.New("query body exceeds budget")
	}
	postKey := "POST " + raw + " " + hash(b)
	check := f.previousCheck(postKey)
	if now.Before(check.retry) {
		src.Detail = check.detail
		return src, errors.New(check.detail)
	}
	req, e := http.NewRequestWithContext(ctx, "POST", raw, bytes.NewReader(b))
	if e != nil {
		return src, e
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "Donghuang-Host/2")
	resp, e := f.Client.Do(req)
	if e != nil {
		err := errors.New("OSV connection failed")
		if ctx.Err() == nil {
			f.failedRequest(postKey, check, now, err)
		}
		src.Detail = err.Error()
		return src, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		err := fmt.Errorf("OSV HTTP %d", resp.StatusCode)
		f.failedRequest(postKey, check, now, err)
		src.Detail = err.Error()
		return src, err
	}
	b, e = io.ReadAll(io.LimitReader(resp.Body, (4<<20)+1))
	if e != nil || len(b) > 4<<20 {
		err := errors.New("OSV response exceeds budget")
		src.Detail = err.Error()
		if ctx.Err() == nil {
			f.failedRequest(postKey, check, now, err)
		}
		return src, err
	}
	if e = json.Unmarshal(b, out); e != nil {
		src.Detail = "OSV response is invalid"
		f.failedRequest(postKey, check, now, errors.New(src.Detail))
		return src, e
	}
	src.SHA256 = hash(b)
	src.State = "ready"
	f.remember(postKey, feedCheck{})
	return src, nil
}

// Retrieval has its own public-only transport; the model's loopback gateway is
// deliberately not used here. Every destination is allowlisted and DNS-pinned.
func AllowedURL(raw string) bool {
	u, e := url.Parse(raw)
	if e != nil || u.Scheme != "https" || u.User != nil || u.Fragment != "" || (u.Port() != "" && u.Port() != "443") {
		return false
	}
	if u.Hostname() == "mirrors.aliyun.com" {
		return allowedAlinuxURL(u)
	}
	if raw == nodeOfficialURL {
		return true
	}
	paths := map[string][]string{
		"security-metadata.canonical.com": {"/oval/"}, "security-tracker.debian.org": {"/tracker/data/json"},
		"www.cisa.gov": {"/sites/default/files/feeds/known_exploited_vulnerabilities.json"},
		"api.osv.dev":  {"/v1/querybatch", "/v1/vulns/"}, "api.first.org": {"/data/v1/epss"},
		"services.nvd.nist.gov": {"/rest/json/cves/2.0"}, "api.github.com": {"/advisories"},
		"github.com": {"/advisories"},
		"ubuntu.com": {"/security/"}, "www.php.net": {"/ChangeLog-", "/releases/"},
		"nodejs.org": {"/en/blog/vulnerability/"}, "www.python.org": {"/news/security/"},
		"nginx.org": {"/en/security_advisories.html"}, "httpd.apache.org": {"/security/"},
	}
	for _, p := range paths[u.Hostname()] {
		if strings.HasPrefix(u.Path, p) {
			return true
		}
	}
	return false
}
func publicIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return false
	}
	for _, s := range []string{"100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4", "2001:db8::/32", "64:ff9b::/96"} {
		if netip.MustParsePrefix(s).Contains(ip) {
			return false
		}
	}
	return true
}
func NewFeedClient(allowDoH ...bool) *http.Client {
	resolver := &publicResolver{allowDoH: len(allowDoH) > 0 && allowDoH[0]}
	return &http.Client{Timeout: 180 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }, Transport: &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, ResponseHeaderTimeout: 30 * time.Second, MaxIdleConns: 8, MaxIdleConnsPerHost: 2, IdleConnTimeout: time.Minute, DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, e := net.SplitHostPort(address)
		if e != nil {
			return nil, e
		}
		ips, e := resolver.lookup(ctx, host)
		if e != nil {
			return nil, e
		}
		if len(ips) == 0 {
			return nil, errors.New("feed DNS returned no public address")
		}
		for _, ip := range ips {
			if !publicIP(ip) {
				return nil, errors.New("feed destination is not public")
			}
		}
		var last error
		for _, ip := range ips {
			c, e := (&net.Dialer{Timeout: 8 * time.Second}).DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if e == nil {
				return c, nil
			}
			last = e
		}
		return nil, last
	}}}
}

type Fetcher struct {
	mu          sync.Mutex
	checks      map[string]feedCheck
	clock       func() time.Time
	parent      *Fetcher
	persistence storage.WriteMetrics
	Dir         string
	Client      *http.Client
}

func (f *Fetcher) invalidate(raw string) {
	_ = os.Remove(filepath.Join(f.Dir, identity(raw)+".feed.json"))
}

type cacheMeta struct {
	Source  Source `json:"source"`
	ETag    string `json:"etag"`
	Binding string `json:"input_sha256,omitempty"`
}

func (f *Fetcher) Get(ctx context.Context, id, raw string, max int64, ttl time.Duration) (string, Source, error) {
	return f.getBound(ctx, id, raw, max, ttl, "", nil)
}

// The stored copy of a feed, if its bytes still match the recorded digest.
func (f *Fetcher) verifiedCache(ctx context.Context, raw string, max int64) (string, cacheMeta, bool, error) {
	path := filepath.Join(f.Dir, identity(raw)+".feed")
	var meta cacheMeta
	b, _ := os.ReadFile(path + ".json")
	_ = json.Unmarshal(b, &meta)
	valid := meta.Source.URL == raw && meta.Source.SHA256 != ""
	if st, e := os.Stat(path); e != nil || !st.Mode().IsRegular() || st.Size() > max {
		valid = false
	}
	if valid {
		sum, err := fileHashContext(ctx, path)
		valid = err == nil && sum == meta.Source.SHA256
	}
	return path, meta, valid, ctx.Err()
}

func (f *Fetcher) getBound(ctx context.Context, id, raw string, max int64, ttl time.Duration, binding string, admit func() bool) (string, Source, error) {
	now := f.now()
	src := Source{ID: id, URL: raw, State: "error", Checked: now}
	if err := ctx.Err(); err != nil {
		src.Detail = err.Error()
		return "", src, err
	}
	if !AllowedURL(raw) {
		return "", src, errors.New("feed URL rejected")
	}
	if err := os.MkdirAll(f.Dir, 0700); err != nil {
		return "", src, err
	}
	path, meta, valid, err := f.verifiedCache(ctx, raw, max)
	metaPath := path + ".json"
	if err != nil {
		src.Detail = err.Error()
		return "", src, err
	}
	memoKey := path + "#" + binding
	check := f.previousCheck(memoKey)
	if valid && check.verified == meta.Source.SHA256 && check.checked.After(meta.Source.Checked) {
		meta.Source.Checked = check.checked
	}
	if now.Before(check.retry) {
		if valid {
			src = meta.Source
			src.ID, src.State, src.Detail, src.Checked = id, "stale", check.detail, now
			return path, src, nil
		}
		src.Detail = check.detail
		return "", src, errors.New(src.Detail)
	}
	if valid && meta.Binding == binding && !meta.Source.Checked.After(now) && now.Sub(meta.Source.Checked) < ttl {
		src = meta.Source
		src.ID = id
		return path, src, nil
	}
	req, e := http.NewRequestWithContext(ctx, "GET", raw, nil)
	if e != nil {
		return "", src, e
	}
	req.Header.Set("User-Agent", "Donghuang-Host/2 security-inventory")
	if admit != nil && !admit() {
		return "", src, errFeedQuota
	}
	if valid && meta.ETag != "" {
		req.Header.Set("If-None-Match", meta.ETag)
	}
	resp, e := f.Client.Do(req)
	if e == nil && resp.StatusCode == http.StatusNotModified && valid {
		resp.Body.Close()
		meta.Source.Checked = now
		meta.Source.State = "ready"
		meta.Source.Detail = ""
		if meta.Binding != binding {
			meta.Binding = binding
			if err := writeJSON(metaPath, meta); err != nil {
				f.owner().persistence.Failures.Add(1)
				src.Detail = err.Error()
				return "", src, err
			}
		}
		f.remember(memoKey, feedCheck{verified: meta.Source.SHA256, checked: now})
		f.owner().persistence.Skipped.Add(1)
		return path, meta.Source, nil
	}
	if e == nil && resp.StatusCode != 200 {
		e = fmt.Errorf("source HTTP %d", resp.StatusCode)
	}
	if e == nil {
		defer resp.Body.Close()
		release, err := storage.Reserve(f.Dir, max+1)
		if err != nil {
			if ctx.Err() != nil {
				src.Detail = ctx.Err().Error()
				return "", src, ctx.Err()
			}
			if valid {
				cached := meta.Source
				cached.ID, cached.State, cached.Checked = id, "stale", now
				cached.Detail = "磁盘空间准入拒绝更新，保留上次情报：" + err.Error()
				return path, cached, nil
			}
			src.Detail = err.Error()
			return "", src, err
		}
		defer release()
		previousSHA := ""
		if valid {
			previousSHA = meta.Source.SHA256
		}
		n, sum, changed, err := publishFeedBody(ctx, resp.Body, path, previousSHA, max)
		if err == nil {
			src.SHA256, src.Retrieved, src.State = sum, now, "ready"
			if changed {
				f.owner().persistence.Record(n)
			} else {
				src.Retrieved = meta.Source.Retrieved
				f.owner().persistence.Skipped.Add(1)
			}
			etag := resp.Header.Get("ETag")
			if changed || etag != meta.ETag || binding != meta.Binding {
				if err = writeJSON(metaPath, cacheMeta{Source: src, ETag: etag, Binding: binding}); err != nil {
					f.owner().persistence.Failures.Add(1)
					src.State, src.Detail = "error", err.Error()
					return "", src, err
				}
			}
			f.remember(memoKey, feedCheck{verified: sum, checked: now})
			return path, src, nil
		}
		e = err
	} else if resp != nil {
		resp.Body.Close()
	}
	if err := ctx.Err(); err != nil {
		src.Detail = err.Error()
		return "", src, err
	}
	if valid {
		src = meta.Source
		src.ID = id
		src.State = "stale"
		src.Checked = now
		src.Detail = "更新失败，使用上次情报：" + e.Error()
		f.failedRequest(memoKey, check, now, errors.New(src.Detail))
		return path, src, nil
	}
	src.Detail = e.Error()
	f.failedRequest(memoKey, check, now, e)
	return "", src, e
}
func replaceFile(from, to string) error { return os.Rename(from, to) }
func writeJSON(path string, v any) error {
	b, e := json.Marshal(v)
	if e != nil {
		return e
	}
	return writeJSONBytes(path, b)
}

func writeJSONBytes(path string, b []byte) error {
	tmp, e := os.CreateTemp(filepath.Dir(path), "state-*")
	if e != nil {
		return e
	}
	defer os.Remove(tmp.Name())
	if e = tmp.Chmod(0600); e == nil {
		_, e = tmp.Write(b)
	}
	if e == nil {
		e = tmp.Sync()
	}
	ce := tmp.Close()
	if e == nil {
		e = ce
	}
	if e != nil {
		return e
	}
	return replaceFile(tmp.Name(), path)
}
func fileHash(path string) (string, error) {
	return fileHashContext(context.Background(), path)
}

func fileHashContext(ctx context.Context, path string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	f, e := os.Open(path)
	if e != nil {
		return "", e
	}
	defer f.Close()
	h := sha256.New()
	_, e = io.Copy(h, workload.ContextReader{Context: ctx, Reader: f})
	if e != nil {
		return "", e
	}
	return fmt.Sprintf("%x", h.Sum(nil)), nil
}

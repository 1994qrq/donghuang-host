package vuln

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sync"
	"time"
)

type dnsEntry struct {
	IPs     []netip.Addr
	Expires time.Time
}
type publicResolver struct {
	mu       sync.Mutex
	cache    map[string]dnsEntry
	allowDoH bool
}

func (r *publicResolver) lookup(ctx context.Context, host string) ([]netip.Addr, error) {
	r.mu.Lock()
	entry, ok := r.cache[host]
	r.mu.Unlock()
	if ok && time.Now().Before(entry.Expires) {
		return entry.IPs, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	lookupCtx, cancelLookup := context.WithTimeout(ctx, 4*time.Second)
	ips, err := net.DefaultResolver.LookupNetIP(lookupCtx, "ip", host)
	cancelLookup()
	safe := err == nil && len(ips) > 0
	for _, ip := range ips {
		safe = safe && publicIP(ip)
	}
	if !safe {
		if !r.allowDoH {
			return nil, errors.New("系统 DNS 解析失败或返回非公网地址；公共 DoH 兜底默认关闭，请配置系统 DNS、使用离线导入，或由管理员显式开启 feed_doh_fallback")
		}
		// VPN Fake-IP DNS uses 198.18/15. Never connect to these or other
		// non-public addresses. Resolve again over authenticated, fixed-IP DoH.
		ips, err = publicDoH(ctx, host)
		if err != nil {
			return nil, err
		}
	}
	r.mu.Lock()
	if r.cache == nil {
		r.cache = map[string]dnsEntry{}
	}
	for k, v := range r.cache {
		if time.Now().After(v.Expires) {
			delete(r.cache, k)
		}
	}
	if len(r.cache) < 64 {
		r.cache[host] = dnsEntry{ips, time.Now().Add(time.Minute)}
	}
	r.mu.Unlock()
	return ips, nil
}
func publicDoH(ctx context.Context, host string) ([]netip.Addr, error) {
	for _, resolver := range []struct{ IP, Endpoint string }{{"1.1.1.1", "https://cloudflare-dns.com/dns-query"}, {"8.8.8.8", "https://dns.google/resolve"}} {
		client := &http.Client{Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }, Transport: &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, net.JoinHostPort(resolver.IP, "443"))
		}}}
		req, e := http.NewRequestWithContext(ctx, "GET", resolver.Endpoint+"?name="+url.QueryEscape(host)+"&type=A", nil)
		if e != nil {
			client.CloseIdleConnections()
			continue
		}
		req.Header.Set("Accept", "application/dns-json")
		resp, e := client.Do(req)
		if e != nil {
			client.CloseIdleConnections()
			continue
		}
		b, e := io.ReadAll(io.LimitReader(resp.Body, 65537))
		resp.Body.Close()
		client.CloseIdleConnections()
		if e != nil || resp.StatusCode != 200 || len(b) > 65536 {
			continue
		}
		var answer struct {
			Status int `json:"Status"`
			Answer []struct {
				Type int    `json:"type"`
				Data string `json:"data"`
			} `json:"Answer"`
		}
		if json.Unmarshal(b, &answer) != nil || answer.Status != 0 {
			continue
		}
		ips := []netip.Addr{}
		valid := true
		for _, a := range answer.Answer {
			if a.Type != 1 {
				continue
			}
			ip, e := netip.ParseAddr(a.Data)
			if e != nil || !publicIP(ip) {
				valid = false
				break
			}
			ips = append(ips, ip)
		}
		if valid && len(ips) > 0 {
			return ips, nil
		}
	}
	return nil, errors.New("public DNS resolution failed; reserved/private destinations remain blocked")
}

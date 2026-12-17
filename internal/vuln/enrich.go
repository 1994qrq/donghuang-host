package vuln

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

func (f *Fetcher) Enrich(ctx context.Context, findings []Finding) ([]Source, []string) {
	sources := []Source{}
	warnings := []string{}
	path, src, e := f.Get(ctx, "cisa-kev", "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", 8<<20, 6*time.Hour)
	if e == nil {
		var catalog struct {
			Date            string `json:"dateReleased"`
			Count           int    `json:"count"`
			Vulnerabilities []struct {
				CVE    string `json:"cveID"`
				Action string `json:"requiredAction"`
				Date   string `json:"dateAdded"`
			} `json:"vulnerabilities"`
		}
		b, er := os.ReadFile(path)
		if er == nil && json.Unmarshal(b, &catalog) == nil && catalog.Count == len(catalog.Vulnerabilities) && catalog.Count > 0 {
			src.Records = catalog.Count
			src.Published = sourceDate(catalog.Date)
			known := map[string]bool{}
			for _, v := range catalog.Vulnerabilities {
				known[v.CVE] = true
			}
			for i := range findings {
				for j := 0; j <= len(findings[i].Aliases); j++ {
					id := findings[i].Vulnerability
					if j < len(findings[i].Aliases) {
						id = findings[i].Aliases[j]
					}
					findings[i].KEV = findings[i].KEV || known[id]
				}
			}
		} else {
			src.State = "error"
			src.Detail = "KEV 数据结构或计数无效"
		}
	}
	sources = append(sources, src)
	if src.State != "ready" {
		warnings = append(warnings, "KEV 利用情报未成功更新；不代表没有在野利用")
	}
	cves := []string{}
	for _, v := range findings {
		if v.Status == "not_affected" {
			continue
		}
		for j := 0; j <= len(v.Aliases); j++ {
			id := v.Vulnerability
			if j < len(v.Aliases) {
				id = v.Aliases[j]
			}
			if strings.HasPrefix(id, "CVE-") {
				cves = appendUnique(cves, id)
			}
		}
	}
	sort.Strings(cves)
	// EPSS is an optional ranking signal. Fetch bounded batches; no score is zero by default.
	for start := 0; start < len(cves) && start < 1000; start += 100 {
		end := min(start+100, len(cves))
		raw := "https://api.first.org/data/v1/epss?limit=100&cve=" + url.QueryEscape(strings.Join(cves[start:end], ","))
		path, src, e := f.Get(ctx, "epss", raw, 1<<20, 24*time.Hour)
		if e == nil {
			var result struct {
				Status string `json:"status"`
				Data   []struct {
					CVE  string `json:"cve"`
					EPSS string `json:"epss"`
					Date string `json:"date"`
				} `json:"data"`
			}
			b, er := os.ReadFile(path)
			if er != nil || json.Unmarshal(b, &result) != nil || result.Status != "OK" {
				src.State = "error"
				src.Detail = "EPSS 数据无效"
			} else {
				scores := map[string]float64{}
				for _, v := range result.Data {
					n, e := strconv.ParseFloat(v.EPSS, 64)
					if e == nil && n >= 0 && n <= 1 {
						scores[v.CVE] = n
						src.Published = sourceDate(v.Date)
					}
				}
				for i := range findings {
					for j := 0; j <= len(findings[i].Aliases); j++ {
						id := findings[i].Vulnerability
						if j < len(findings[i].Aliases) {
							id = findings[i].Aliases[j]
						}
						if n, ok := scores[id]; ok {
							findings[i].EPSS = &n
						}
					}
				}
			}
		}
		sources = append(sources, src)
		if src.State != "ready" {
			warnings = append(warnings, "EPSS 可选排序信号不可用")
			break
		}
	}
	if len(cves) > 1000 {
		warnings = append(warnings, fmt.Sprintf("EPSS 本轮查询前 1000 个候选，其余 %d 个未计分", len(cves)-1000))
	}
	return sources, warnings
}

package vuln

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"donghuang/internal/inventory"
	"golang.org/x/net/html"
)

type Advisory struct {
	ID           string          `json:"id"`
	Component    string          `json:"component"`
	Ecosystem    string          `json:"ecosystem"`
	Summary      string          `json:"summary"`
	Severity     string          `json:"severity"`
	References   []Reference     `json:"references"`
	AssetIDs     []string        `json:"asset_ids"`
	EvidenceIDs  []string        `json:"evidence_ids"`
	Installed    string          `json:"installed_version"`
	KnownStatus  string          `json:"known_status"`
	Versions     []VersionFact   `json:"versions,omitempty"`
	Ranges       []UpstreamRange `json:"upstream_ranges,omitempty"`
	DistroReady  bool            `json:"distro_ready"`
	KEV          bool            `json:"kev"`
	QueueScore   int             `json:"queue_score"`
	RuntimeStale bool            `json:"runtime_stale"`
}
type recentComponent struct {
	Name      string
	Term      string
	Version   string
	Ecosystem string
	Assets    []string
	Evidence  []string
	Versions  []string
	Facts     []VersionFact
}

var phpSourceName = regexp.MustCompile(`^php(?:[0-9]+(?:\.[0-9]+)?)?$`)
var pythonSourceName = regexp.MustCompile(`^python[0-9]+(?:\.[0-9]+)?$`)

func assetComponent(a inventory.Asset) string {
	kind := a.ObservedType
	if kind == "php_fpm" {
		return "php"
	}
	if kind != "unknown" && kind != "" {
		return kind
	}
	for _, p := range a.Packages {
		source, _ := SourcePackage(p.Name, p.Version, p.Source)
		switch {
		case phpSourceName.MatchString(source):
			return "php"
		case pythonSourceName.MatchString(source):
			return "python"
		case source == "nodejs":
			return "nodejs"
		case source == "nginx":
			return "nginx"
		case source == "apache2" || source == "httpd":
			return "apache"
		case source == "openssh":
			return "ssh"
		case strings.HasPrefix(source, "mysql-"):
			return "mysql"
		case strings.HasPrefix(source, "mariadb"):
			return "mariadb"
		case source == "redis":
			return "redis"
		}
	}
	return "unknown"
}

func recentComponents(s inventory.Snapshot) []recentComponent {
	groups := map[string]*recentComponent{}
	staleness := inventory.NewPackageStaleness(s)
	terms := map[string]string{"php": "PHP", "nginx": "nginx", "apache": "Apache HTTP Server", "nodejs": "Node.js", "python": "Python", "mysql": "MySQL", "mariadb": "MariaDB", "redis": "Redis", "ssh": "OpenSSH"}
	add := func(a inventory.Asset, kind string, packages []inventory.Package) {
		term := terms[kind]
		if term == "" {
			return
		}
		key := kind
		g := groups[key]
		if g == nil {
			g = &recentComponent{Name: key, Term: term, Ecosystem: s.OS["ID"]}
			groups[key] = g
		}
		g.Assets = appendUnique(g.Assets, a.ID)
		for _, id := range a.EvidenceIDs {
			g.Evidence = appendUnique(g.Evidence, id)
		}
		for _, p := range packages {
			if assetComponent(inventory.Asset{Packages: []inventory.Package{p}}) != kind {
				continue
			}
			g.Versions = appendUnique(g.Versions, p.Name+"="+p.Version)
			eid := identity("dpkg", p.Name, p.Version, p.Architecture, p.Source)
			g.Evidence = appendUnique(g.Evidence, eid)
			source, version := SourcePackage(p.Name, p.Version, p.Source)
			live, stale := false, staleness.Package(p.Name, p.Architecture)
			for _, pr := range a.Processes {
				unowned := staleness.Unowned(pr)
				live = live || (pr.PID > 0 && pr.StartTicks != "" && (pr.RuntimeState == "current" || pr.RuntimeState == "stale" && !unowned))
				stale = stale || unowned
			}
			g.Facts = append(g.Facts, VersionFact{Package: p.Name, Source: source, Version: version, Upstream: upstreamVersion(version), AssetID: a.ID, EvidenceID: eid, Running: live && !stale, RuntimeStale: stale})
		}
	}
	for _, a := range s.Assets {
		add(a, assetComponent(a), a.Packages)
		// An Apache mod_php instance owns an Apache executable but maps PHP
		// packages. Query that runtime too without changing the asset's protocol.
		php := []inventory.Package{}
		for _, p := range a.RuntimePackages {
			source, _ := SourcePackage(p.Name, p.Version, p.Source)
			if phpSourceName.MatchString(source) {
				php = append(php, p)
			}
		}
		if len(php) > 0 {
			add(a, "php", php)
		}
	}
	out := []recentComponent{}
	for _, g := range groups {
		sort.Strings(g.Versions)
		sort.Strings(g.Evidence)
		g.Version = strings.Join(g.Versions, ", ")
		out = append(out, *g)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

type nvdEnvelope struct {
	Format  string `json:"format"`
	Total   int    `json:"totalResults"`
	Start   int    `json:"startIndex"`
	Results []struct {
		CVE struct {
			ID             string             `json:"id"`
			Published      string             `json:"published"`
			Updated        string             `json:"lastModified"`
			Status         string             `json:"vulnStatus"`
			Configurations []nvdConfiguration `json:"configurations"`
			Affected       []struct {
				Data []nvdProduct `json:"affectedData"`
			} `json:"affected"`
			Descriptions []struct {
				Lang  string `json:"lang"`
				Value string `json:"value"`
			} `json:"descriptions"`
			References []struct {
				URL string `json:"url"`
			} `json:"references"`
			Metrics map[string][]struct {
				Data struct {
					Severity string `json:"baseSeverity"`
				} `json:"cvssData"`
			} `json:"metrics"`
		} `json:"cve"`
	} `json:"vulnerabilities"`
}

type nvdProduct struct {
	Vendor  string `json:"vendor"`
	Product string `json:"product"`
}

func nvdNamedProductMatch(items []nvdProduct, component string) (bool, bool) {
	if component == "php" {
		component = "php_fpm"
	}
	names := map[string][]string{"php_fpm": {"php"}, "nginx": {"nginx"}, "apache": {"apache http server", "http server"}, "nodejs": {"node.js", "nodejs"}, "python": {"python", "cpython"}, "mysql": {"mysql", "mysql server"}, "mariadb": {"mariadb", "mariadb server"}, "redis": {"redis", "redis server"}, "ssh": {"openssh"}}
	has, matched := false, false
	for _, item := range items {
		product := strings.ToLower(strings.TrimSpace(item.Product))
		vendor := strings.ToLower(strings.TrimSpace(item.Vendor))
		if product == "" || product == "n/a" || product == "unknown" {
			continue
		}
		if strings.Contains(product, "enterprise linux") || strings.HasPrefix(product, "ubuntu") || strings.HasPrefix(product, "debian") || strings.HasPrefix(product, "suse linux") {
			continue
		}
		has = true
		for _, name := range names[component] {
			matched = matched || product == name
		}
		if component == "nodejs" && vendor == "nodejs" && product == "node" {
			matched = true
		}
	}
	return has, matched
}

type nvdNode struct {
	Matches  []nvdMatch `json:"cpeMatch"`
	Operator string     `json:"operator"`
	Negate   bool       `json:"negate"`
	Children []nvdNode  `json:"children"`
	Nodes    []nvdNode  `json:"nodes"`
}

func nvdProductMatch(nodes []nvdNode, component string) (bool, bool) {
	if component == "php" {
		component = "php_fpm"
	}
	products := map[string][]string{"php_fpm": {"php:php"}, "nginx": {"nginx:nginx", "f5:nginx"}, "apache": {"apache:http_server"}, "nodejs": {"nodejs:node.js"}, "python": {"python:python", "python:cpython"}, "mysql": {"oracle:mysql"}, "mariadb": {"mariadb:mariadb"}, "redis": {"redis:redis"}, "ssh": {"openbsd:openssh"}}
	hasApplication, matched := false, false
	for _, node := range nodes {
		for _, m := range node.Matches {
			parts := strings.Split(m.Criteria, ":")
			if !m.Vulnerable || len(parts) < 5 || parts[2] != "a" {
				continue
			}
			hasApplication = true
			for _, product := range products[component] {
				matched = matched || parts[3]+":"+parts[4] == product
			}
		}
		h, m := nvdProductMatch(node.Children, component)
		hasApplication = hasApplication || h
		matched = matched || m
		h, m = nvdProductMatch(node.Nodes, component)
		hasApplication = hasApplication || h
		matched = matched || m
	}
	return hasApplication, matched
}

func (f *Fetcher) Recent(ctx context.Context, s inventory.Snapshot, routine []Finding) ([]Advisory, []Source, []string) {
	advisories := []Advisory{}
	sources := []Source{}
	warnings := []string{}
	now := time.Now().UTC()
	end := now.Truncate(time.Hour)
	since := end.Add(-7 * 24 * time.Hour)
	// Each recognized listener gets its own deterministic product query. These
	// are candidates, not proof of applicability. AI must cite current evidence.
	for _, component := range recentComponents(s) {
		component.Assets = component.Assets[:len(component.Assets):len(component.Assets)]
		component.Evidence = component.Evidence[:len(component.Evidence):len(component.Evidence)]
		for page := 0; page < 5; page++ {
			q := url.Values{"keywordSearch": {component.Term}, "lastModStartDate": {since.Format("2006-01-02T15:04:05.000")}, "lastModEndDate": {end.Format("2006-01-02T15:04:05.000")}, "resultsPerPage": {"1000"}, "startIndex": {fmt.Sprint(page * 1000)}}
			raw := "https://services.nvd.nist.gov/rest/json/cves/2.0?" + q.Encode()
			path, src, e := f.Get(ctx, "nvd:"+component.Name, raw, 32<<20, 6*time.Hour)
			if e != nil {
				sources = append(sources, src)
				break
			}
			b, er := os.ReadFile(path)
			var env nvdEnvelope
			if er != nil || json.Unmarshal(b, &env) != nil || env.Start != page*1000 || env.Format != "NVD_CVE" || env.Results == nil {
				f.invalidate(raw)
				src.State = "error"
				src.Detail = "NVD 分页或 JSON 无效"
				sources = append(sources, src)
				break
			}
			src.Records = len(env.Results)
			sources = append(sources, src)
			for _, item := range env.Results {
				c := item.CVE
				if !cvePattern.MatchString(c.ID) || c.Status == "Rejected" {
					continue
				}
				hasApplication, matched := false, false
				for _, configuration := range c.Configurations {
					h, m := nvdProductMatch(configuration.Nodes, component.Name)
					hasApplication = hasApplication || h
					matched = matched || m
				}
				for _, affected := range c.Affected {
					h, m := nvdNamedProductMatch(affected.Data, component.Name)
					hasApplication = hasApplication || h
					matched = matched || m
				}
				if hasApplication && !matched {
					continue
				}
				text := ""
				for _, desc := range c.Descriptions {
					if desc.Lang == "en" {
						text = desc.Value
						break
					}
				}
				if text == "" {
					continue
				}
				sev := "unknown"
				for _, key := range []string{"cvssMetricV40", "cvssMetricV31", "cvssMetricV30"} {
					if len(c.Metrics[key]) > 0 {
						sev = severity(c.Metrics[key][0].Data.Severity)
						break
					}
				}
				ad := Advisory{ID: c.ID, Component: component.Name, Ecosystem: component.Ecosystem, Installed: component.Version, Summary: clip(text, 6000), Severity: sev, AssetIDs: component.Assets, EvidenceIDs: component.Evidence, KnownStatus: "unknown", References: []Reference{{URL: "https://nvd.nist.gov/vuln/detail/" + c.ID, Published: c.Published, Updated: c.Updated, Retrieved: src.Retrieved, SHA256: src.SHA256, Excerpt: clip(text, 6000)}}}
				ad.Versions = component.Facts
				for _, configuration := range c.Configurations {
					if configuration.Negate || configuration.Operator == "AND" {
						continue
					}
					ranges, refs := nvdRanges(configuration.Nodes, component.Name, raw, src)
					ad.Ranges = append(ad.Ranges, ranges...)
					ad.References = append(ad.References, refs...)
				}
				for _, ref := range c.References {
					if AllowedURL(ref.URL) && !strings.Contains(ref.URL, "api.") && len(ad.References) < 4 {
						ad.References = append(ad.References, Reference{URL: ref.URL, Title: "上游引用，等待检索"})
					}
				}
				advisories = append(advisories, ad)
			}
			if (page+1)*1000 >= env.Total {
				break
			}
			if page == 4 {
				warnings = append(warnings, "NVD "+component.Name+" 超过本轮 5000 条预算，来源覆盖不完整")
			}
			select {
			case <-ctx.Done():
				return advisories, sources, warnings
			case <-time.After(6 * time.Second):
			}
		}
		// NVD unauthenticated clients are limited to five calls per 30 seconds.
		select {
		case <-ctx.Done():
			return advisories, sources, warnings
		case <-time.After(6 * time.Second):
		}
	}
	groups, _ := exactDependencies(s)
	byEco := map[string][]dependencyGroup{}
	for _, g := range groups {
		eco := map[string]string{"npm": "npm", "PyPI": "pip"}[g.Dependency.Ecosystem]
		if eco != "" {
			byEco[eco] = append(byEco[eco], g)
		}
	}
	for _, eco := range []string{"npm", "pip"} {
		gs := byEco[eco]
		if len(gs) == 0 {
			continue
		}
		names := []string{}
		for _, g := range gs {
			names = appendUnique(names, g.Dependency.Name)
		}
		if len(names) > 60 {
			names = names[:60]
			warnings = append(warnings, "GitHub 新公告检索每生态本轮覆盖前 60 个包")
		}
		for page := 1; page <= 3; page++ {
			raw := "https://api.github.com/advisories?" + url.Values{"ecosystem": {eco}, "affects": {strings.Join(names, ",")}, "modified": {">=" + since.Format("2006-01-02")}, "per_page": {"100"}, "page": {fmt.Sprint(page)}, "sort": {"updated"}, "direction": {"desc"}}.Encode()
			path, src, e := f.Get(ctx, "github:"+eco, raw, 8<<20, 6*time.Hour)
			if e != nil {
				sources = append(sources, src)
				fallback, webSources, webWarnings := f.GitHubWeb(ctx, eco, gs, since)
				advisories = append(advisories, fallback...)
				sources = append(sources, webSources...)
				warnings = append(warnings, webWarnings...)
				break
			}
			var items []struct {
				ID              string  `json:"ghsa_id"`
				CVE             string  `json:"cve_id"`
				Summary         string  `json:"summary"`
				Description     string  `json:"description"`
				Severity        string  `json:"severity"`
				URL             string  `json:"html_url"`
				Published       string  `json:"published_at"`
				Updated         string  `json:"updated_at"`
				Withdrawn       *string `json:"withdrawn_at"`
				Vulnerabilities []struct {
					Package struct {
						Name      string `json:"name"`
						Ecosystem string `json:"ecosystem"`
					} `json:"package"`
					Range string `json:"vulnerable_version_range"`
				} `json:"vulnerabilities"`
			}
			b, er := os.ReadFile(path)
			if er != nil || json.Unmarshal(b, &items) != nil {
				src.State = "error"
				src.Detail = "GitHub 公告格式无效"
				sources = append(sources, src)
				break
			}
			src.Records = len(items)
			sources = append(sources, src)
			for _, ad := range items {
				if ad.Withdrawn != nil {
					continue
				}
				for _, v := range ad.Vulnerabilities {
					for _, g := range gs {
						if v.Package.Name != g.Dependency.Name || v.Package.Ecosystem != eco {
							continue
						}
						id := ad.ID
						if ad.CVE != "" {
							id = ad.CVE
						}
						text := clip(ad.Description+"\nPublished vulnerable range: "+v.Range, 6000)
						known := "unknown"
						if g.Dependency.Ecosystem == "npm" {
							known = npmRangeStatus(g.Dependency.Version, v.Range)
						}
						advisories = append(advisories, Advisory{ID: id, Component: g.Dependency.Name, Ecosystem: g.Dependency.Ecosystem, Installed: g.Dependency.Version, Summary: ad.Summary, Severity: severity(ad.Severity), KnownStatus: known, AssetIDs: g.Assets, EvidenceIDs: g.Evidence, References: []Reference{{URL: ad.URL, Published: ad.Published, Updated: ad.Updated, Retrieved: src.Retrieved, SHA256: src.SHA256, Excerpt: text}}})
					}
				}
			}
			if len(items) < 100 {
				break
			}
			if page == 3 {
				warnings = append(warnings, "GitHub 公告分页达到预算，覆盖不完整")
			}
		}
	}
	// Distributor notices are also a current vendor source, including advisories
	// too new to have reached NVD or GitHub. Reuse the exact retrieved excerpts.
	sourcePackages := map[string]inventory.Package{}
	for _, p := range s.Packages {
		sourcePackages[p.Name] = p
	}
	for _, r := range routine {
		if r.Status == "not_affected" || len(r.AssetIDs) == 0 || len(r.References) == 0 {
			continue
		}
		recent := false
		for _, ref := range r.References {
			date := sourceDate(ref.Published)
			recent = recent || date.After(since)
		}
		if !recent {
			continue
		}
		component, version := r.Component, r.Installed
		if p, ok := sourcePackages[r.Component]; ok && (r.Path == "ubuntu" || r.Path == "debian") {
			component, version = SourcePackage(p.Name, p.Version, p.Source)
		}
		advisories = append(advisories, Advisory{ID: r.Vulnerability, Component: component, Ecosystem: r.Ecosystem, Installed: version, Summary: r.Summary, Severity: r.Severity, KnownStatus: r.Status, AssetIDs: r.AssetIDs[:len(r.AssetIDs):len(r.AssetIDs)], EvidenceIDs: r.EvidenceIDs[:len(r.EvidenceIDs):len(r.EvidenceIDs)], References: r.References[:len(r.References):len(r.References)]})
	}
	seen := map[string]int{}
	unique := []Advisory{}
	for _, a := range advisories {
		if a.KnownStatus == "unknown" && len(a.Versions) == 0 {
			known := ""
			for _, r := range routine {
				matches := r.Vulnerability == a.ID
				for _, alias := range r.Aliases {
					matches = matches || alias == a.ID
				}
				if !matches || r.Component != a.Component || r.Ecosystem != a.Ecosystem {
					continue
				}
				shared := false
				for _, x := range a.AssetIDs {
					for _, y := range r.AssetIDs {
						shared = shared || x == y
					}
				}
				if !shared {
					continue
				}
				if len(a.References) < 6 {
					for _, ref := range r.References {
						duplicate := false
						for _, have := range a.References {
							duplicate = duplicate || have.URL == ref.URL
						}
						if !duplicate && len(a.References) < 6 {
							a.References = append(a.References, ref)
						}
					}
				}
				if known == "" || r.Status == "affected" || (r.Status == "unknown" && known == "not_affected") {
					known = r.Status
				}
			}
			if known != "" {
				a.KnownStatus = known
			}
		}
		k := identity(a.ID, a.Component, a.Ecosystem)
		if index, exists := seen[k]; !exists {
			seen[k] = len(unique)
			unique = append(unique, a)
		} else {
			prior := &unique[index]
			for _, id := range a.AssetIDs {
				prior.AssetIDs = appendUnique(prior.AssetIDs, id)
			}
			for _, id := range a.EvidenceIDs {
				prior.EvidenceIDs = appendUnique(prior.EvidenceIDs, id)
			}
			rank := map[string]int{"affected": 3, "unknown": 2, "not_affected": 1}
			if rank[a.KnownStatus] > rank[prior.KnownStatus] {
				prior.KnownStatus = a.KnownStatus
			}
		}
	}
	sort.Slice(unique, func(i, j int) bool {
		left, right := "", ""
		if len(unique[i].References) > 0 {
			left = unique[i].References[0].Published
		}
		if len(unique[j].References) > 0 {
			right = unique[j].References[0].Published
		}
		if left != right {
			return left > right
		}
		return unique[i].ID > unique[j].ID
	})
	return unique, sources, warnings
}
func htmlText(b []byte) string {
	t := html.NewTokenizer(strings.NewReader(string(b)))
	var out strings.Builder
	hidden := 0
	for out.Len() < 20000 {
		kind := t.Next()
		if kind == html.ErrorToken {
			break
		}
		if kind == html.StartTagToken || kind == html.EndTagToken {
			name, _ := t.TagName()
			if string(name) == "script" || string(name) == "style" {
				if kind == html.StartTagToken {
					hidden++
				} else if hidden > 0 {
					hidden--
				}
			}
		}
		if kind == html.TextToken && hidden == 0 {
			out.WriteString(strings.TrimSpace(string(t.Text())))
			out.WriteByte('\n')
		}
	}
	return clip(out.String(), 12000)
}

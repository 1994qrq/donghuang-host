package vuln

import (
	"bytes"
	"context"
	"errors"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"golang.org/x/net/html"
)

var ghsaPath = regexp.MustCompile(`^/advisories/(GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4})$`)
var cveID = regexp.MustCompile(`CVE-[0-9]{4}-[0-9]{4,}`)

func attr(n *html.Node, key string) string {
	for _, a := range n.Attr {
		if a.Key == key {
			return a.Val
		}
	}
	return ""
}
func nodeText(n *html.Node) string {
	var out strings.Builder
	var visit func(*html.Node)
	visit = func(x *html.Node) {
		if x.Type == html.ElementNode && (x.Data == "script" || x.Data == "style" || x.Data == "svg") {
			return
		}
		if x.Type == html.TextNode {
			out.WriteString(x.Data)
			out.WriteByte(' ')
		}
		for c := x.FirstChild; c != nil; c = c.NextSibling {
			visit(c)
		}
	}
	visit(n)
	return strings.Join(strings.Fields(out.String()), " ")
}

type githubPage struct {
	Title       string
	Description string
	Published   string
	Updated     string
	Severity    string
	CVE         string
	Packages    map[string]string
}

func parseGitHubPage(b []byte) (githubPage, error) {
	doc, err := html.Parse(bytes.NewReader(b))
	if err != nil {
		return githubPage{}, err
	}
	out := githubPage{Packages: map[string]string{}, Severity: "unknown"}
	times := []string{}
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.ElementNode {
			switch n.Data {
			case "title":
				if n.Parent == nil || n.Parent.Data != "head" {
					break
				}
				title := nodeText(n)
				out.CVE = cveID.FindString(title)
				out.Title = strings.Split(title, " · ")[0]
			case "relative-time":
				if v := attr(n, "datetime"); v != "" {
					times = append(times, v)
				}
			case "h2":
				if nodeText(n) == "Package" && n.Parent != nil {
					var pkg, eco string
					var fields func(*html.Node)
					fields = func(x *html.Node) {
						if x.Type == html.ElementNode && x.Data == "span" && strings.Contains(attr(x, "class"), "text-bold") {
							pkg = nodeText(x)
						}
						if x.Type == html.ElementNode && x.Data == "a" {
							u, e := url.Parse(attr(x, "href"))
							if e == nil {
								q := u.Query().Get("query")
								if strings.HasPrefix(q, "ecosystem:") {
									eco = strings.TrimPrefix(q, "ecosystem:")
								}
							}
						}
						for c := x.FirstChild; c != nil; c = c.NextSibling {
							fields(c)
						}
					}
					fields(n.Parent)
					if pkg != "" && eco != "" {
						out.Packages[pkg] = eco
					}
				}
			case "div":
				if strings.Contains(attr(n, "class"), "markdown-body") {
					out.Description = clip(nodeText(n), 10000)
				}
			case "span":
				if strings.Contains(attr(n, "class"), "Label") {
					if sev := severity(nodeText(n)); sev != "unknown" {
						out.Severity = sev
					}
				}
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(doc)
	if len(times) > 0 {
		out.Published = times[0]
	}
	if len(times) > 1 {
		out.Updated = times[1]
	}
	if len(out.Packages) == 0 || out.Description == "" || out.Title == "" {
		return out, errors.New("GitHub advisory page lacks package or description evidence")
	}
	return out, nil
}

// The public GitHub API shares an unauthenticated rate limit with other users
// of an egress IP. Its first-party HTML pages provide a bounded fallback; no
// personal repository token is required or copied to the server.
func (f *Fetcher) GitHubWeb(ctx context.Context, eco string, groups []dependencyGroup, since time.Time) ([]Advisory, []Source, []string) {
	out := []Advisory{}
	sources := []Source{}
	warnings := []string{}
	names := []string{}
	for _, g := range groups {
		names = appendUnique(names, g.Dependency.Name)
	}
	if len(names) > 8 {
		names = names[:8]
		warnings = append(warnings, "GitHub 公共页面回退每轮检索前 8 个依赖；REST 限流恢复后补齐")
	}
	for _, name := range names {
		raw := "https://github.com/advisories?" + url.Values{"query": {"ecosystem:" + eco + " " + name + " updated:>=" + since.Format("2006-01-02")}}.Encode()
		path, src, err := f.Get(ctx, "github-web:"+eco, raw, 2<<20, 6*time.Hour)
		if err != nil {
			sources = append(sources, src)
			continue
		}
		b, err := os.ReadFile(path)
		if err != nil {
			src.State = "error"
			src.Detail = err.Error()
			sources = append(sources, src)
			continue
		}
		doc, err := html.Parse(bytes.NewReader(b))
		if err != nil {
			src.State = "error"
			sources = append(sources, src)
			continue
		}
		ids := []string{}
		searchForm := false
		more := false
		var walk func(*html.Node)
		walk = func(n *html.Node) {
			if n.Type == html.ElementNode && n.Data == "input" && attr(n, "name") == "query" {
				searchForm = true
			}
			if n.Type == html.ElementNode && n.Data == "a" {
				if m := ghsaPath.FindStringSubmatch(attr(n, "href")); m != nil {
					ids = appendUnique(ids, m[1])
				}
				if attr(n, "rel") == "next" || attr(n, "aria-label") == "Next Page" {
					more = true
				}
			}
			for c := n.FirstChild; c != nil; c = c.NextSibling {
				walk(c)
			}
		}
		walk(doc)
		if !searchForm {
			src.State = "error"
			src.Detail = "GitHub 页面未通过搜索结构校验"
			sources = append(sources, src)
			continue
		}
		src.Records = len(ids)
		src.Detail = "REST 受限时读取 GitHub 官方公开页面"
		if more || len(ids) > 25 {
			src.State = "partial"
			src.Detail += "；结果超过单页预算"
		}
		sources = append(sources, src)
		for _, id := range ids[:min(len(ids), 25)] {
			raw := "https://github.com/advisories/" + id
			path, detailSource, err := f.Get(ctx, "github-web-detail", raw, 2<<20, 24*time.Hour)
			if err != nil {
				sources = append(sources, detailSource)
				continue
			}
			b, err := os.ReadFile(path)
			if err != nil {
				continue
			}
			page, err := parseGitHubPage(b)
			if err != nil {
				detailSource.State = "error"
				detailSource.Detail = err.Error()
				sources = append(sources, detailSource)
				continue
			}
			sources = append(sources, detailSource)
			if page.Packages[name] != eco {
				continue
			}
			if modified := sourceDate(page.Updated); !modified.IsZero() && modified.Before(since) {
				continue
			}
			for _, g := range groups {
				if g.Dependency.Name != name {
					continue
				}
				adID := id
				if page.CVE != "" {
					adID = page.CVE
				}
				out = append(out, Advisory{ID: adID, Component: name, Ecosystem: g.Dependency.Ecosystem, Installed: g.Dependency.Version, Summary: page.Title, Severity: page.Severity, AssetIDs: g.Assets, EvidenceIDs: g.Evidence, KnownStatus: "unknown", References: []Reference{{URL: raw, Published: page.Published, Updated: page.Updated, Retrieved: detailSource.Retrieved, SHA256: detailSource.SHA256, Excerpt: page.Description}}})
			}
		}
	}
	return out, sources, warnings
}

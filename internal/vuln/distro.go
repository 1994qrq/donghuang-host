package vuln

import (
	"context"
	"donghuang/internal/workload"
	"encoding/json"
	"errors"
	"io"
	"os"
	"regexp"
	"strings"

	"donghuang/internal/inventory"
)

func severity(s string) string {
	s = strings.ToLower(s)
	switch s {
	case "critical", "high", "medium", "low":
		return s
	case "unimportant":
		return "low"
	case "moderate":
		return "medium"
	case "important":
		return "high"
	}
	return "unknown"
}

var packageName = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]{0,150}$`)

type debRelease struct {
	Status      string `json:"status"`
	Urgency     string `json:"urgency"`
	Fixed       string `json:"fixed_version"`
	NoDSA       string `json:"nodsa"`
	NoDSAReason string `json:"nodsa_reason"`
}

type debAdvisory struct {
	Description string                `json:"description"`
	Releases    map[string]debRelease `json:"releases"`
}

func (r debRelease) urgency() string { return strings.TrimSuffix(r.Urgency, "**") }

// verdict compares one source version with Debian's record for this release.
func (r debRelease) verdict(version string) (status, code, reason string) {
	comparable := debVersion.MatchString(r.Fixed) && debVersion.MatchString(version)
	switch {
	case r.Status == "resolved" && r.Fixed == "0":
		return "not_affected", "distro_confirmed", "Debian 明确标记该发行版源包不受影响（fixed_version=0）"
	case r.Status == "resolved" && comparable && CompareDeb(version, r.Fixed) >= 0:
		return "not_affected", "distro_confirmed", "源包版本已达到 Debian 发行版修复版本"
	case r.Status == "resolved" && comparable:
		return "affected", "distro_confirmed", "源包版本低于 Debian 发行版修复版本"
	case r.Status == "open" && r.urgency() == "unimportant":
		return "unknown", "distro_unimportant", "Debian 将此项标为 unimportant：通常表示漏洞代码没有进入安装包，或在实际条件下不构成安全问题；也可能是该包不在 Debian 安全支持范围内" + r.note()
	case r.Status == "open" && (r.NoDSAReason == "ignored" || r.urgency() == "end-of-life"):
		return "affected", "distro_unfixed", "Debian 对当前发行版源包仍标记为 open，且没有修复计划" + r.note()
	case r.Status == "open":
		return "affected", "distro_pending", "Debian 对当前发行版源包仍标记为 open" + r.note()
	case r.Status == "undetermined":
		return "unknown", "distro_triage", "Debian 跟踪器未给出可验证的受影响结论"
	case version == "" || r.Status == "resolved" && r.Fixed == "":
		return "unknown", "version_missing", "Debian 跟踪器未给出可验证的受影响结论"
	}
	return "unknown", "condition_unverified", "Debian 跟踪器未给出可验证的受影响结论"
}

func (r debRelease) note() string {
	if r.NoDSA == "" {
		return ""
	}
	return "；发行版说明：" + r.NoDSA
}

// Debian matches installed source packages against the security tracker.
// previous supplies the findings whose history a package line may not hide.
func Debian(ctx context.Context, path string, src Source, s inventory.Snapshot, previous []Finding) (*DistroMatch, error) {
	codename := map[string]string{"12": "bookworm", "13": "trixie", "11": "bullseye"}[s.OS["VERSION_ID"]]
	if codename == "" {
		return nil, errors.New("unsupported Debian release")
	}
	installed := map[string][]inventory.Package{}
	for _, p := range s.Packages {
		name, _ := SourcePackage(p.Name, p.Version, p.Source)
		installed[name] = append(installed[name], p)
	}
	f, e := os.Open(path)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	match := newDistroMatch("debian", src, s, previous)
	e = walkDebian(ctx, json.NewDecoder(io.LimitReader(f, 128<<20)), func(name string) bool { return len(installed[name]) > 0 }, func(name, id string, ad *debAdvisory) error {
		r, ok := ad.Releases[codename]
		if !ok {
			return nil
		}
		for _, p := range installed[name] {
			if e := match.debian(p, id, ad.Description, r); e != nil {
				return e
			}
		}
		return nil
	})
	if e != nil {
		return nil, e
	}
	return match, nil
}

func (m *DistroMatch) debian(p inventory.Package, id, description string, r debRelease) error {
	m.Records++
	_, version := SourcePackage(p.Name, p.Version, p.Source)
	status, code, reason := r.verdict(version)
	kind := ""
	switch {
	case status == "not_affected":
		kind = SettledFixed
	case code == "distro_unimportant":
		kind = SettledUnimportant
	case r.Status != "resolved" && kernelHeaderPackage(p):
		kind = SettledHeaders
	}
	if kind != "" && m.settle(p, id, kind) {
		return nil
	}
	finding := m.links.finding(p, id, "debian", status, reason, r.Fixed)
	if finding.ReasonCode == "" {
		finding.ReasonCode = code
	}
	finding.Severity = severity(r.urgency())
	finding.Summary = clip(description, 3000)
	finding.References = []Reference{{URL: "https://security-tracker.debian.org/tracker/" + id, Retrieved: m.source.Retrieved, SHA256: m.source.SHA256}}
	m.Findings = append(m.Findings, finding)
	if len(m.Findings) > 50000 {
		return errors.New("Debian finding budget exceeded")
	}
	return nil
}

type skippedJSON struct{}

func (*skippedJSON) UnmarshalJSON([]byte) error { return nil }

// walkDebian reads the tracker one advisory at a time. The kernel's records
// alone are larger than the memory a small host can spare.
func walkDebian(ctx context.Context, d *json.Decoder, wanted func(name string) bool, visit func(name, id string, ad *debAdvisory) error) error {
	key := func() (string, error) {
		t, e := d.Token()
		if e != nil {
			return "", e
		}
		name, ok := t.(string)
		if !ok {
			return "", errors.New("invalid Debian feed key")
		}
		return name, nil
	}
	open := func() error {
		if t, e := d.Token(); e != nil || t != json.Delim('{') {
			return errors.New("invalid Debian feed")
		}
		return nil
	}
	if e := open(); e != nil {
		return e
	}
	for seen := 0; d.More(); {
		name, e := key()
		if e != nil {
			return e
		}
		if e = open(); e != nil {
			return e
		}
		keep := wanted(name)
		for ; d.More(); seen++ {
			if seen%512 == 0 {
				if e := workload.Checkpoint(ctx, "分段匹配 Debian 漏洞情报"); e != nil {
					return e
				}
				if e := ctx.Err(); e != nil {
					return e
				}
			}
			id, e := key()
			if e != nil {
				return e
			}
			if !keep {
				if e = d.Decode(&skippedJSON{}); e != nil {
					return e
				}
				continue
			}
			var ad debAdvisory
			if e = d.Decode(&ad); e != nil {
				return e
			}
			if e = visit(name, id, &ad); e != nil {
				return e
			}
		}
		if _, e = d.Token(); e != nil {
			return e
		}
	}
	if _, e := d.Token(); e != nil {
		return e
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return errors.New("trailing Debian feed data")
	}
	return nil
}

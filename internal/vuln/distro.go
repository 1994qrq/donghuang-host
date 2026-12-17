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

func packageFinding(s inventory.Snapshot, p inventory.Package, id, path, status, reason, fixed string) Finding {
	runtimeUnknown := false
	manager := "dpkg"
	if path == "alinux" {
		manager = "rpm"
	}
	f := Finding{ID: identity(id, p.Name, p.Architecture, path), Vulnerability: id, Aliases: []string{id}, Component: p.Name, Ecosystem: s.OS["ID"], Installed: p.Version, Fixed: fixed, Status: status, Reason: reason, Path: path, Severity: "unknown", AssetIDs: []string{}, EvidenceIDs: []string{identity(manager, p.Name, p.Version, p.Architecture, p.Source)}, Conditions: []Condition{}, References: []Reference{}}
	f.SourcePackage, f.SourceVersion = SourcePackage(p.Name, p.Version, p.Source)
	f.Architecture = p.Architecture
	for _, a := range s.Assets {
		for _, ap := range a.Packages {
			if ap.Name == p.Name && (path != "alinux" || ap.Architecture == p.Architecture && ap.Version == p.Version) {
				f.DirectAssetIDs = appendUnique(f.DirectAssetIDs, a.ID)
			}
		}
		for _, ap := range a.RuntimePackages {
			if ap.Name == p.Name && (path != "alinux" || ap.Architecture == p.Architecture && ap.Version == p.Version) {
				f.IndirectAssetIDs = appendUnique(f.IndirectAssetIDs, a.ID)
			}
		}
		linked := append(append([]inventory.Package{}, a.Packages...), a.RuntimePackages...)
		for _, ap := range linked {
			if ap.Name == p.Name && (path != "alinux" || ap.Architecture == p.Architecture && ap.Version == p.Version) {
				f.AssetIDs = append(f.AssetIDs, a.ID)
				f.EvidenceIDs = append(f.EvidenceIDs, a.EvidenceIDs...)
				for _, pr := range a.Processes {
					f.RuntimeStale = f.RuntimeStale || pr.RuntimeState == "stale"
					runtimeUnknown = runtimeUnknown || pr.RuntimeState == "unknown"
				}
				break
			}
		}
	}
	if f.RuntimeStale && status == "not_affected" {
		f.Status = "unknown"
		f.ReasonCode = "runtime_stale"
		f.Reason = "磁盘包版本已修复，但关联进程仍映射旧文件；重启服务并复扫后才能确认"
	}
	if runtimeUnknown && status == "not_affected" && !f.RuntimeStale {
		f.Status = "unknown"
		f.ReasonCode = "runtime_unverified"
		f.Reason = "磁盘包版本已修复，但运行文件映射无法核验；请检查权限并在维护窗口重启后复扫"
	}
	if fixed != "" {
		f.Remediation = "安装发行版提供的修复包（至少 " + fixed + "），在维护窗口重启关联服务，然后重新扫描"
	} else {
		f.Remediation = "核对上游修复状态；修复前限制不必要的访问并监控相关服务"
	}
	if path != "alinux" && packageName.MatchString(p.Name) {
		f.Command = "sudo apt-get update && sudo apt-get install --only-upgrade " + p.Name
	}
	return f
}

type debAdvisory struct {
	Description string `json:"description"`
	Releases    map[string]struct {
		Status       string            `json:"status"`
		Urgency      string            `json:"urgency"`
		Fixed        string            `json:"fixed_version"`
		Repositories map[string]string `json:"repositories"`
		NoDSA        string            `json:"nodsa"`
		NoDSAReason  string            `json:"nodsa_reason"`
	} `json:"releases"`
}

func Debian(ctx context.Context, path string, src Source, s inventory.Snapshot) ([]Finding, error) {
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
	d := json.NewDecoder(io.LimitReader(f, 128<<20))
	t, e := d.Token()
	if e != nil || t != json.Delim('{') {
		return nil, errors.New("invalid Debian feed")
	}
	out := []Finding{}
	for packages := 0; d.More(); packages++ {
		if packages%32 == 0 {
			if err := workload.Checkpoint(ctx, "分段匹配 Debian 漏洞情报"); err != nil {
				return nil, err
			}
		}
		if e = ctx.Err(); e != nil {
			return nil, e
		}
		k, e := d.Token()
		if e != nil {
			return nil, e
		}
		name, ok := k.(string)
		if !ok {
			return nil, errors.New("invalid package key")
		}
		var raw json.RawMessage
		if e = d.Decode(&raw); e != nil {
			return nil, e
		}
		pkgs := installed[name]
		if len(pkgs) == 0 {
			continue
		}
		var advisories map[string]debAdvisory
		if e = json.Unmarshal(raw, &advisories); e != nil {
			return nil, e
		}
		for id, ad := range advisories {
			r, ok := ad.Releases[codename]
			if !ok {
				continue
			}
			for _, p := range pkgs {
				_, sv := SourcePackage(p.Name, p.Version, p.Source)
				status, reason := "unknown", "Debian 跟踪器未给出可验证的受影响结论"
				if r.Status == "open" {
					status = "affected"
					reason = "Debian 对当前发行版源包仍标记为 open"
				}
				if r.Status == "resolved" && r.Fixed == "0" {
					status = "not_affected"
					reason = "Debian 明确标记该发行版源包不受影响（fixed_version=0）"
				} else if r.Status == "resolved" && debVersion.MatchString(r.Fixed) && debVersion.MatchString(sv) {
					status = "affected"
					reason = "源包版本低于 Debian 发行版修复版本"
					if CompareDeb(sv, r.Fixed) >= 0 {
						status = "not_affected"
						reason = "源包版本已达到 Debian 发行版修复版本"
					}
				}
				finding := packageFinding(s, p, id, "debian", status, reason, r.Fixed)
				if finding.ReasonCode == "" {
					switch {
					case r.Status == "open" && r.NoDSAReason == "ignored":
						finding.ReasonCode = "distro_unfixed"
						finding.Reason += "；发行版说明：" + r.NoDSA
					case r.Status == "open":
						finding.ReasonCode = "distro_pending"
						if r.NoDSA != "" {
							finding.Reason += "；发行版说明：" + r.NoDSA
						}
					case r.Status == "undetermined":
						finding.ReasonCode = "distro_triage"
					case sv == "" || r.Status == "resolved" && r.Fixed == "":
						finding.ReasonCode = "version_missing"
					case status == "unknown":
						finding.ReasonCode = "condition_unverified"
					default:
						finding.ReasonCode = "distro_confirmed"
					}
				}
				finding.Severity = severity(strings.TrimSuffix(r.Urgency, "**"))
				finding.Summary = clip(ad.Description, 3000)
				finding.References = []Reference{{URL: "https://security-tracker.debian.org/tracker/" + id, Retrieved: src.Retrieved, SHA256: src.SHA256, Excerpt: clip(ad.Description+"\n"+r.NoDSA, 4000)}}
				out = append(out, finding)
				if len(out) > 50000 {
					return nil, errors.New("Debian finding budget exceeded")
				}
			}
		}
	}
	if _, e = d.Token(); e != nil {
		return nil, e
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return nil, errors.New("trailing Debian feed data")
	}
	return out, nil
}

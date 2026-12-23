package vuln

import "donghuang/internal/inventory"

// packageLinks answers which services use an installed package. A feed holds
// tens of thousands of advisories for a few hundred packages, so the services
// are walked once per scan instead of once per advisory.
type packageLinks struct {
	inventory inventory.Snapshot
	staleness *inventory.PackageStaleness
	manager   string
	exact     bool // rpm keeps several versions of one name installed
	links     map[string]*packageLink
	evidence  map[string][]string
}

type packageLink struct {
	direct, indirect, assets, evidence []string
	stale, unknown                     bool
	last                               int
}

func linkPackages(s inventory.Snapshot, path string) *packageLinks {
	l := &packageLinks{inventory: s, staleness: inventory.NewPackageStaleness(s), manager: "dpkg", links: map[string]*packageLink{}, evidence: map[string][]string{}}
	if path == "alinux" {
		l.manager, l.exact = "rpm", true
	}
	for i, a := range s.Assets {
		use := func(p inventory.Package) *packageLink {
			key := l.key(p)
			link := l.links[key]
			if link == nil {
				link = &packageLink{last: -1}
				l.links[key] = link
			}
			if link.last == i {
				return link
			}
			link.last = i
			link.assets = append(link.assets, a.ID)
			link.evidence = append(link.evidence, a.EvidenceIDs...)
			for _, process := range a.Processes {
				link.stale = link.stale || l.staleness.Unowned(process)
				link.unknown = link.unknown || process.RuntimeState == "unknown"
			}
			return link
		}
		for _, p := range a.Packages {
			link := use(p)
			link.direct = appendUnique(link.direct, a.ID)
		}
		for _, p := range a.RuntimePackages {
			link := use(p)
			link.indirect = appendUnique(link.indirect, a.ID)
		}
	}
	return l
}

func (l *packageLinks) key(p inventory.Package) string {
	if l.exact {
		return p.Name + "\x00" + p.Architecture + "\x00" + p.Version
	}
	return p.Name
}

func (l *packageLinks) runtimeUnknown(p inventory.Package) bool {
	link := l.links[l.key(p)]
	return link != nil && link.unknown
}

// Findings of one package share these lists. Capacity ends at the length, so
// a later append copies instead of writing into a sibling's evidence.
func shared(values []string) []string { return values[:len(values):len(values)] }

// packageFindingID names one advisory in one installed package. Several builds
// of the kernel are installed side by side, so theirs carry the version too.
func packageFindingID(p inventory.Package, id, path string) string {
	if path == "alinux" && (p.Source == "kernel" || p.Source == "kernel-rt") {
		return identity(id, p.Name, p.Architecture, path, p.Version)
	}
	return identity(id, p.Name, p.Architecture, path)
}

func (l *packageLinks) finding(p inventory.Package, id, path, status, reason, fixed string) Finding {
	f := Finding{ID: packageFindingID(p, id, path), Vulnerability: id, Aliases: []string{id}, Component: p.Name, Ecosystem: l.inventory.OS["ID"], Installed: p.Version, Fixed: fixed, Status: status, Reason: reason, Path: path, Severity: "unknown", AssetIDs: []string{}, Conditions: []Condition{}, References: []Reference{}}
	f.SourcePackage, f.SourceVersion = SourcePackage(p.Name, p.Version, p.Source)
	f.Architecture = p.Architecture
	link := l.links[l.key(p)]
	key := p.Name + "\x00" + p.Version + "\x00" + p.Architecture + "\x00" + p.Source
	if l.evidence[key] == nil {
		ids := []string{identity(l.manager, p.Name, p.Version, p.Architecture, p.Source)}
		if link != nil {
			ids = append(ids, link.evidence...)
		}
		l.evidence[key] = ids
	}
	f.EvidenceIDs = shared(l.evidence[key])
	f.RuntimeStale = l.staleness.Package(p.Name, p.Architecture)
	runtimeUnknown := false
	if link != nil {
		f.AssetIDs, f.DirectAssetIDs, f.IndirectAssetIDs = shared(link.assets), shared(link.direct), shared(link.indirect)
		f.RuntimeStale, runtimeUnknown = f.RuntimeStale || link.stale, link.unknown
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
	if status == "not_affected" {
		f.Remediation = "安装的版本无需升级；如果有进程还在使用旧文件，在维护窗口重启关联服务后复扫"
	} else if fixed != "" {
		f.Remediation = "安装发行版提供的修复包（至少 " + fixed + "），在维护窗口重启关联服务，然后重新扫描"
	} else {
		f.Remediation = "核对上游修复状态；修复前限制不必要的访问并监控相关服务"
	}
	if status == "affected" && fixed != "" && path != "alinux" && packageName.MatchString(p.Name) {
		f.Command = "sudo apt-get update && sudo apt-get install --only-upgrade " + p.Name
	}
	return f
}

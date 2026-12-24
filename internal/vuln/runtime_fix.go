package vuln

import (
	"slices"
	"strings"

	"donghuang/internal/inventory"
)

// panelRoot is where 宝塔 (and its international edition) installs services.
const panelRoot = "/www/server/"

// releaseBranch is the line of releases that receives its fixes together:
// 8.2 for PHP and Python, 20 for Node.js.
func releaseBranch(component, version string) string {
	parts := strings.Split(version, ".")
	if component == "nodejs" || len(parts) < 2 {
		return parts[0]
	}
	return parts[0] + "." + parts[1]
}

// otherBranchFixes lists the releases that fix a problem when the branch in use
// gets no fix any more. An old PHP is matched by one long range that ends in a
// newer branch, and "no fix published" would be the wrong thing to tell its
// owner: there is one, and it means changing the branch.
func otherBranchFixes(ranges []UpstreamRange, component, version string) string {
	latest := map[string]string{}
	for _, raw := range ranges {
		r, valid := runtimeNVDRange(raw, component)
		if !valid || r.Upper == "" || r.UpperInclusive || CompareDeb(r.Upper, version) <= 0 {
			continue
		}
		if branch := releaseBranch(component, r.Upper); latest[branch] == "" || CompareDeb(r.Upper, latest[branch]) > 0 {
			latest[branch] = r.Upper
		}
	}
	fixes := []string{}
	for _, fix := range latest {
		fixes = append(fixes, fix)
	}
	slices.SortFunc(fixes, CompareDeb)
	return strings.Join(fixes, " / ")
}

// fixedElsewhere reports that a fix exists, but not in the installed branch.
func fixedElsewhere(f *Finding) bool {
	if f.Path != "upstream_runtime" || f.Fixed == "" {
		return false
	}
	branch := releaseBranch(f.Component, f.Installed)
	for _, fix := range strings.Split(f.Fixed, " / ") {
		if releaseBranch(f.Component, fix) == branch {
			return false
		}
	}
	return true
}

// runtimeAdvice replaces the general advice where it would lead the owner
// nowhere. A branch without a fix has to be left. 宝塔 builds PHP itself, so a
// package manager has nothing to upgrade: the panel installs the newer PHP next
// to the old one, and each site is switched over. The Python that runs the
// panel is replaced by the panel's own update.
func runtimeAdvice(g *Finding, members []Finding, components []inventory.RuntimeComponent) {
	if workClass(g) == WorkSettled {
		return
	}
	executables := map[string]string{}
	for _, c := range components {
		executables[c.ID] = c.Executable
	}
	open, elsewhere, panel, panelPHP := 0, true, true, true
	for i := range members {
		m := &members[i]
		if workClass(m) == WorkSettled {
			continue
		}
		open++
		elsewhere = elsewhere && !m.RuntimeStale && fixedElsewhere(m)
		for _, id := range m.RuntimeComponentIDs {
			panel = panel && strings.HasPrefix(executables[id], panelRoot+"panel/")
			panelPHP = panelPHP && strings.HasPrefix(executables[id], panelRoot+"php/")
		}
		if len(m.RuntimeComponentIDs) == 0 {
			panel, panelPHP = false, false
		}
	}
	switch {
	case open == 0:
	case panel:
		g.NextAction = "这是宝塔面板自己的运行环境，随面板升级一起更新；不要在里面单独替换软件包"
	case elsewhere && panelPHP:
		g.NextAction = "这个 PHP 分支没有修复；在宝塔软件商店安装列出的新版本，把网站切换过去，再停用旧版本"
	case elsewhere:
		g.NextAction = "这个版本分支没有修复；改用列出的修复版本之一，重启对应实例后复扫"
	}
}

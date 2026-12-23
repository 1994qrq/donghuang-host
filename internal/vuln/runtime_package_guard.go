package vuln

import (
	"regexp"
	"strings"

	"donghuang/internal/inventory"
)

var interpreterPackage = regexp.MustCompile(`^(?:nodejs|libnode[0-9]+|python3(?:\.[0-9]+)?(?:-minimal|-stdlib|-dev|-venv)?|libpython3(?:\.[0-9]+)?(?:-minimal|-stdlib|-dev)?)$`)

// kernelHeader names packages built from the kernel source that contain only
// headers or build tools. No kernel runs from them.
var kernelHeader = regexp.MustCompile(`^linux-(?:libc-dev$|headers-|kbuild-|compiler-)`)

func kernelHeaderPackage(p inventory.Package) bool {
	source, _ := SourcePackage(p.Name, p.Version, p.Source)
	return source == "linux" && kernelHeader.MatchString(p.Name)
}

// unattestedRuntimePackages lists packages of running Node or Python copies
// whose files were not shown to come from the package.
func unattestedRuntimePackages(s inventory.Snapshot) map[string]bool {
	names := map[string]bool{}
	for _, c := range s.RuntimeComponents {
		if c.Component != "nodejs" && c.Component != "python" {
			continue
		}
		if c.OwnershipGap != "" || c.State != "package_managed" {
			for _, p := range c.Packages {
				names[p.Name] = true
			}
		}
	}
	return names
}

// A package name/version is not an origin certificate. In particular NodeSource
// and third-party Python packages must not inherit a same-named USN/DSA verdict.
// RPM distributor provenance is handled separately; running Node/Python objects
// still need their on-disk package content verified before a firm conclusion.
func originUnverified(path, component, source string, unattested map[string]bool) bool {
	if unattested[component] {
		return true
	}
	return (path == "ubuntu" || path == "debian") && (interpreterPackage.MatchString(component) || interpreterPackage.MatchString(strings.Split(source, " ")[0]))
}

func guardRuntimePackageFindings(out *Snapshot, s inventory.Snapshot) {
	unattested := unattestedRuntimePackages(s)
	for i := range out.Findings {
		f := &out.Findings[i]
		if !DistroPath(f.Path) || f.Status == "removed" || !originUnverified(f.Path, f.Component, f.SourcePackage, unattested) {
			continue
		}
		f.Status, f.ReasonCode, f.Reason = "unknown", "package_content_origin_unverified", "包名及版本匹配不能证明当前运行文件来自该发行版；需核对包来源、启动器与核心库的原包摘要，暂不确认受影响或已修复"
		f.Conditions = append(f.Conditions, Condition{Description: "运行代码内容与发行版包来源需核验", Status: "unknown", EvidenceIDs: f.EvidenceIDs})
	}
}

package vuln

import (
	"strings"
	"time"

	"donghuang/internal/inventory"
)

// A removal receipt stays readable this long, then leaves the list.
const removalHistory = 7 * 24 * time.Hour

// assessPackageRemovals closes findings about packages that are no longer
// installed. Without it every removed package leaves its advisories behind as
// "evidence missing", which nobody can ever resolve. A receipt needs a complete
// package list and a complete process survey: a service still running deleted
// files keeps the finding open.
func assessPackageRemovals(out *Snapshot, s inventory.Snapshot) {
	if !inventory.CollectionComplete(s, "packages", "owners", "processes", "os") || s.PackageDBIdentity == "" || s.CollectedAt.IsZero() {
		return
	}
	installed := map[string]bool{}
	for _, p := range s.Packages {
		installed[p.Name] = true
		installed[p.Name+"\x00"+p.Architecture] = true
		installed[p.Name+"\x00"+p.Architecture+"\x00"+p.Version] = true
	}
	evidence := newScanEvidence(s)
	expired := 0
	for i := range out.Findings {
		f := &out.Findings[i]
		if !DistroPath(f.Path) || f.ReasonCode != "evidence_missing" || f.Component == "" {
			continue
		}
		name := f.Component
		if f.Architecture != "" {
			name += "\x00" + f.Architecture
		}
		reason := "软件包已从本机卸载，本轮全进程核对也没有发现仍在使用的旧文件"
		if f.Path == "alinux" && f.Installed != "" && f.SourcePackage == "kernel" {
			// Kernel tools are recorded per build. Replacing one leaves the
			// records of the old build without a package to check.
			name += "\x00" + f.Installed
			reason = "旧版本 " + f.Installed + " 已不在本机，本轮全进程核对也没有发现仍在使用的旧文件；现有版本单独核对"
		}
		// The kernel keeps running after its package is gone.
		if installed[name] || strings.HasPrefix(f.Component, "linux-image-") || strings.HasPrefix(f.Component, "linux-modules-") || bootKernelComponent(f.Component) || f.SourcePackage == "kernel-rt" {
			continue
		}
		survey := evidence.runtimeProof(f.Component, f.Architecture)
		if survey == "" {
			continue
		}
		subject := identity("package", f.Path, f.Component, f.Architecture)
		removedAt, prior := s.CollectedAt, f.EvidenceIDs
		if r := f.LastRemoval; r != nil && r.SubjectKey == subject {
			removedAt, prior = r.CollectedAt, r.PreviousEvidenceIDs
		}
		if s.CollectedAt.Sub(removedAt) > removalHistory {
			f.Status = ""
			expired++
			continue
		}
		proof := identity("package-removed-v1", subject, survey, s.PackageDBIdentity, s.CollectedAt.String())
		f.LastRemoval = &RemovalEvidence{SubjectKey: subject, ProofID: proof, CollectedAt: removedAt, Scope: "本机软件包数据库与本轮全进程文件映射；移除不等于漏洞已修复", Exclusions: []string{"未检查容器、备份和手工复制的同名文件"}, PreviousEvidenceIDs: append([]string{}, prior...)}
		f.Status, f.ReasonCode = "removed", "package_removed"
		f.Reason = reason
		f.RuntimeDisposition = "removed"
		f.RuntimeStale, f.RuntimeScopeUnknown, f.NeedsRevalidation = false, false, false
		f.PendingRuntimeProcesses, f.RuntimeObservations, f.RuntimeProcesses = nil, nil, nil
		f.AssetIDs, f.DirectAssetIDs, f.IndirectAssetIDs, f.RuntimeTargetKeys = []string{}, nil, nil, nil
		f.EvidenceIDs = []string{s.PackageDBIdentity, survey, proof}
		f.Command = ""
		f.Remediation = "无需处理；回执保留 7 天，重新安装后会再次核对"
	}
	if expired == 0 {
		return
	}
	kept := make([]Finding, 0, len(out.Findings)-expired)
	for _, f := range out.Findings {
		if f.Status != "" {
			kept = append(kept, f)
		}
	}
	out.Findings = kept
}

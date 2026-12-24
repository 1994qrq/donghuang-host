package vuln

import (
	"donghuang/internal/inventory"
	"slices"
	"strings"
	"time"
)

// RemovalEvidence certifies only that this exact installed kernel object has
// left the inspected local boot scope. It is never a successful repair retest.
type RemovalEvidence struct {
	SubjectKey          string    `json:"subject_key"`
	Release             string    `json:"release"`
	ProofID             string    `json:"proof_id"`
	CollectedAt         time.Time `json:"collected_at"`
	Scope               string    `json:"scope"`
	Exclusions          []string  `json:"exclusions"`
	PreviousEvidenceIDs []string  `json:"previous_evidence_ids,omitempty"`
}

func bootKernelComponent(name string) bool {
	switch name {
	case "kernel", "kernel-core", "kernel-modules", "kernel-modules-extra", "kernel-modules-internal":
		return true
	}
	return false
}

// bootsKernel reports whether an upgrade of these packages takes a reboot.
func bootsKernel(packages []PackageAssessment) bool {
	return slices.ContainsFunc(packages, func(p PackageAssessment) bool {
		return bootKernelComponent(strings.Replace(p.Name, "kernel-rt", "kernel", 1)) || strings.HasPrefix(p.Name, "linux-image-")
	})
}

func kernelFindingRelease(f Finding) string {
	if f.Path != "alinux" || f.SubjectKind != "installed_package" || f.SourcePackage != "kernel" || !bootKernelComponent(f.Component) || (f.Architecture != "x86_64" && f.Architecture != "aarch64") {
		return ""
	}
	evr, err := ParseRPMEVR(f.Installed)
	if err != nil || kernelBranchKey(f.Installed) == "" {
		return ""
	}
	return evr.Version + "-" + evr.Release + "." + f.Architecture
}

func assessKernelRemovals(out *Snapshot, previous Snapshot, s inventory.Snapshot) {
	old := map[string]*Finding{}
	for i := range previous.Findings {
		old[previous.Findings[i].ID] = &previous.Findings[i]
	}
	for i := range out.Findings {
		f := &out.Findings[i]
		before, existed := old[f.ID]
		release := kernelFindingRelease(*f)
		if !existed || release == "" || before.Installed != f.Installed || before.Architecture != f.Architecture {
			continue
		}
		f.LastRemoval = before.LastRemoval
		// Reinstallation must re-open the normal version judgment. Family members
		// with this EVR also block removal; tool/header/library judgments are not
		// themselves made terminal through this boot-specific path.
		present := false
		for _, p := range s.Packages {
			if p.Architecture == f.Architecture && p.Version == f.Installed && bootKernelComponent(p.Name) {
				present = true
				break
			}
		}
		if present {
			continue
		}
		f.Status, f.ReasonCode, f.Reason = "unknown", "kernel_removal_unverified", "旧内核包本轮未读到；运行内核、挂载和启动残留尚不足以证明已移除"
		f.RuntimeDisposition = "unverified"
		k, prior := s.Kernel, previous.Kernel
		if k == nil || prior == nil || before.HostSubjectKey == "" || before.HostSubjectKey != k.SubjectKey || f.HostSubjectKey != before.HostSubjectKey || prior.SubjectKey != k.SubjectKey || k.State != "verified" || k.EvidenceID == "" || k.BootAudit == nil || !inventory.CollectionComplete(s, "packages", "owners", "kernel", "os") || s.PackageDBIdentity == "" || s.CollectedAt.IsZero() || s.Status == "error" {
			continue
		}
		if residual := inventory.KernelReleaseResiduals(k, release); len(residual) > 0 {
			f.ReasonCode = "kernel_boot_residual"
			f.Reason = "包库已不含旧版本，但本地启动范围仍有残留：" + strings.Join(residual[:min(len(residual), 6)], "；")
			f.RuntimeDisposition = "boot_residual"
			continue
		}
		if k.BootAudit.State != "complete" || k.BootAudit.EvidenceID == "" || k.DefaultState != "verified" || k.Release == release || k.DefaultRelease == release || k.BootState != "complete" {
			continue
		}
		proof := identity("kernel-removed-v1", k.SubjectKey, f.Component, f.Installed, f.Architecture, k.EvidenceID, k.BootAudit.EvidenceID, s.PackageDBIdentity, s.CollectedAt.String())
		priorEvidence := append([]string{}, before.EvidenceIDs...)
		if before.LastRemoval != nil {
			priorEvidence = append([]string{}, before.LastRemoval.PreviousEvidenceIDs...)
		}
		f.LastRemoval = &RemovalEvidence{SubjectKey: k.SubjectKey, Release: release, ProofID: proof, CollectedAt: s.CollectedAt, Scope: "明确版本的本机安装包及已核验的本地启动入口；不等于修复或救援镜像安全", Exclusions: append([]string{}, k.BootAudit.Exclusions...), PreviousEvidenceIDs: priorEvidence}
		f.Status, f.ReasonCode = "removed", "kernel_removed"
		f.Reason = "同一主机的旧内核族包已消失，当前及默认内核均非该版本，已检查本地启动范围没有对应镜像、initramfs、模块或配置引用；救援镜像内部版本另待核验"
		f.RuntimeDisposition = "removed"
		f.RuntimeStale, f.RuntimeScopeUnknown, f.NeedsRevalidation = false, false, false
		f.PendingKernelVersion, f.KernelRestartReady = "", false
		f.PendingRuntimeProcesses = nil
		f.AssetIDs, f.DirectAssetIDs, f.IndirectAssetIDs = nil, nil, nil
		f.RuntimeTargetKeys = nil
		f.EvidenceIDs = []string{k.EvidenceID, k.BootAudit.EvidenceID, s.PackageDBIdentity, proof}
		f.Command = ""
		f.Remediation = "保留移除回执；救援镜像与外部启动路径单独核验。再次安装或缺少本轮证明时重新打开此项；这不是漏洞修复回执"
	}
}

func removalCoverage(f Finding) Coverage {
	r, kind := f.LastRemoval, "kernel_removal"
	if f.ReasonCode == "package_removed" {
		kind = "package_removal"
	}
	return Coverage{ID: r.ProofID, Kind: kind, Path: f.Path, Ecosystem: f.Ecosystem, Component: f.Component, Architecture: f.Architecture, Version: f.Installed, FindingID: f.ID, Conclusion: "removed", CollectedAt: r.CollectedAt, State: "checked", Detail: r.Scope, Records: 1, RuntimeProofVersion: 3, RuntimeProofID: r.ProofID, TargetKeys: []string{r.SubjectKey}, EvidenceIDs: append([]string{}, f.EvidenceIDs...), EvidenceCount: len(f.EvidenceIDs), EvidenceDigest: hash([]byte(strings.Join(f.EvidenceIDs, "\n")))}
}

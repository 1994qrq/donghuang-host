package hostagent

import (
	"donghuang/internal/vuln"
	"testing"
)

func TestKernelDefaultRiskDoesNotRewriteRunningVerdict(t *testing.T) {
	s := vuln.Snapshot{Findings: []vuln.Finding{
		{Path: "alinux_kernel", Vulnerability: "CVE-2099-1234", Status: "not_affected"},
		{Path: "alinux", Vulnerability: "CVE-2099-1234", Status: "affected", RuntimeDisposition: "default_boot"},
		{Path: "alinux", Vulnerability: "CVE-2099-1234", Status: "affected", RuntimeDisposition: "default_boot"},
		{Path: "alinux", Vulnerability: "CVE-2099-5678", Status: "unknown", RuntimeDisposition: "default_boot", NeedsRevalidation: true},
	}}
	c := kernelAssessmentCounts(s)
	if c["affected"] != 0 || c["not_affected"] != 1 || c["default_affected"] != 1 || c["default_needs_revalidation"] != 1 {
		t.Fatal(c)
	}
}

package hostagent

import (
	"context"
	"donghuang/internal/intelligence"
	"donghuang/internal/inventory"
	"donghuang/internal/vuln"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func seedTrustedConsole(t *testing.T, a *Agent) {
	t.Helper()
	now := time.Now().UTC()
	inv := inventory.Snapshot{Status: "ready", CollectedAt: now, OS: map[string]string{"ID": "debian", "VERSION_ID": "12"}, Packages: []inventory.Package{{Name: "libfoo", Version: "1.0-1", Source: "foo (1.0-1)", Architecture: "amd64"}}}
	feed := `{"foo":{"CVE-2099-1234":{"description":"隔离浏览器夹具，非真实漏洞数据","releases":{"bookworm":{"status":"resolved","fixed_version":"2.0-1","urgency":"high"}}}}}`
	if _, err := a.vulnEngine.Import(context.Background(), "distro", strings.NewReader(feed), inv); err != nil {
		t.Fatal(err)
	}
	options := vuln.DefaultOptions()
	options.Online = false
	options.RecentAI = false
	before := a.vulnEngine.Scan(context.Background(), inv, vuln.Empty(), options, intelligence.Provider{}, false, &intelligence.Budget{}, func(string) {})
	a.inventory, a.vulnState = inv, before
	original := []Retest{{FindingID: "legacy-fixture", Vulnerability: "CVE-2099-0002", Component: "历史测试组件", Outcome: "fixed", Detail: "旧版本仅因条目消失而认为已修复（测试数据）", Requested: now.Add(-time.Hour), Finished: now.Add(-time.Minute)}}
	raw, _ := json.Marshal(original)
	if err := writeConfigBytes(a.retestFile(), raw); err != nil {
		t.Fatal(err)
	}
	a.loadRetests()
	publishTestReadModels(t, a)
	group := a.groupedVulnerabilitiesLocked().At(0)
	if _, err := a.RequestRetest(group.ID, a.revision); err != nil {
		t.Fatal(err)
	}
	inv.Status, inv.Packages, inv.CollectedAt = "partial", nil, time.Now().UTC()
	after := a.vulnEngine.Scan(context.Background(), inv, before, options, intelligence.Provider{}, false, &intelligence.Budget{}, func(string) {})
	a.inventory, a.vulnState = inv, after
	a.resolveRetests(after)
	a.assess.Last = &Assessment{ID: "trusted-fixture", State: "done", Started: now.Add(-time.Minute), Finished: now, Lookups: 1, Rounds: 2, EvidenceVersion: 1, Summary: "隔离UI夹具：模型原文不等于系统验证", Findings: []AssessFinding{{ID: "fixture-risk", Title: "隔离示例服务需要复核", Seen: "监听清单中观察到示例服务", Why: "本条是静态模型输出夹具，未进行利用验证", Severity: "high", Steps: []string{"查看证据并记录人工复核结果"}, EvidenceLevel: "inferred", Lifecycle: "unreviewed", NotReviewed: true, Checks: []ChatCheck{{Tool: "listeners", RunID: "trusted-fixture", Step: 1, EvidenceID: "trusted-fixture:1", ObservedAt: now, ResultHash: "original-fixture-evidence", Result: "示例监听清单"}}}}, Log: []ChatCheck{{Tool: "listeners", RunID: "trusted-fixture", Step: 1, EvidenceID: "trusted-fixture:1", ObservedAt: now, Result: "示例监听清单"}}, Coverage: []AssessTarget{{ID: "example", Label: "隔离示例服务", State: "inventoried", Detail: "只列出清单，尚未验证可利用性"}, {ID: "uninspected", Label: "尚未查看的示例服务", State: "uninspected", Detail: "本轮尚未针对该目标核查"}}}
	if err := a.persistAssessLocked(); err != nil {
		t.Fatal(err)
	}
}

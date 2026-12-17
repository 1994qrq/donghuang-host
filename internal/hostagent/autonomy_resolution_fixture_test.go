package hostagent

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"
)

func seedUnknownClosureConsole(t *testing.T, a *Agent) {
	t.Helper()
	seedAutonomyConsole(t, a)
	now := time.Now().UTC()
	a.autonomy.Cases = []autonomyCase{
		{ID: "11111111111111111111111111111111", JobID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", CaseKey: "unknown-fixture-key", State: "uncertain", Created: now, Updated: now, OperationKind: "action", Action: &ActionRequest{Kind: "block", Source: "198.51.100.20"}, Detail: "隔离夹具：回执未知，保留证据，不声称成功"},
		{ID: "22222222222222222222222222222222", JobID: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", CaseKey: "running-fixture-key", State: "uncertain", Created: now, Updated: now, OperationKind: "action", Action: &ActionRequest{Kind: "stop_service", Unit: "fixture.service"}, Detail: "隔离夹具：root回执仍在运行"},
		{ID: "33333333333333333333333333333333", JobID: "cccccccccccccccccccccccccccccccc", CaseKey: "submitted-fixture-key", State: "submitted", Created: now, Updated: now, OperationKind: "action", Action: &ActionRequest{Kind: "block", Source: "198.51.100.21"}, Detail: "隔离夹具：已提交，尚未结案"},
	}
	a.services = &hostServiceFixture{receipts: map[string]map[string]any{"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb": {"state": "running", "policy_sha256": "", "control_revision": "", "case_key": "running-fixture-key"}}}
	for _, item := range []struct {
		id      string
		plan    RepairPlan
		receipt map[string]any
	}{
		{"dddddddddddddddddddddddddddddddd", RepairPlan{Title: "隔离夹具：已安装组件维护升级", RollbackBoundary: "软件包版本不能通用降级", PackageAction: &RepairPackageAction{Operation: "upgrade", Manager: "dnf", Packages: []RepairPackage{{Name: "fixture-lib", InstalledVersion: "1.0-1", TargetVersion: "1.1-1"}}}}, map[string]any{"state": "succeeded", "verified": true, "verification_scope": "installed_package_versions", "file_recovery_available": false, "detail": "真实产品接口的合成回执：fixture-lib 版本从1.0-1更新到1.1-1，仅确认安装版本，尚未证明原风险消除", "package_versions_before": map[string]any{"fixture-lib": "1.0-1"}, "package_versions_after": map[string]any{"fixture-lib": "1.1-1"}}},
		{"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee", RepairPlan{Title: "隔离夹具：纯服务重启", RestartUnits: []string{"fixture-app.service"}, RollbackBoundary: "不恢复进程内存，没有文件变更及文件备份"}, map[string]any{"state": "succeeded", "verified": true, "file_recovery_available": false, "detail": "纯服务重启已完成；无文件修改，无文件备份，不能通用撤销进程状态"}},
		{"ffffffffffffffffffffffffffffffff", RepairPlan{Title: "隔离夹具：软件包维护失败", RollbackBoundary: "无通用降级", PackageAction: &RepairPackageAction{Operation: "upgrade", Manager: "auto", Packages: []RepairPackage{{Name: "fixture-lib", InstalledVersion: "1.0-1"}}}}, map[string]any{"state": "failed", "detail": "包管理器预检未通过，安装版本未改变，未确认原风险修复", "file_recovery_available": false, "verified": false}},
	} {
		plan, _ := json.Marshal(item.plan)
		if e := a.writeRepair(repairRequest{ID: item.id, Created: now, Operation: "autonomous", PlanJSON: string(plan)}); e != nil {
			t.Fatal(e)
		}
		writeAuthorityReceipt(t, a, item.id, item.receipt)
		a.autonomy.Cases = append(a.autonomy.Cases, autonomyCase{ID: item.id, JobID: item.id, State: item.receipt["state"].(string), Created: now, Updated: now, Detail: item.plan.Title, Verified: item.receipt["verified"] == true})
	}
	if e := a.saveAutonomyLocked(); e != nil {
		t.Fatal(e)
	}
}

func unknownClosureFixtureHandler(a *Agent, token string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/fixture/close-unknown/bump" {
			next.ServeHTTP(w, r)
			return
		}
		if r.Method != http.MethodPost || r.Header.Get("Authorization") != "Bearer "+token {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		a.autonomyMu.Lock()
		defer a.autonomyMu.Unlock()
		a.autonomy.Cases[0].Updated = time.Now().UTC()
		if e := a.saveAutonomyLocked(); e != nil {
			apiError(w, e)
			return
		}
		writeAPI(w, map[string]any{"simulated": true, "updated_at": a.autonomy.Cases[0].Updated})
	})
}

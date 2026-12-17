package hostagent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"
)

// Read-only root metadata query. Its envelope is never executable through the
// manual /execute endpoint, and it exposes neither environment nor full inspect.
func (a *Agent) inspectContainer(ctx context.Context, id string, z *aliaser) (map[string]any, ChatCheck) {
	check := ChatCheck{Tool: "container_state", Target: id}
	fail := func(err error) (map[string]any, ChatCheck) {
		check.Failed = true
		check.Result = err.Error()
		return map[string]any{"error": err.Error()}, check
	}
	if !fullSHA(id) || !a.repairAvailable() {
		return fail(errors.New("需要完整容器 ID 及在线执行器"))
	}
	plan := RepairPlan{Title: "只读核查本地容器", ContainerAction: &RepairContainerAction{Operation: "inspect", ID: id}}
	b, _ := json.Marshal(plan)
	sha := sha256.Sum256(b)
	job, err := randomID()
	if err != nil {
		return fail(err)
	}
	if err = a.writeRepair(repairRequest{ID: job, Created: time.Now().UTC(), Operation: "container_state", PlanJSON: string(b), PlanSHA: hex.EncodeToString(sha[:])}); err != nil {
		return fail(err)
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return fail(errors.New("容器只读核查超时或被取消，未执行处置"))
		case <-tick.C:
		}
		_, receipt, e := a.readRepair(job)
		if e != nil {
			return fail(e)
		}
		if receipt["state"] == "failed" {
			message, _ := receipt["error"].(string)
			return fail(errors.New("容器核查失败：" + message))
		}
		if receipt["state"] != "observed" {
			continue
		}
		raw, _ := json.Marshal(receipt["container"])
		var result map[string]any
		if json.Unmarshal([]byte(z.text(maskSecrets(string(raw)))), &result) != nil {
			return fail(errors.New("容器核查结果无效"))
		}
		check.Result = "已核查本地容器身份、镜像和实际运行状态"
		check.EvidenceID = job
		var native struct {
			ID string `json:"id"`
		}
		if json.Unmarshal(raw, &native) == nil && native.ID == id && fullSHA(native.ID) {
			nativeFacts(result, &checkExecutionFacts{ContainerIDs: []string{native.ID}})
		}
		return result, check
	}
}

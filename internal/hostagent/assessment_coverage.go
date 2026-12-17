package hostagent

import "donghuang/internal/inventory"

type AssessTarget struct {
	ID          string   `json:"id"`
	Label       string   `json:"label"`
	State       string   `json:"state"`
	Detail      string   `json:"detail"`
	EvidenceIDs []string `json:"evidence_ids,omitempty"`
}

func assessmentTargets(s inventory.Snapshot) []AssessTarget {
	out := []AssessTarget{}
	for _, a := range s.Assets {
		out = append(out, AssessTarget{ID: a.ID, Label: assetRefLabel(a), State: "uninspected", Detail: "本轮尚未针对该目标核查"})
	}
	return out
}
func assessmentRequestTargets(s inventory.Snapshot, r checkRequest) []string {
	out := []string{}
	for _, a := range s.Assets {
		hit := r.Tool == "listeners" || (r.Tool == "http_get" || r.Tool == "port_probe") && r.Port > 0 && int(a.Port) == r.Port
		for _, p := range a.Processes {
			hit = hit || r.Tool == "service" && r.Name != "" && r.Name == p.Unit || r.Tool == "process" && r.PID > 0 && r.PID == p.PID
		}
		if hit {
			out = append(out, a.ID)
		}
	}
	return out
}
func updateAssessmentCoverage(run *Assessment, r checkRequest, c ChatCheck) {
	state, detail := "inspected", "已执行目标查看；尚不代表已排除或验证漏洞"
	if c.Failed {
		state, detail = "blocked", c.Result
	} else if r.Tool == "listeners" {
		state, detail = "inventoried", "已列出监听；尚未针对目标深入核查"
	}
	if len(c.TargetIDs) == 0 {
		id := sensorID("assessment-target", c.Tool, c.Target)
		exists := false
		for _, target := range run.Coverage {
			exists = exists || target.ID == id
		}
		if !exists {
			run.Coverage = append(run.Coverage, AssessTarget{ID: id, Label: checkToolLabels[c.Tool] + " " + c.Target, State: state, Detail: detail})
		}
		c.TargetIDs = []string{id}
	}
	for i := range run.Coverage {
		t := &run.Coverage[i]
		if !stringIn(c.TargetIDs, t.ID) {
			continue
		}
		if state != "inventoried" || t.State == "uninspected" {
			t.State, t.Detail = state, detail
		}
		if len(t.EvidenceIDs) < 32 {
			t.EvidenceIDs = append(t.EvidenceIDs, c.EvidenceID)
		}
	}
}

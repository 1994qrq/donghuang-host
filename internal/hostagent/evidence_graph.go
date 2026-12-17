package hostagent

import (
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"
)

type EvidenceNode struct {
	ID          string         `json:"id"`
	Kind        string         `json:"kind"`
	Title       string         `json:"title"`
	Subtitle    string         `json:"subtitle"`
	State       string         `json:"state"`
	Severity    string         `json:"severity,omitempty"`
	Column      int            `json:"column"`
	AlertID     string         `json:"alert_id,omitempty"`
	EntityID    string         `json:"entity_id,omitempty"`
	EvidenceIDs []string       `json:"evidence_ids"`
	Facts       map[string]any `json:"facts"`
}
type EvidenceEdge struct {
	ID          string   `json:"id"`
	Source      string   `json:"source"`
	Target      string   `json:"target"`
	Relation    string   `json:"relation"`
	State       string   `json:"state"`
	Basis       string   `json:"basis"`
	EvidenceIDs []string `json:"evidence_ids"`
}
type EvidenceGraph struct {
	Nodes           []EvidenceNode `json:"nodes"`
	Edges           []EvidenceEdge `json:"edges"`
	TotalAlerts     int            `json:"total_alerts"`
	ShownAlerts     int            `json:"shown_alerts"`
	MissingEvidence int            `json:"missing_evidence"`
	OmittedEvents   int            `json:"omitted_events"`
	Watermark       uint64         `json:"watermark"`
	GeneratedAt     time.Time      `json:"generated_at"`
}

func exactAlertAction(alert Alert, action ActionReceipt) bool {
	if action.AlertID != "" && (action.AlertID == alert.ID || stringIn(alert.MemberIDs, action.AlertID)) {
		return true
	}
	for _, id := range action.RelatedAlertIDs {
		if id == alert.ID || stringIn(alert.MemberIDs, id) {
			return true
		}
	}
	return false
}
func intIn(list []int, v int) bool {
	for _, n := range list {
		if n == v {
			return true
		}
	}
	return false
}
func (a *Agent) suggestedStrategiesLocked(alert Alert) []int {
	out := []int{}
	ip, err := netip.ParseAddr(alert.Source)
	if alert.Action == "protected" || err == nil && a.config.Protected(ip) {
		return []int{9} // Source and port rules cannot stop this protected source.
	}
	if err == nil {
		out = append(out, 22)
	}
	if len(alert.AssetIDs) > 0 || len(alert.AssetContext) > 0 {
		out = append(out, 32)
		// A connection-rate cap suits scanning and credential guessing; it is
		// not proposed for compromise indicators such as a web shell.
		if alert.Kind == "web_probe" || alert.Kind == "web_recon" || alert.Kind == "web_honeypot" || alert.Kind == "port_scan" || alert.Kind == "web_error_burst" || alert.Kind == "web_login_failure" || alert.Kind == "service_connect" || alert.Kind == "web_blind_probe" {
			out = append(out, 4)
		}
	}
	if len(out) == 0 {
		out = append(out, 9)
	}
	return out
}

func (a *Agent) evidenceGraph(r *http.Request) EvidenceGraph {
	a.mu.Lock()
	defer a.mu.Unlock()
	g := EvidenceGraph{Nodes: []EvidenceNode{}, Edges: []EvidenceEdge{}, GeneratedAt: time.Now().UTC(), Watermark: a.state.EventSequence}
	q := r.URL.Query()
	selected := q.Get("alert_id")
	search := strings.ToLower(q.Get("q"))
	candidates := []Alert{}
	for _, alert := range a.state.Alerts {
		if selected != "" && alert.ID != selected {
			continue
		}
		if status := q.Get("status"); selected == "" && status != "" && alertItem(alert, a.state.Reviews).Review.Status != status {
			continue
		}
		if source := q.Get("source"); source != "" && alert.Source != source {
			continue
		}
		if search != "" && !strings.Contains(strings.ToLower(alert.Summary+" "+alert.Source+" "+alert.Kind), search) {
			continue
		}
		candidates = append(candidates, alert)
	}
	sort.SliceStable(candidates, func(i, j int) bool {
		si, sj := alertSeverity(candidates[i].Severity), alertSeverity(candidates[j].Severity)
		if si != sj {
			return si > sj
		}
		return candidates[i].Time.After(candidates[j].Time)
	})
	g.TotalAlerts = len(candidates)
	if len(candidates) > 8 {
		candidates = candidates[:8]
	}
	g.ShownAlerts = len(candidates)
	events := map[string]Event{}
	for _, e := range a.state.Events {
		events[e.ID] = e
	}
	seen := map[string]bool{}
	add := func(n EvidenceNode) {
		if !seen[n.ID] {
			seen[n.ID] = true
			if n.EvidenceIDs == nil {
				n.EvidenceIDs = []string{}
			}
			g.Nodes = append(g.Nodes, n)
		}
	}
	edge := func(source, target, relation, state, basis string, ids ...string) {
		g.Edges = append(g.Edges, EvidenceEdge{ID: source + "→" + target + ":" + relation, Source: source, Target: target, Relation: relation, State: state, Basis: basis, EvidenceIDs: ids})
	}
	catalog := a.strategyCatalogLocked(g.GeneratedAt)
	for _, alert := range candidates {
		aid := alert.ID
		judge := "judgment:" + aid
		origin := "source:" + alert.Source
		sourceLabel := alert.Source
		if sourceLabel == "local" {
			sourceLabel = "本机行为"
		}
		if sourceLabel == "" {
			sourceLabel = "未记录来源"
		}
		add(EvidenceNode{ID: origin, Kind: "source", Title: sourceLabel, Subtitle: "记录中的事件来源", State: "observed", Column: 0, EvidenceIDs: []string{aid}, Facts: map[string]any{"来源": sourceLabel, "依据": "告警来源字段；不代表真实个人身份"}})
		evidence := []string{}
		shown := []Event{}
		for _, id := range alert.Evidence {
			e, ok := events[id]
			if !ok {
				g.MissingEvidence++
				continue
			}
			evidence = append(evidence, id)
			if len(shown) < 3 {
				shown = append(shown, e)
			} else {
				g.OmittedEvents++
			}
		}
		add(EvidenceNode{ID: judge, Kind: "judgment", Title: alert.Summary, Subtitle: "系统判断 · " + alert.Severity, Severity: alert.Severity, State: "assessment", Column: 4, AlertID: aid, EntityID: aid, EvidenceIDs: evidence, Facts: map[string]any{"时间": alert.Time, "规则类型": alert.Kind, "合并次数": alert.Count, "建议": alert.Recommendation, "失陷判断": "版本风险与探测并存不证明利用成功", "处理状态": alertItem(alert, a.state.Reviews).Review.Status}})
		if len(shown) == 0 {
			edge(origin, judge, "告警记录", "assessment", "来源由告警记录保存；原始事件可能已轮转", aid)
		}
		for _, e := range shown {
			eid := "event:" + e.ID
			add(EvidenceNode{ID: eid, Kind: "event", Title: e.Summary, Subtitle: e.Kind, State: "observed", Column: 1, AlertID: aid, EntityID: e.ID, EvidenceIDs: []string{e.ID}, Facts: map[string]any{"事件": e}})
			eventOrigin := origin
			if e.Source != alert.Source {
				eventOrigin = "source:" + e.Source
				label := e.Source
				if label == "" {
					label = "事件未记录来源"
				}
				add(EvidenceNode{ID: eventOrigin, Kind: "source", Title: label, Subtitle: "原始事件的来源字段", State: "observed", Column: 0, EvidenceIDs: []string{e.ID}, Facts: map[string]any{"依据": "原始事件 Source 字段；不沿用告警的其他来源"}})
			}
			edge(eventOrigin, eid, "来源记录", "observed", "来源由此原始事件 Source 字段保存", e.ID)
			edge(eid, judge, "规则依据", "assessment", "事件 ID 被此告警 Evidence 字段引用", e.ID, aid)
		}
		contexts := append([]AssetContext{}, alert.AssetContext...)
		if len(contexts) == 0 {
			for _, live := range a.inventory.Assets {
				if stringIn(alert.AssetIDs, live.ID) {
					contexts = append(contexts, AssetContext{ID: live.ID, Type: live.ObservedType, Address: live.Address, Port: live.Port, Protocol: live.Protocol, BindScope: live.BindScope, Current: true, ObservedAt: a.inventory.CollectedAt})
				}
			}
		}
		for _, asset := range contexts {
			assetNode := "asset:" + aid + ":" + asset.ID
			add(EvidenceNode{ID: assetNode, Kind: "asset", Title: asset.Type, Subtitle: strings.ToUpper(asset.Protocol) + " · " + asset.Address + ":" + strconv.Itoa(int(asset.Port)), State: "observed", Column: 2, AlertID: aid, EntityID: asset.ID, EvidenceIDs: []string{asset.ID}, Facts: map[string]any{"资产": asset, "时间口径": "事发快照；缺少快照时以当前采集时间标记", "可达性": "全网卡绑定不等于已验证公网可达"}})
			for _, e := range shown {
				if stringIn(e.AssetIDs, asset.ID) {
					edge("event:"+e.ID, assetNode, "关联资产", "observed", "事件 AssetIDs 包含此资产", e.ID, asset.ID)
				}
			}
			edge(assetNode, judge, "告警关联", "assessment", "告警保存的资产 ID 或事发快照", aid, asset.ID)
			for _, live := range a.inventory.Assets {
				if live.ID != asset.ID || live.Profile.Inference == nil {
					continue
				}
				inf := live.Profile.Inference
				nid := "inference:" + aid + ":" + live.ID
				add(EvidenceNode{ID: nid, Kind: "inference", Title: "AI 推断 · " + inf.Service, Subtitle: "资产画像 · " + live.Profile.Status, State: "inferred", Column: 3, AlertID: aid, EntityID: live.ID, EvidenceIDs: inf.EvidenceIDs, Facts: map[string]any{"模型": live.Profile.Model, "置信度": inf.Confidence, "时间": live.Profile.Time, "画像状态": live.Profile.Status, "边界": "当前身份推断，不用于漏洞匹配或处置授权"}})
				edge(assetNode, nid, "当前画像", "inferred", "模型引用当前资产证据，非事发时利用链证明", inf.EvidenceIDs...)
			}
		}
		for _, risk := range alert.RiskEvidence {
			nid := "vulnerability:" + aid + ":" + risk.FindingID
			add(EvidenceNode{ID: nid, Kind: "vulnerability", Title: risk.CVE, Subtitle: risk.Component + " · " + risk.Status, State: "assessment", Column: 3, AlertID: aid, EntityID: risk.FindingID, EvidenceIDs: []string{risk.FindingID}, Facts: map[string]any{"事发风险": risk, "边界": "风险并存不等于探测命中此 CVE"}})
			edge(nid, judge, "风险并存", "assessment", "告警事发 RiskEvidence 字段保留的风险", risk.FindingID, aid)
			if risk.Relationship == "same_directly_running_asset" && len(contexts) == 1 {
				edge("asset:"+aid+":"+contexts[0].ID, nid, "同资产风险", "assessment", "事发快照仅有一个资产，且风险关系明确为 directly_running_asset", contexts[0].ID, risk.FindingID, aid)
			}
		}
		strategyIDs := a.suggestedStrategiesLocked(alert)
		for _, r := range a.state.Actions {
			if exactAlertAction(alert, r) {
				if id := a.strategyOfReceiptLocked(r); id != 0 && !intIn(strategyIDs, id) {
					strategyIDs = append(strategyIDs, id)
				}
			}
		}
		if alert.Action == "blocked" && !intIn(strategyIDs, 22) {
			strategyIDs = append(strategyIDs, 22)
		}
		for _, id := range strategyIDs {
			s := catalog[id-1]
			nid := "strategy:" + aid + ":" + strconv.Itoa(id)
			add(EvidenceNode{ID: nid, Kind: "strategy", Title: s.Name, Subtitle: s.Purpose, State: "suggested", Column: 5, AlertID: aid, EntityID: strconv.Itoa(id), EvidenceIDs: []string{aid}, Facts: map[string]any{"策略": s, "边界": "候选动作；仍需影响预览、目标校验和管理员确认"}})
			edge(judge, nid, "候选处置", "suggested", "来源或资产提供候选，不是模型执行指令", aid)
		}
		for _, receipt := range a.state.Actions {
			if !exactAlertAction(alert, receipt) {
				continue
			}
			sid := a.strategyOfReceiptLocked(receipt)
			if sid == 0 {
				continue
			}
			nid := "receipt:" + receipt.ID
			add(EvidenceNode{ID: nid, Kind: "receipt", Title: receipt.Kind, Subtitle: receipt.Status, State: "recorded", Column: 6, AlertID: aid, EntityID: receipt.ID, EvidenceIDs: []string{receipt.ID}, Facts: map[string]any{"回执": receipt, "效果": "执行回执；尚未绑定独立效果复测"}})
			edge("strategy:"+aid+":"+strconv.Itoa(sid), nid, "执行回执", "recorded", "回执 AlertID 精确匹配告警或保留合并成员，没有按同源猜测", receipt.ID, receipt.AlertID)
		}
		if alert.Action == "blocked" {
			nid := "automatic:" + aid
			add(EvidenceNode{ID: nid, Kind: "receipt", Title: "自动来源限制", Subtitle: "内核提交记录", State: "recorded", Column: 6, AlertID: aid, EvidenceIDs: []string{aid}, Facts: map[string]any{"记录": alert.ActionDetail, "截止时间": alert.Expires, "边界": "内核提交记录不代表效果复测"}})
			edge("strategy:"+aid+":22", nid, "自动提交记录", "recorded", "该告警 Action 记录 blocked", aid)
		}
	}
	return g
}

package hostagent

import (
	"time"

	"donghuang/internal/inventory"
	"donghuang/internal/vuln"
)

type RiskEvidence struct {
	BasisDigest  string    `json:"basis_digest,omitempty"`
	BasisTime    time.Time `json:"basis_time,omitzero"`
	FindingID    string    `json:"finding_id"`
	CVE          string    `json:"vulnerability"`
	Component    string    `json:"component"`
	Status       string    `json:"status"`
	Installed    string    `json:"installed_version"`
	Reason       string    `json:"reason"`
	At           time.Time `json:"assessed_at"`
	Relationship string    `json:"relationship"`
}
type AssetContext struct {
	CurrentListener   *inventory.ListenerIdentity `json:"current_listener_identity,omitempty"`
	CurrentListenerAt time.Time                   `json:"current_listener_observed_at,omitzero"`
	Listener          *inventory.ListenerIdentity `json:"listener_identity,omitempty"`
	ListenerBasisTime time.Time                   `json:"listener_observed_at,omitzero"`
	ID                string                      `json:"id"`
	Type              string                      `json:"type"`
	Address           string                      `json:"address"`
	Port              uint16                      `json:"port"`
	Protocol          string                      `json:"protocol"`
	BindScope         string                      `json:"bind_scope"`
	ObservedAt        time.Time                   `json:"observed_at"`
	Current           bool                        `json:"current"`
}

func (a *Agent) correlateObservationLocked(alert *Alert, ev Event) {
	if ev.Kind != "web_probe" || len(ev.AssetIDs) == 0 {
		return
	}
	now := time.Now().UTC()
	alert.CorrelationBasis = a.correlationBasisLocked(ev, now)
	alert.CorrelationState, alert.CorrelationUpdatedAt = "pending", now
	alert.CorrelationDeadline = now.Add(correlationPendingLimit)
	alert.CorrelationDetail = "已保存基础探测告警，等待同一资产与版本证据完成关联；尚不能排除风险"
	view, state := a.groupViewLocked()
	if state == "current" {
		applyCorrelationDelta(alert, decideCorrelation(view, *alert, now))
	} else {
		a.requestGroupReadRefresh()
	}
}

// Keep the recorded identity when present. For older records enrich only the
// same inventory asset ID, with the time of that later observation.
func (a *Agent) correlatedAssetsLocked(alert Alert) []AssetContext {
	assets := append([]AssetContext{}, alert.AssetContext...)
	for i := range assets {
		assets[i].Current = false
		assets[i].CurrentListener, assets[i].CurrentListenerAt = nil, time.Time{}
		for _, live := range a.inventory.Assets {
			if live.ID == assets[i].ID {
				assets[i].Current = true
				current := live.Listener()
				assets[i].CurrentListener, assets[i].CurrentListenerAt = &current, a.inventory.CollectedAt
				if assets[i].Listener == nil {
					id := live.Listener()
					assets[i].Listener = &id
					assets[i].ListenerBasisTime = a.inventory.CollectedAt
				}
			}
		}
	}
	for _, v := range a.inventory.Assets {
		if len(alert.AssetContext) == 0 && stringIn(alert.AssetIDs, v.ID) {
			id := v.Listener()
			assets = append(assets, AssetContext{ID: v.ID, Type: v.ObservedType, Listener: &id, ListenerBasisTime: a.inventory.CollectedAt, Address: v.Address, Port: v.Port, Protocol: v.Protocol, BindScope: v.BindScope, ObservedAt: a.inventory.CollectedAt, Current: true})
		}
	}
	return assets
}

func (a *Agent) correlationDetailsLocked(alert Alert) map[string]any {
	assets := a.correlatedAssetsLocked(alert)
	current := []vuln.Finding{}
	for _, f := range a.groupedVulnerabilitiesLocked().Each {
		if stringIn(alert.FindingIDs, f.ID) {
			f.References = nil
			f.Conditions = nil
			current = append(current, f)
		}
	}
	_, groupState := a.groupViewLocked()
	return map[string]any{"source": alert.Source, "assets": assets, "at_event": alert.RiskEvidence, "current_findings": current, "current_findings_state": groupState, "correlation_state": alert.CorrelationState, "correlation_detail": alert.CorrelationDetail, "recommendation": alert.Recommendation, "compromise_state": "unconfirmed", "basis": "服务资产上的版本风险与探测并存，不是漏洞利用成功或整机失陷证明"}
}

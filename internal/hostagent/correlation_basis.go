package hostagent

import "time"

const correlationRulesVersion = "direct-asset-positive-v2"
const correlationPendingLimit = 10 * time.Minute

// CorrelationBasis is durable evidence identity. Process generations are only
// diagnostics; they never authorize equality after a restart.
type CorrelationBasis struct {
	RulesVersion     string                 `json:"rules_version"`
	CoreDigest       string                 `json:"core_input_digest"`
	RuntimeDigest    string                 `json:"runtime_identity_digest"`
	ProofDigest      string                 `json:"vulnerability_proof_digest"`
	Completed        time.Time              `json:"vulnerability_completed_at"`
	CollectedAt      time.Time              `json:"inventory_collected_at"`
	EventTime        time.Time              `json:"event_time"`
	QueuedAt         time.Time              `json:"queued_at"`
	EventID          string                 `json:"event_id"`
	AssetFresh       bool                   `json:"asset_fresh_at_event"`
	Assets           []correlationAssetBind `json:"assets"`
	OriginEpoch      string                 `json:"origin_epoch,omitempty"`
	OriginGeneration uint64                 `json:"origin_generation,omitempty"`
}

type correlationAssetBind struct {
	ID        string `json:"id"`
	Inventory string `json:"inventory_evidence"`
	Scan      string `json:"scan_evidence"`
	Protocol  string `json:"protocol"`
	Namespace string `json:"namespace"`
	BindScope string `json:"bind_scope"`
}

type CorrelationLossExample struct {
	AlertID string `json:"alert_id"`
	Reason  string `json:"reason"`
}

type CorrelationLossSummary struct {
	Count    uint64                   `json:"count"`
	LastAt   time.Time                `json:"last_at,omitzero"`
	Examples []CorrelationLossExample `json:"examples,omitempty"`
}

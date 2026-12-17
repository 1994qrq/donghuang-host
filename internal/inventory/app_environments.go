package inventory

import "time"

// AppEnvironment is a real filesystem location. Discovery and candidate
// associations never assert which pure Python/JavaScript code a process loaded.
type AppEnvironment struct {
	DeletedMappingObserved bool              `json:"deleted_mapping_observed,omitempty"`
	StaleProcessKeys       []string          `json:"stale_process_keys,omitempty"`
	StaleProcesses         []AppStaleProcess `json:"stale_processes,omitempty"`
	DiscoveryCount         int               `json:"discovery_count"`
	ParentIDs              []string          `json:"parent_ids,omitempty"`
	ID                     string            `json:"id"`
	HostKey                string            `json:"host_key"`
	ScopeID                string            `json:"scope_id"`
	ScopeKind              string            `json:"scope_kind"`
	Ecosystem              string            `json:"ecosystem"`
	Path                   string            `json:"path"`
	Prefix                 string            `json:"prefix,omitempty"`
	DirectoryIdentity      string            `json:"directory_identity"`
	PositionState          string            `json:"position_state"`
	SearchPathState        string            `json:"search_path_state"`
	Gaps                   []string          `json:"gaps"`
	SearchPathGaps         []string          `json:"search_path_gaps"`
	OriginGaps             []string          `json:"origin_gaps,omitempty"`
	Dependencies           []AppDependency   `json:"dependencies"`
	Associations           []AppAssociation  `json:"associations"`
	EvidenceID             string            `json:"evidence_id"`
	CollectedAt            time.Time         `json:"collected_at"`
}

type AppDependency struct {
	ID             string   `json:"id"`
	Name           string   `json:"name"`
	NormalizedName string   `json:"normalized_name"`
	Version        string   `json:"version"`
	Ecosystem      string   `json:"ecosystem"`
	Path           string   `json:"path"`
	MetadataPath   string   `json:"metadata_path"`
	Origin         string   `json:"origin"`
	State          string   `json:"state"`
	Gaps           []string `json:"gaps"`
	EvidenceID     string   `json:"evidence_id"`
}

type AppAssociation struct {
	MappingCount    int                `json:"mapping_count,omitempty"`
	MappingDigest   string             `json:"mapping_digest,omitempty"`
	MappingSamples  []AppMappingSample `json:"mapping_samples,omitempty"`
	MappingPath     string             `json:"mapping_path,omitempty"`
	MappingIdentity string             `json:"mapping_identity,omitempty"`
	ProcessKey      string             `json:"process_key"`
	LivenessKey     string             `json:"liveness_key"`
	BootID          string             `json:"boot_id,omitempty"`
	PID             int                `json:"pid"`
	Kind            string             `json:"kind"`
	AssetIDs        []string           `json:"asset_ids,omitempty"`
	EvidenceID      string             `json:"evidence_id"`
	RuntimeState    string             `json:"runtime_state"`
}

type AppMappingSample struct {
	Path     string `json:"path"`
	Identity string `json:"identity"`
}

type AppStaleProcess struct {
	ProcessKey  string `json:"process_key"`
	LivenessKey string `json:"liveness_key"`
	BootID      string `json:"boot_id"`
	PID         int    `json:"pid"`
}

type AppCollection struct {
	Version             int      `json:"version"`
	Scope               string   `json:"scope"`
	State               string   `json:"state"`
	Environments        int      `json:"environments"`
	Dependencies        int      `json:"dependencies"`
	BytesRead           int64    `json:"bytes_read"`
	UnresolvedProcesses []string `json:"unresolved_processes"`
	Gaps                []string `json:"gaps"`
}

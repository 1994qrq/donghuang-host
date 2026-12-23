// Package vuln correlates installed evidence with bounded, attributable advisories.
// It never executes remediation commands or treats model prose as host facts.
package vuln

import (
	"crypto/sha256"
	"donghuang/internal/inventory"
	"encoding/hex"
	"encoding/json"
	"time"
)

type Source struct {
	ID        string    `json:"id"`
	URL       string    `json:"url"`
	State     string    `json:"state"`
	Detail    string    `json:"detail,omitempty"`
	Retrieved time.Time `json:"retrieved_at"`
	Published time.Time `json:"published_at,omitempty"`
	Checked   time.Time `json:"checked_at"`
	SHA256    string    `json:"sha256"`
	Imported  bool      `json:"imported"`
	Records   int       `json:"records"`
}
type Reference struct {
	URL       string    `json:"url"`
	Title     string    `json:"title,omitempty"`
	Published string    `json:"published_at,omitempty"`
	Updated   string    `json:"updated_at,omitempty"`
	Retrieved time.Time `json:"retrieved_at"`
	SHA256    string    `json:"sha256"`
	Excerpt   string    `json:"excerpt"`
	RecordKey string    `json:"record_key,omitempty"`
}
type Condition struct {
	Description string   `json:"description"`
	Status      string   `json:"status"`
	EvidenceIDs []string `json:"evidence_ids"`
}
type Finding struct {
	ID                      string                    `json:"id"`
	Vulnerability           string                    `json:"vulnerability"`
	Aliases                 []string                  `json:"aliases"`
	Component               string                    `json:"component"`
	Architecture            string                    `json:"architecture,omitempty"`
	SourcePackage           string                    `json:"source_package,omitempty"`
	SourceVersion           string                    `json:"source_version,omitempty"`
	DirectAssetIDs          []string                  `json:"direct_asset_ids,omitempty"`
	IndirectAssetIDs        []string                  `json:"indirect_asset_ids,omitempty"`
	Packages                []PackageAssessment       `json:"binary_packages,omitempty"`
	MemberIDs               []string                  `json:"member_ids,omitempty"`
	ReasonCodes             []string                  `json:"reason_codes,omitempty"`
	NextAction              string                    `json:"next_action,omitempty"`
	Ecosystem               string                    `json:"ecosystem"`
	Installed               string                    `json:"installed_version"`
	Fixed                   string                    `json:"fixed_version,omitempty"`
	Status                  string                    `json:"status"`
	Severity                string                    `json:"severity"`
	Priority                int                       `json:"priority"`
	Summary                 string                    `json:"summary"`
	Reason                  string                    `json:"reason"`
	ReasonCode              string                    `json:"reason_code,omitempty"`
	SourceVerification      string                    `json:"source_verification,omitempty"`
	SourceConflictKind      string                    `json:"source_conflict_kind,omitempty"`
	NVDPositiveObserved     bool                      `json:"nvd_positive_observed,omitempty"`
	AppInstallationID       string                    `json:"app_installation_id,omitempty"`
	AppEnvironmentIDs       []string                  `json:"app_environment_ids,omitempty"`
	AppRootEnvironmentIDs   []string                  `json:"app_root_environment_ids,omitempty"`
	AppLocationCandidates   []AppLocationCandidate    `json:"app_location_candidates,omitempty"`
	AppInstallationPath     string                    `json:"app_installation_path,omitempty"`
	AppOrigin               string                    `json:"app_origin,omitempty"`
	DiskAssessment          string                    `json:"disk_assessment,omitempty"`
	RuntimeAssessment       string                    `json:"runtime_assessment,omitempty"`
	Path                    string                    `json:"path"`
	AssetIDs                []string                  `json:"asset_ids"`
	RuntimeComponentIDs     []string                  `json:"runtime_component_ids,omitempty"`
	RuntimeHostKey          string                    `json:"runtime_host_key,omitempty"`
	RuntimeSubjectKey       string                    `json:"runtime_subject_key,omitempty"`
	LegacyRuntime           *LegacyRuntimeConclusion  `json:"legacy_runtime,omitempty"`
	RuntimeMembers          []RuntimeMemberAssessment `json:"runtime_members,omitempty"`
	UnassessedRuntimeIDs    []string                  `json:"unassessed_runtime_ids,omitempty"`
	EvidenceIDs             []string                  `json:"evidence_ids"`
	References              []Reference               `json:"references"`
	Conditions              []Condition               `json:"conditions"`
	Remediation             string                    `json:"remediation"`
	Command                 string                    `json:"command,omitempty"`
	Mitigation              string                    `json:"mitigation,omitempty"`
	DetectionCandidate      string                    `json:"detection_candidate,omitempty"`
	KEV                     bool                      `json:"kev"`
	EPSS                    *float64                  `json:"epss,omitempty"`
	RuntimeStale            bool                      `json:"runtime_stale"`
	RuntimeProcesses        []string                  `json:"runtime_processes,omitempty"`
	FirstSeen               time.Time                 `json:"first_seen"`
	LastSeen                time.Time                 `json:"last_seen"`
	PreviousStatus          string                    `json:"previous_status,omitempty"`
	Model                   string                    `json:"model,omitempty"`
	CoverageIDs             []string                  `json:"coverage_ids,omitempty"`
	RuntimeTargetKeys       []string                  `json:"runtime_target_keys,omitempty"`
	RuntimeScopeUnknown     bool                      `json:"runtime_scope_unknown,omitempty"`
	PendingRuntimeProcesses []RuntimeObservation      `json:"pending_runtime_processes,omitempty"`
	RuntimeObservations     []RuntimeObservation      `json:"runtime_observations,omitempty"`
	RecordKind              string                    `json:"record_kind,omitempty"`
	SubjectKind             string                    `json:"subject_kind,omitempty"`
	RuntimeDisposition      string                    `json:"runtime_disposition,omitempty"`
	OriginHashes            []string                  `json:"origin_hashes,omitempty"`
	LastConfirmedStatus     string                    `json:"last_confirmed_status,omitempty"`
	LastConfirmedAt         time.Time                 `json:"last_confirmed_at,omitempty"`
	NeedsRevalidation       bool                      `json:"needs_revalidation,omitempty"`
	RepairedAt              time.Time                 `json:"repaired_at,omitzero"` // when an open problem was first seen with its fix installed
	PendingKernelVersion    string                    `json:"pending_kernel_version,omitempty"`
	KernelRestartReady      bool                      `json:"kernel_restart_ready,omitempty"`
	LastRemoval             *RemovalEvidence          `json:"last_removal,omitempty"`
	HostSubjectKey          string                    `json:"host_subject_key,omitempty"`
}

type LegacyRuntimeConclusion struct {
	Status     string    `json:"status"`
	Reason     string    `json:"reason"`
	RecordedAt time.Time `json:"recorded_at"`
}

type RuntimeMemberAssessment struct {
	ID           string   `json:"id"`
	SubjectKey   string   `json:"subject_key,omitempty"`
	ComponentIDs []string `json:"component_ids"`
	Version      string   `json:"version"`
	Status       string   `json:"status"`
	Reason       string   `json:"reason"`
}

type RuntimeObservation struct {
	Process      string `json:"process"`
	LivenessKey  string `json:"liveness_key,omitempty"`
	Version      string `json:"version"`
	TargetKey    string `json:"target_key,omitempty"`
	BootID       string `json:"boot_id,omitempty"`
	Method       string `json:"method,omitempty"`
	BinarySHA256 string `json:"binary_sha256,omitempty"`
}

type PackageAssessment struct {
	ID                 string `json:"id"`
	Name               string `json:"name"`
	Installed          string `json:"installed_version"`
	Fixed              string `json:"fixed_version,omitempty"`
	Status             string `json:"status"`
	Reason             string `json:"reason"`
	RuntimeDisposition string `json:"runtime_disposition,omitempty"`
}
type Snapshot struct {
	Version            int                                   `json:"version"`
	State              string                                `json:"state"`
	Detail             string                                `json:"detail"`
	Started            time.Time                             `json:"started_at"`
	Completed          time.Time                             `json:"completed_at"`
	InventoryTime      time.Time                             `json:"inventory_time"`
	Kernel             *inventory.Kernel                     `json:"kernel,omitempty"`
	CollectionStatus   map[string]string                     `json:"collection_status,omitempty"`
	Fingerprint        string                                `json:"fingerprint"`
	AssetEvidence      map[string]string                     `json:"asset_evidence,omitempty"`
	RuntimeHostKey     string                                `json:"runtime_host_key,omitempty"`
	RuntimeEvidence    map[string]inventory.RuntimeComponent `json:"runtime_evidence,omitempty"`
	Findings           []Finding                             `json:"findings"`
	Settled            *SettledPackages                      `json:"settled_packages,omitempty"`
	Sources            []Source                              `json:"sources"`
	Warnings           []string                              `json:"warnings"`
	Coverage           []Coverage                            `json:"coverage,omitempty"`
	Packages           int                                   `json:"packages"`
	Dependencies       int                                   `json:"dependencies"`
	AICalls            int                                   `json:"ai_calls"`
	AIPending          int                                   `json:"ai_pending"`
	AIPendingBatches   int                                   `json:"ai_pending_batches"`
	AIEstimatedMinutes int                                   `json:"ai_estimated_minutes"`
	AIState            string                                `json:"ai_state"`
}

// Coverage reports checks performed, separately from the presence of findings.
// A failed query, missing version or unsupported feed is never a clean scan.
type Coverage struct {
	RuntimeProofVersion  int               `json:"runtime_proof_version,omitempty"`
	RuntimeProofID       string            `json:"runtime_proof_id,omitempty"`
	ProcessObservedStart time.Time         `json:"process_observed_start,omitempty"`
	ProcessObservedEnd   time.Time         `json:"process_observed_end,omitempty"`
	ScopeEvidenceIDs     []string          `json:"scope_evidence_ids,omitempty"`
	Kind                 string            `json:"kind,omitempty"`
	ScopeKey             string            `json:"scope_key,omitempty"`
	ReasonCode           string            `json:"reason_code,omitempty"`
	AdvisoryIDs          []string          `json:"unassessed_advisory_ids,omitempty"`
	CVECount             int               `json:"unassessed_cves,omitempty"`
	AdvisoryCount        int               `json:"unassessed_security_advisories,omitempty"`
	SeverityCounts       map[string]int    `json:"unassessed_severity_counts,omitempty"`
	AbsorbedIDs          []string          `json:"absorbed_finding_ids,omitempty"`
	AbsorbedDigest       string            `json:"absorbed_ids_digest,omitempty"`
	Facts                map[string]string `json:"facts,omitempty"`
	ID                   string            `json:"id,omitempty"`
	CollectionID         string            `json:"collection_id,omitempty"`
	Vulnerability        string            `json:"vulnerability,omitempty"`
	FindingID            string            `json:"finding_id,omitempty"`
	Conclusion           string            `json:"conclusion,omitempty"`
	FixedVersion         string            `json:"fixed_version,omitempty"`
	References           []Reference       `json:"references,omitempty"`
	EvidenceDigest       string            `json:"evidence_digest,omitempty"`
	EvidenceCount        int               `json:"evidence_count,omitempty"`
	Path                 string            `json:"path,omitempty"`
	Ecosystem            string            `json:"ecosystem,omitempty"`
	CollectedAt          time.Time         `json:"collected_at,omitempty"`
	EvidenceIDs          []string          `json:"evidence_ids,omitempty"`
	SourceHashes         []string          `json:"source_hashes,omitempty"`
	TargetKeys           []string          `json:"target_keys,omitempty"`
	Component            string            `json:"component"`
	Architecture         string            `json:"architecture,omitempty"`
	Version              string            `json:"version,omitempty"`
	AssetIDs             []string          `json:"asset_ids,omitempty"`
	RuntimeComponentIDs  []string          `json:"runtime_component_ids,omitempty"`
	State                string            `json:"state"`
	Detail               string            `json:"detail"`
	Records              int               `json:"records"`
}

func Empty() Snapshot {
	return Snapshot{Version: 1, State: "not_scanned", Detail: "等待漏洞扫描", Findings: []Finding{}, Sources: []Source{}, Warnings: []string{}}
}
func hash(b []byte) string            { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }
func identity(parts ...string) string { b, _ := json.Marshal(parts); return hash(b)[:32] }
func clip(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n])
	}
	return s
}

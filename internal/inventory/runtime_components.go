package inventory

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	posixpath "path"
	"sort"
	"strings"
	"time"
)

// RuntimeComponent describes an observed installation, independently of sockets.
// A source version is local corroboration, never an authenticity or patch claim.
type RuntimeComponent struct {
	ID                   string            `json:"id"`
	SubjectKey           string            `json:"subject_key,omitempty"`
	Persistent           bool              `json:"persistent"`
	Component            string            `json:"component"`
	Executable           string            `json:"executable"`
	InstallPrefix        string            `json:"install_prefix,omitempty"`
	ScopeClass           string            `json:"scope_class"`
	ScopeIDs             []string          `json:"scope_ids"`
	ScopeEvidence        []ExecutionScope  `json:"scope_evidence"`
	Ownership            string            `json:"ownership"`
	OwnershipGap         string            `json:"ownership_gap,omitempty"`
	Packages             []Package         `json:"packages"`
	Builds               []RuntimeBuild    `json:"builds"`
	DiskBuilds           []RuntimeBuild    `json:"disk_builds,omitempty"`
	Instances            []RuntimeInstance `json:"instances"`
	InstanceCount        int               `json:"instance_count"`
	AssetIDs             []string          `json:"asset_ids"`
	ListenerState        string            `json:"listener_state"`
	State                string            `json:"state"`
	StandardLibraryState string            `json:"standard_library_state,omitempty"`
	Gaps                 []string          `json:"gaps"`
	EvidenceID           string            `json:"evidence_id"`
}

type RuntimeBuild struct {
	ID             string              `json:"id"`
	FileIdentity   string              `json:"file_identity,omitempty"`
	SHA256         string              `json:"sha256,omitempty"`
	Version        string              `json:"version,omitempty"`
	VersionState   string              `json:"version_state"`
	Method         string              `json:"method"`
	MetadataDigest string              `json:"metadata_digest,omitempty"`
	CheckedAt      time.Time           `json:"checked_at"`
	ReasonCode     string              `json:"reason_code,omitempty"`
	Reason         string              `json:"reason,omitempty"`
	CodeObjects    []RuntimeCodeObject `json:"code_objects,omitempty"`
}

// Every executable object needed to identify the runtime is recorded. A small
// launcher alone cannot certify the version or package origin of a shared core.
type RuntimeCodeObject struct {
	Role         string `json:"role"`
	Path         string `json:"path"`
	FileIdentity string `json:"file_identity,omitempty"`
	SHA256       string `json:"sha256,omitempty"`
	HostBound    bool   `json:"host_bound"`
}

type RuntimeInstance struct {
	ProcessKey         string                      `json:"process_key"`
	LivenessKey        string                      `json:"liveness_key,omitempty"`
	BootID             string                      `json:"boot_id,omitempty"`
	PID                int                         `json:"pid"`
	StartTicks         string                      `json:"start_ticks"`
	Unit               string                      `json:"unit,omitempty"`
	ScopeID            string                      `json:"scope_id,omitempty"`
	BuildID            string                      `json:"build_id"`
	CodeState          string                      `json:"code_state"`
	MappingState       string                      `json:"mapping_state"`
	GenerationEvidence []RuntimeGenerationEvidence `json:"generation_evidence,omitempty"`
}

type RuntimeCollection struct {
	Method              string              `json:"method"`
	Candidates          int                 `json:"candidates"`
	Components          int                 `json:"components"`
	UniqueObjects       int                 `json:"unique_objects"`
	ReadObjects         int                 `json:"read_objects"`
	BytesRead           int64               `json:"bytes_read"`
	TruncatedCandidates int                 `json:"truncated_candidates"`
	Objects             []RuntimeObjectRead `json:"objects"`
}

type RuntimeObjectRead struct {
	ID           string   `json:"file_identity"`
	BytesRead    int64    `json:"binary_bytes_read"`
	CacheHit     bool     `json:"cache_hit"`
	ReasonCode   string   `json:"reason_code,omitempty"`
	ComponentIDs []string `json:"component_ids"`
	Ownership    string   `json:"ownership"`
}

type runtimeCandidate struct {
	component, path, prefix string
	build                   RuntimeBuild
	codeState               string
	binding                 string // bound, isolated, unknown
	ownershipEligible       bool
	ownershipPaths          []string
	gaps                    []string
	generationEvidence      []RuntimeGenerationEvidence
	diskBuild               *RuntimeBuild
	bootID                  string
}

// This is application-domain separation, not proof of globally unique hosts.
// Cloned machine-id plus a copied state directory remains an identity boundary;
// multi-host enrollment/conflict detection is deliberately outside this agent.
func runtimeHostKey(root *os.Root) string {
	machine := kernelText(root, "etc/machine-id")
	if !machineIdentity.MatchString(machine) || machine == strings.Repeat("0", 32) {
		return ""
	}
	mac := hmac.New(sha256.New, []byte("donghuang/source-runtime-subject/v1"))
	mac.Write([]byte(machine))
	return hex.EncodeToString(mac.Sum(nil))
}

func runtimeSubject(component, path, hostKey string, scope *ExecutionScope, binding string) (string, string, bool) {
	if scope == nil || scope.Kind == "unknown" || scope.ID == "" || !posixpath.IsAbs(path) {
		return "", "unknown", false
	}
	if scope.HostDerived() && binding == "bound" {
		if hostKey == "" {
			return "", "host", false
		}
		return digest("runtime-subject-v1", hostKey, component, path), "host", true
	}
	if scope.Kind != "foreign" && binding != "isolated" {
		return "", "unknown", false
	}
	// A private bind may share the host root while containing another executable.
	// Preserve its local identity, but never certify a host installation with it.
	return digest("runtime-scoped-v1", hostKey, scope.ID, component, path), "isolated", false
}

func runtimeAppend(values []string, value string) []string {
	if value != "" && !contains(values, value) {
		return append(values, value)
	}
	return values
}

func assembleRuntimeComponents(s *Snapshot, rows []collectedProcess, owners map[string][]Package, hostKey string, warn func(string, string)) {
	components := map[string]*RuntimeComponent{}
	unboundPaths := map[string]bool{}
	if s.RuntimeCollection == nil {
		s.RuntimeCollection = &RuntimeCollection{Method: "php-node-python-executables-v2; mapped-embedded-candidates-only"}
	}
	for _, row := range rows {
		p := row.Process
		for _, candidate := range row.runtimeCandidates {
			s.RuntimeCollection.Candidates++
			subject, scope, persistent := runtimeSubject(candidate.component, candidate.path, hostKey, p.ExecutionScope, candidate.binding)
			if candidate.binding == "unknown" && (p.ExecutionScope == nil || p.ExecutionScope.Kind != "foreign") {
				unboundPaths[candidate.component+"\x00"+candidate.path] = true
			}
			id := digest("runtime-component-v1", subject)
			if subject == "" {
				scopeID := ""
				if p.ExecutionScope != nil {
					scopeID = p.ExecutionScope.ID
				}
				id = digest("runtime-unbound-v1", candidate.component, candidate.path, scopeID, candidate.bootID)
			}
			c := components[id]
			if c == nil {
				if len(components) >= 128 {
					s.RuntimeCollection.TruncatedCandidates++
					warn("source_runtime", "运行组件达到 128 项上限，未观测部分不能视为安全")
					continue
				}
				c = &RuntimeComponent{ID: id, SubjectKey: subject, Persistent: persistent, Component: candidate.component, Executable: candidate.path, InstallPrefix: candidate.prefix, ScopeClass: scope, Ownership: "unknown", ScopeIDs: []string{}, Packages: []Package{}, Builds: []RuntimeBuild{}, Instances: []RuntimeInstance{}, AssetIDs: []string{}, Gaps: []string{}, ListenerState: "complete", State: "consistent"}
				if candidate.component == "python" {
					c.StandardLibraryState = "unverified"
					c.Gaps = append(c.Gaps, "python_stdlib_unverified")
				}
				components[id] = c
			}
			c.InstanceCount++
			for _, gap := range candidate.gaps {
				c.Gaps = runtimeAppend(c.Gaps, gap)
			}
			if p.ExecutionScope != nil {
				if len(c.ScopeIDs) < 8 || contains(c.ScopeIDs, p.ExecutionScope.ID) {
					if !contains(c.ScopeIDs, p.ExecutionScope.ID) {
						c.ScopeEvidence = append(c.ScopeEvidence, *p.ExecutionScope)
					}
					c.ScopeIDs = runtimeAppend(c.ScopeIDs, p.ExecutionScope.ID)
				} else {
					c.Gaps = runtimeAppend(c.Gaps, "scope_budget")
				}
			}
			for _, index := range row.Matches {
				if index >= 0 && index < len(s.Assets) {
					c.AssetIDs = runtimeAppend(c.AssetIDs, s.Assets[index].ID)
				}
			}
			if row.listenerState != "complete" || s.CollectionStatus["listeners"] != "complete" {
				c.ListenerState = "partial"
				c.Gaps = runtimeAppend(c.Gaps, "listener_association_incomplete")
			}
			if subject == "" {
				c.Gaps = runtimeAppend(c.Gaps, "subject_identity_missing")
			}
			if !persistent {
				c.Gaps = runtimeAppend(c.Gaps, "scope_not_comparable")
			}
			ownership, ownershipGap := "unknown", "ownership_unverified"
			var packages []Package
			if candidate.ownershipEligible && p.ExecutionScope.HostDerived() && s.PackageDBIdentity != "" && CollectionComplete(*s, "packages", "owners") {
				paths := candidate.ownershipPaths
				if len(paths) == 0 {
					paths = []string{candidate.path}
				}
				owned := 0
				for _, path := range paths {
					if len(owners[path]) > 0 {
						owned++
						packages = append(packages, owners[path]...)
					}
				}
				ownership, ownershipGap = "unowned", ""
				if owned == len(paths) {
					ownership = "package"
					if candidate.component == "python" || candidate.component == "nodejs" {
						ownershipGap = "package_content_origin_unverified"
					}
				} else if owned > 0 {
					ownership, ownershipGap = "unknown", "mixed_code_object_ownership"
				}
			}
			if c.InstanceCount == 1 {
				c.Ownership, c.OwnershipGap = ownership, ownershipGap
			} else if c.Ownership != ownership || ownershipGap != "" {
				c.Ownership, c.OwnershipGap = "unknown", "worker_ownership_incomplete"
			}
			c.Gaps = runtimeAppend(c.Gaps, ownershipGap)
			for _, pkg := range packages {
				found := false
				for _, before := range c.Packages {
					found = found || before.Name == pkg.Name && before.Architecture == pkg.Architecture && before.Version == pkg.Version
				}
				if !found {
					c.Packages = append(c.Packages, pkg)
				}
			}
			build := candidate.build
			if candidate.diskBuild != nil {
				exists := false
				for _, b := range c.DiskBuilds {
					exists = exists || b.ID == candidate.diskBuild.ID
				}
				if !exists && len(c.DiskBuilds) < 8 {
					c.DiskBuilds = append(c.DiskBuilds, *candidate.diskBuild)
				}
			}
			if build.ID == "" {
				build.ID = digest("runtime-build-v1", build.FileIdentity, build.SHA256, build.Version, build.VersionState, build.MetadataDigest, build.ReasonCode)
			}
			known := false
			for _, before := range c.Builds {
				known = known || before.ID == build.ID
			}
			if !known {
				if len(c.Builds) >= 8 {
					c.Gaps = runtimeAppend(c.Gaps, "build_budget")
				} else {
					c.Builds = append(c.Builds, build)
				}
			}
			if len(c.Instances) >= 64 {
				c.Gaps = runtimeAppend(c.Gaps, "instance_budget")
			} else {
				scopeID := ""
				if p.ExecutionScope != nil {
					scopeID = p.ExecutionScope.ID
				}
				c.Instances = append(c.Instances, RuntimeInstance{ProcessKey: RuntimeProcessKey(p), LivenessKey: RuntimeLivenessKey(p, candidate.bootID), BootID: candidate.bootID, PID: p.PID, StartTicks: p.StartTicks, Unit: p.Unit, ScopeID: scopeID, BuildID: build.ID, CodeState: candidate.codeState, MappingState: p.RuntimeState, GenerationEvidence: candidate.generationEvidence})
			}
			if candidate.codeState != "current" {
				c.Gaps = runtimeAppend(c.Gaps, candidate.codeState)
			}
			if p.RuntimeState == "stale" {
				c.Gaps = runtimeAppend(c.Gaps, "runtime_mapping_stale")
			} else if p.RuntimeState != "current" {
				c.Gaps = runtimeAppend(c.Gaps, "runtime_mapping_unverified")
			}
			if build.VersionState != "corroborated" {
				code := build.ReasonCode
				if code == "" {
					code = "version_unverified"
				}
				c.Gaps = runtimeAppend(c.Gaps, code)
			}
			if candidate.bootID == "" || s.ProcessSweep == nil || !s.ProcessSweep.Clock.Verified || s.ProcessSweep.Clock.BootID != candidate.bootID {
				c.Gaps = runtimeAppend(c.Gaps, "boot_identity_unverified")
			}
		}
	}
	s.RuntimeComponents = []RuntimeComponent{}
	for _, c := range components {
		if c.ScopeClass == "host" && unboundPaths[c.Component+"\x00"+c.Executable] {
			c.Gaps = runtimeAppend(c.Gaps, "unbound_same_path_instance")
		}
		versions := map[string]bool{}
		for _, build := range c.Builds {
			if build.Version != "" {
				versions[build.Version] = true
			}
		}
		if c.OwnershipGap != "" {
			c.Gaps = runtimeAppend(c.Gaps, c.OwnershipGap)
		}
		if len(c.Gaps) > 0 {
			c.State = "unknown"
		}
		if !c.Persistent {
			c.State = "scope_unverified"
		}
		if len(versions) > 1 {
			c.State = "conflict"
			c.Gaps = runtimeAppend(c.Gaps, "concurrent_versions")
		}
		if contains(c.Gaps, "exe_replaced") || contains(c.Gaps, "lib_replaced") || contains(c.Gaps, "runtime_mapping_stale") {
			c.State = "stale"
		}
		optionalSourceGaps := true
		for _, gap := range c.Gaps {
			optionalSourceGaps = optionalSourceGaps && (gap == "metadata_missing" || gap == "binary_version_unverified" || gap == "version_unverified")
		}
		if c.Ownership == "package" && optionalSourceGaps {
			// An owned executable uses distributor backport evidence. Missing
			// optional source headers must not invalidate unrelated source scans.
			c.State = "package_managed"
		}
		if c.State != "consistent" && c.State != "package_managed" {
			warn("source_runtime", "部分运行组件版本、执行范围或运行状态未核验完成")
		}
		sort.Strings(c.ScopeIDs)
		sort.Slice(c.ScopeEvidence, func(i, j int) bool { return c.ScopeEvidence[i].ID < c.ScopeEvidence[j].ID })
		sort.Strings(c.AssetIDs)
		sort.Strings(c.Gaps)
		sort.Slice(c.Builds, func(i, j int) bool { return c.Builds[i].ID < c.Builds[j].ID })
		sort.Slice(c.Instances, func(i, j int) bool { return c.Instances[i].ProcessKey < c.Instances[j].ProcessKey })
		data, _ := json.Marshal(c)
		c.EvidenceID = digest("runtime-component-evidence-v1", string(data))
		s.RuntimeComponents = append(s.RuntimeComponents, *c)
	}
	sort.Slice(s.RuntimeComponents, func(i, j int) bool { return s.RuntimeComponents[i].ID < s.RuntimeComponents[j].ID })
	s.RuntimeCollection.Components = len(s.RuntimeComponents)
	for i := range s.RuntimeCollection.Objects {
		object := &s.RuntimeCollection.Objects[i]
		for _, component := range s.RuntimeComponents {
			for _, build := range component.Builds {
				matched := build.FileIdentity == object.ID
				for _, code := range build.CodeObjects {
					matched = matched || code.FileIdentity == object.ID
				}
				if !matched {
					continue
				}
				object.ComponentIDs = runtimeAppend(object.ComponentIDs, component.ID)
				if object.Ownership == "" {
					object.Ownership = component.Ownership
				} else if object.Ownership != component.Ownership {
					object.Ownership = "mixed"
				}
			}
		}
		if object.Ownership == "" {
			object.Ownership = "unknown"
		}
	}
}

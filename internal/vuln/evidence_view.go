package vuln

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"donghuang/internal/storage"
)

const evidenceViewDomain = "vulnerability-view"
const evidenceViewKind = "group-view"

// groupViewRules changes with the meaning of the stored counts and index, so a
// view written by another version is rebuilt instead of misread.
const groupViewRules = 2

var ErrGroupViewExpired = errors.New("漏洞视图已过期，等待新一轮证据视图")
var ErrGroupViewBinding = errors.New("漏洞视图与采集证据不一致")

func groupInputHash(input any) (string, error) {
	hash := sha256.New()
	if err := json.NewEncoder(hash).Encode(input); err != nil {
		return "", err
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

// GroupInventoryHash identifies the exact static inventory used to prepare a
// grouped view. Hostagent uses it to bind shadow builds to their input.
func GroupInventoryHash(input GroupInventory) (string, error) { return groupInputHash(input) }

// RuntimeViewHash identifies the exact frozen collection and proof sequence.
func RuntimeViewHash(input GroupRuntimeInput) (string, error) {
	hash := sha256.New()
	encoder := json.NewEncoder(hash)
	proofs := input.Coverage
	input.Coverage = nil
	// Snapshot JSON omits empty runtime inventories. Grouping iterates this
	// list, so an omitted list and an empty list carry the same evidence.
	if len(input.Components) == 0 {
		input.Components = nil
	}
	if err := encoder.Encode(input); err != nil {
		return "", err
	}
	for _, proof := range proofs {
		if err := encoder.Encode(proof); err != nil {
			return "", err
		}
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

type GroupViewBinding struct {
	Raw, Group         int64
	Inventory, Runtime string
	ValidUntil         time.Time
}

type GroupViewSummary struct {
	Total                           int
	Status, Reasons, Work           map[string]int
	Actionable, KEV, Restart        int
	NeedsRevalidation               int
	VersionExcludedRuntimePending   int
	CVEs, SecurityAdvisories, Other int
}

// FindingMetrics keeps the console and cold view counts on the same rules.
// The deduplication sets are needed only while ingesting one generation.
type FindingMetrics struct {
	summary                 GroupViewSummary
	cves, advisories, other map[string]struct{}
}

func NewFindingMetrics() *FindingMetrics {
	return &FindingMetrics{
		summary: GroupViewSummary{Status: map[string]int{}, Reasons: map[string]int{}, Work: map[string]int{}},
		cves:    map[string]struct{}{}, advisories: map[string]struct{}{}, other: map[string]struct{}{},
	}
}

func VersionExcludedRuntimePending(f Finding) bool {
	return f.AppInstallationID != "" && f.Status == "unknown" && f.DiskAssessment == "not_affected"
}

func (m *FindingMetrics) Add(f Finding) {
	m.summary.Total++
	m.summary.Status[f.Status]++
	work := WorkClass(f)
	m.summary.Work[work]++
	if f.Status == "unknown" {
		m.summary.Reasons[f.ReasonCode]++
	}
	if NeedsAction(f) {
		m.summary.Actionable++
	}
	// The console count excludes resolved rows. Its explicit KEV filter still
	// allows users to find such rows when examining historical evidence.
	if f.KEV && work != WorkSettled {
		m.summary.KEV++
	}
	if f.RuntimeStale {
		m.summary.Restart++
	}
	if f.NeedsRevalidation {
		m.summary.NeedsRevalidation++
	}
	if VersionExcludedRuntimePending(f) {
		m.summary.VersionExcludedRuntimePending++
	}
	if f.RecordKind == "advisory" {
		m.advisories[f.Vulnerability] = struct{}{}
		return
	}
	hasCVE := strings.HasPrefix(f.Vulnerability, "CVE-")
	if hasCVE {
		m.cves[f.Vulnerability] = struct{}{}
	}
	for _, alias := range f.Aliases {
		if strings.HasPrefix(alias, "CVE-") {
			m.cves[alias] = struct{}{}
			hasCVE = true
		}
	}
	if !hasCVE {
		m.other[f.Vulnerability] = struct{}{}
	}
}

func (m *FindingMetrics) Summary() GroupViewSummary {
	out := m.summary
	out.CVEs, out.SecurityAdvisories, out.Other = len(m.cves), len(m.advisories), len(m.other)
	return out
}

type groupViewHeader struct {
	Rules   int
	Binding GroupViewBinding
	Summary GroupViewSummary
}

type groupViewIndex struct {
	Severity                      string   `json:"severity"`
	Path                          string   `json:"path"`
	Search                        string   `json:"search"`
	Reasons                       []string `json:"reasons"`
	Work                          string   `json:"work"`
	Actionable                    bool     `json:"actionable"`
	KEV                           bool     `json:"kev"`
	VersionExcludedRuntimePending bool     `json:"version_excluded_runtime_pending"`
}

func FindingSearchText(finding Finding) string {
	var names strings.Builder
	for _, pkg := range finding.Packages {
		names.WriteByte(' ')
		names.WriteString(pkg.Name)
	}
	return strings.ToLower(finding.Vulnerability + " " + strings.Join(finding.Aliases, " ") + " " + finding.Component + " " + finding.Summary + names.String())
}

func (binding GroupViewBinding) validate() error {
	if binding.Raw <= 0 || binding.Group <= 0 || binding.Inventory == "" || len(binding.Inventory) > 128 || len(binding.Runtime) != sha256.Size*2 || binding.ValidUntil.IsZero() {
		return ErrGroupViewBinding
	}
	if !time.Now().Before(binding.ValidUntil) {
		return ErrGroupViewExpired
	}
	return nil
}

// BuildGroupView stages the effective records and publishes only after every
// group has been represented. The caller supplies frozen inventory and proofs.
func (store *EvidenceStore) BuildGroupView(ctx context.Context, binding GroupViewBinding, inventory GroupInventory, runtime GroupRuntimeInput) (_ int64, buildErr error) {
	if err := binding.validate(); err != nil {
		return 0, err
	}
	group, err := store.GroupHead(ctx, binding.Raw, binding.Inventory)
	if err != nil {
		return 0, err
	}
	if group.Generation != binding.Group {
		return 0, storage.ErrGeneration
	}
	inventoryHash, err := groupInputHash(inventory)
	if err != nil {
		return 0, err
	}
	runtimeHash, err := RuntimeViewHash(runtime)
	if err != nil {
		return 0, err
	}
	if group.InventoryHash != inventoryHash || binding.Runtime != runtimeHash {
		return 0, ErrGroupViewBinding
	}
	base, _, err := store.records.Active(ctx, evidenceViewDomain)
	if err != nil {
		return 0, err
	}
	view, err := store.records.Stage(ctx, evidenceViewDomain, base.ID, nil)
	if err != nil {
		return view, err
	}
	defer func() {
		if buildErr == nil {
			return
		}
		var uncertain *storage.CommitUncertain
		if errors.As(buildErr, &uncertain) {
			return
		}
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 750*time.Millisecond)
		defer cancel()
		for index := 0; index < 32; index++ {
			more, err := store.records.DropBatch(cleanup, view, 32)
			if err != nil {
				buildErr = errors.Join(buildErr, err)
				return
			}
			if !more {
				return
			}
		}
		buildErr = errors.Join(buildErr, errors.New("暂存漏洞视图还有待回收记录"))
	}()
	prepared := prepareGroups(inventory)
	runtimeDisplay := prepareRuntimeDisplay(runtime)
	metrics := NewFindingMetrics()
	var ordinal int64
	var batch []storage.ColdRecord
	batchBytes := 0
	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		err := store.records.PutBatch(ctx, view, evidenceViewKind, batch)
		batch, batchBytes = nil, 0
		return err
	}
	for _, kind := range []string{staticGroupKind, runtimeGroupKind} {
		for after := int64(-1); ; {
			if err := binding.validate(); err != nil {
				return view, err
			}
			page, err := store.records.Page(ctx, group.Generation, kind, after, 32, kind == staticGroupKind)
			if err != nil {
				return view, err
			}
			for _, row := range page.Records {
				var finding Finding
				var body []byte
				if kind == runtimeGroupKind {
					finding, err = store.finalizeEvidenceRuntimeGroup(ctx, group, row.ID, prepared, runtimeDisplay)
					if err == nil {
						body, err = json.Marshal(finding)
					}
				} else {
					err = json.Unmarshal(row.Body, &finding)
				}
				if err != nil {
					return view, err
				}
				if finding.ID != row.ID || (finding.Path == "upstream_runtime") != (kind == runtimeGroupKind) {
					return view, storage.ErrProjectionData
				}
				index := groupViewIndex{Severity: finding.Severity, Path: finding.Path, Search: FindingSearchText(finding), Reasons: append([]string{finding.ReasonCode}, finding.ReasonCodes...), Work: WorkClass(finding), Actionable: NeedsAction(finding), KEV: finding.KEV, VersionExcludedRuntimePending: VersionExcludedRuntimePending(finding)}
				head, err := json.Marshal(index)
				if err != nil {
					return view, err
				}
				size := len(head) + len(body) + len(finding.ID) + len(finding.Vulnerability) + 256
				if len(batch) == 32 || batchBytes+size > 512<<10 {
					if err := flush(); err != nil {
						return view, err
					}
				}
				batch = append(batch, storage.ColdRecord{Ordinal: ordinal, ID: finding.ID, Group: finding.Vulnerability, Priority: finding.Priority, Status: finding.Status, Head: head, Body: body})
				batchBytes += size
				ordinal++
				metrics.Add(finding)
			}
			if !page.More {
				break
			}
			after = page.After
		}
	}
	counts := metrics.Summary()
	if ordinal != group.Static+group.Runtime {
		return view, storage.ErrGeneration
	}
	if err = flush(); err != nil {
		return view, err
	}
	header, err := json.Marshal(groupViewHeader{Rules: groupViewRules, Binding: binding, Summary: counts})
	if err != nil {
		return view, err
	}
	if err = store.records.SetStageHeader(ctx, view, header); err != nil {
		return view, err
	}
	if err = store.records.Seal(ctx, view, map[string]int64{evidenceViewKind: int64(counts.Total)}); err != nil {
		return view, err
	}
	if err := binding.validate(); err != nil {
		return view, err
	}
	publishCtx, cancel := context.WithDeadline(ctx, binding.ValidUntil)
	defer cancel()
	return view, store.records.PublishWithInputs(publishCtx, view, storage.DomainGeneration{Domain: groupDomain, ID: binding.Group}, storage.DomainGeneration{Domain: vulnerabilityDomain, ID: binding.Raw})
}

type GroupViewPage struct {
	Summary GroupViewSummary
	Total   int
	Items   []Finding
}

// ActiveGroupView discovers the current view after a restart. It validates the
// persisted binding against all active inputs before returning a reference.
// Callers still need to match the binding to their own live inventory and proof
// inputs before using it as a current product view.
func (store *EvidenceStore) ActiveGroupView(ctx context.Context) (int64, GroupViewBinding, error) {
	generation, found, err := store.records.Active(ctx, evidenceViewDomain)
	if err != nil {
		return 0, GroupViewBinding{}, err
	}
	if !found {
		return 0, GroupViewBinding{}, storage.ErrGeneration
	}
	var header groupViewHeader
	if err := json.Unmarshal(generation.Header, &header); err != nil {
		return 0, GroupViewBinding{}, storage.ErrProjectionData
	}
	if _, err := store.ReadGroupView(ctx, generation.ID, header.Binding, storage.ProjectionFilter{}, 0, 0); err != nil {
		return 0, GroupViewBinding{}, err
	}
	return generation.ID, header.Binding, nil
}

// GroupViewFinding uses the same generation and freshness checks as the list.
// A missing record is distinct from an unavailable or stale view.
func (store *EvidenceStore) GroupViewFinding(ctx context.Context, view int64, binding GroupViewBinding, id string) (Finding, bool, error) {
	if id == "" {
		return Finding{}, false, storage.ErrProjectionQuery
	}
	page, err := store.ReadGroupView(ctx, view, binding, storage.ProjectionFilter{RecordID: id}, 0, 1)
	if err != nil || page.Total == 0 {
		return Finding{}, false, err
	}
	if page.Total != 1 || page.Items[0].ID != id {
		return Finding{}, false, storage.ErrProjectionData
	}
	return page.Items[0], true, nil
}

// ReadGroupView returns an unfiltered summary with limit=0 and offset=0, or a page.
// The caller must reuse the view ID and binding when requesting another page.
func (store *EvidenceStore) ReadGroupView(ctx context.Context, view int64, binding GroupViewBinding, filter storage.ProjectionFilter, offset, limit int) (GroupViewPage, error) {
	return store.ReadGroupWorkView(ctx, view, binding, filter, storage.ProjectionWork{}, offset, limit)
}

// ReadGroupWorkView applies an ephemeral archive set; it never persists a
// decision or allows the caller to archive a previously non-actionable record.
func (store *EvidenceStore) ReadGroupWorkView(ctx context.Context, view int64, binding GroupViewBinding, filter storage.ProjectionFilter, work storage.ProjectionWork, offset, limit int) (GroupViewPage, error) {
	if err := binding.validate(); err != nil {
		return GroupViewPage{}, err
	}
	var summary GroupViewSummary
	if filter.Status == "actionable" {
		filter.Status, filter.Actionable = "", true
	}
	page, err := store.records.Projection(ctx, storage.DomainGeneration{Domain: evidenceViewDomain, ID: view}, storage.DomainGeneration{Domain: groupDomain, ID: binding.Group}, []storage.DomainGeneration{{Domain: vulnerabilityDomain, ID: binding.Raw}}, evidenceViewKind, staticGroupKind, filter, work, offset, limit, func(raw []byte) error {
		var header groupViewHeader
		if err := json.Unmarshal(raw, &header); err != nil {
			return err
		}
		if header.Rules != groupViewRules {
			return ErrGroupViewBinding
		}
		actual := header.Binding
		if actual.Raw != binding.Raw || actual.Group != binding.Group || actual.Inventory != binding.Inventory || actual.Runtime != binding.Runtime || !actual.ValidUntil.Equal(binding.ValidUntil) {
			return ErrGroupViewBinding
		}
		if err := actual.validate(); err != nil {
			return err
		}
		summary = header.Summary
		if err := summary.validate(); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		return GroupViewPage{}, err
	}
	result := GroupViewPage{Summary: summary, Total: page.Total, Items: make([]Finding, 0, len(page.Records))}
	for _, row := range page.Records {
		var finding Finding
		if err := json.Unmarshal(row.Body, &finding); err != nil || finding.ID != row.ID || finding.Status != row.Status || finding.Priority != row.Priority {
			return GroupViewPage{}, storage.ErrProjectionData
		}
		result.Items = append(result.Items, finding)
	}
	if err := binding.validate(); err != nil {
		return GroupViewPage{}, err
	}
	if limit == 0 {
		result.Total = summary.Total
	}
	return result, nil
}

func (s GroupViewSummary) validate() error {
	if s.Total < 0 || s.Total > 50000 || s.Status == nil || s.Reasons == nil || s.Work == nil || s.CVEs < 0 {
		return storage.ErrProjectionData
	}
	for _, count := range []int{s.Actionable, s.KEV, s.Restart, s.NeedsRevalidation, s.VersionExcludedRuntimePending, s.SecurityAdvisories, s.Other} {
		if count < 0 || count > s.Total {
			return storage.ErrProjectionData
		}
	}
	for _, part := range []struct {
		counts map[string]int
		total  int
	}{{s.Status, s.Total}, {s.Work, s.Total}, {s.Reasons, s.Status["unknown"]}} {
		remaining := part.total
		for _, count := range part.counts {
			if count < 0 || count > remaining {
				return storage.ErrProjectionData
			}
			remaining -= count
		}
		if remaining != 0 {
			return storage.ErrProjectionData
		}
	}
	return nil
}

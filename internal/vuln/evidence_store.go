package vuln

import (
	"context"
	"crypto/sha256"
	"donghuang/internal/storage"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
)

const vulnerabilityDomain = "vulnerabilities"

// EvidenceStore is the cold vulnerability-domain store. Snapshot remains the
// scanner's private job format; a published read head never includes Findings,
// Sources or Coverage bodies. Each consumer explicitly pages/loads its domain.
type EvidenceStore struct{ records *storage.RecordStore }

func OpenEvidenceStore(ctx context.Context, path string, create bool) (*EvidenceStore, error) {
	return openEvidenceStore(ctx, path, create, storage.DefaultDatabaseLimits())
}

func openEvidenceStore(ctx context.Context, path string, create bool, limits storage.DatabaseLimits) (*EvidenceStore, error) {
	r, err := storage.OpenRecords(ctx, path, create, limits)
	if err != nil {
		return nil, err
	}
	return &EvidenceStore{records: r}, nil
}

func (e *EvidenceStore) Close() error { return e.records.Close() }

// ReclaimInactiveEvidence reuses pages in the dedicated evidence store without
// touching any published active generation. Callers must own the build lifecycle:
// no other job may be staging, exporting, or reading an inactive generation.
// Each committed batch makes progress even if the caller's deadline expires.
func (e *EvidenceStore) ReclaimInactiveEvidence(ctx context.Context, batches int) (bool, error) {
	if batches < 1 || batches > 4096 {
		return false, errors.New("证据世代回收批次预算无效")
	}
	for _, domain := range []string{evidenceViewDomain, groupDomain, vulnerabilityDomain} {
		for {
			inactive, err := e.records.Inactive(ctx, domain, 0, 1)
			if err != nil {
				return false, err
			}
			if len(inactive) == 0 {
				break
			}
			generation := inactive[0].ID
			for {
				if batches == 0 {
					return false, nil
				}
				batches--
				more, err := e.records.DropBatch(ctx, generation, 32)
				if err != nil {
					return false, err
				}
				if !more {
					break
				}
			}
		}
	}
	return true, nil
}

type EvidenceHead struct {
	Generation int64
	Snapshot   Snapshot // arrays are intentionally absent, never implicit full load
	Counts     map[string]int64
	SourceHash string
}

type evidenceDocument struct {
	Version    int                        `json:"version"`
	Fields     map[string]json.RawMessage `json:"fields"`
	Counts     map[string]int64           `json:"counts"`
	SourceHash string                     `json:"source_hash,omitempty"`
}

// FindingIndex contains identity/filter fields, without references, conditions,
// remediation, model text or per-binary member bodies. Raw truth stays in Body.
type FindingIndex struct {
	ID             string   `json:"id"`
	Vulnerability  string   `json:"vulnerability"`
	Component      string   `json:"component"`
	SourcePackage  string   `json:"source_package,omitempty"`
	Status         string   `json:"status"`
	ReasonCode     string   `json:"reason_code,omitempty"`
	Severity       string   `json:"severity"`
	Path           string   `json:"path"`
	Ecosystem      string   `json:"ecosystem"`
	RuntimeIDs     []string `json:"runtime_component_ids,omitempty"`
	InstallationID string   `json:"app_installation_id,omitempty"`
	Priority       int      `json:"priority"`
	KEV            bool     `json:"kev"`
}

func findingIndex(f Finding) FindingIndex {
	return FindingIndex{ID: f.ID, Vulnerability: f.Vulnerability, Component: f.Component,
		SourcePackage: f.SourcePackage, Status: f.Status, ReasonCode: f.ReasonCode,
		Severity: f.Severity, Path: f.Path, Ecosystem: f.Ecosystem,
		RuntimeIDs: f.RuntimeComponentIDs, InstallationID: f.AppInstallationID,
		Priority: f.Priority, KEV: f.KEV}
}

func (e *EvidenceStore) Head(ctx context.Context) (EvidenceHead, bool, error) {
	g, found, err := e.records.Active(ctx, vulnerabilityDomain)
	if err != nil || !found {
		return EvidenceHead{}, found, err
	}
	h, _, err := decodeEvidenceHead(g)
	return h, err == nil, err
}

func decodeEvidenceHead(g storage.Generation) (EvidenceHead, evidenceDocument, error) {
	var d evidenceDocument
	if err := json.Unmarshal(g.Header, &d); err != nil || d.Version != 1 || d.Fields == nil || d.Counts == nil {
		return EvidenceHead{}, d, errors.New("漏洞证据头损坏，未当作空数据")
	}
	meta, err := json.Marshal(d.Fields)
	if err != nil {
		return EvidenceHead{}, d, err
	}
	var s Snapshot
	if err = json.Unmarshal(meta, &s); err != nil || s.Version != 1 || len(s.Findings)+len(s.Sources)+len(s.Coverage) != 0 {
		return EvidenceHead{}, d, errors.New("漏洞证据头格式无效")
	}
	for _, field := range []string{"findings", "sources", "coverage"} {
		if d.Counts[field] < 0 || d.Counts[field] > 50000 {
			return EvidenceHead{}, d, errors.New("漏洞证据头计数无效")
		}
	}
	return EvidenceHead{Generation: g.ID, Snapshot: s, Counts: d.Counts, SourceHash: d.SourceHash}, d, nil
}

// ImportSnapshot leaves source untouched and creates only an unpublished
// generation. Validation/export round-trip must succeed before Publish. Input is
// streamed one record at a time, with a hard document/record/nesting bound before
// JSON decoding; no []Finding graph is constructed by this migration reader.
func (e *EvidenceStore) ImportSnapshot(ctx context.Context, src io.Reader, base int64) (int64, error) {
	id, err := e.records.Stage(ctx, vulnerabilityDomain, base, nil)
	if err != nil {
		return 0, err
	}
	d := evidenceDocument{Version: 1, Fields: map[string]json.RawMessage{}, Counts: map[string]int64{}}
	batch := []storage.ColdRecord{}
	batchBytes := 0
	batchKind := ""
	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		if err := e.records.PutBatch(ctx, id, batchKind, batch); err != nil {
			return err
		}
		batch, batchBytes = nil, 0
		return nil
	}
	metadataBytes := 0
	hash := sha256.New()
	input, err := openSnapshotInput(src, SnapshotReadLimit())
	if err != nil {
		return id, err
	}
	defer input.Close()
	err = storage.VisitJSON(ctx, io.TeeReader(input, hash), SnapshotReadLimit(), 2<<20, storage.JSONVisitor{
		Arrays: map[string]bool{"findings": true, "sources": true, "coverage": true},
		Field: func(field string, raw json.RawMessage) error {
			metadataBytes += len(field) + len(raw)
			if metadataBytes > 1<<20 {
				return errors.New("漏洞迁移元数据超过预算")
			}
			d.Fields[field] = raw
			return nil
		},
		Item: func(field string, ordinal int64, raw json.RawMessage) error {
			if ordinal >= 50000 {
				return errors.New("漏洞迁移数组超过50000条预算")
			}
			r := storage.ColdRecord{Ordinal: ordinal, Body: raw}
			switch field {
			case "findings":
				var f Finding
				if err := json.Unmarshal(raw, &f); err != nil {
					return fmt.Errorf("漏洞记录%d格式无效：%w", ordinal, err)
				}
				r.ID, r.Status, r.Priority = f.ID, f.Status, f.Priority
				r.Head, err = json.Marshal(findingIndex(f))
				if err != nil {
					return err
				}
			case "sources":
				var source Source
				if err := json.Unmarshal(raw, &source); err != nil {
					return err
				}
				r.ID, r.Status = source.ID, source.State
			case "coverage":
				var c Coverage
				if err := json.Unmarshal(raw, &c); err != nil {
					return err
				}
				r.ID, r.Status = c.ID, c.State
			default:
				return errors.New("未知漏洞证据数组")
			}
			bytes := len(raw) + len(r.Head) + len(r.ID) + 256
			if batchKind != field || len(batch) >= 32 || batchBytes+bytes > 512<<10 {
				if err := flush(); err != nil {
					return err
				}
			}
			batchKind = field
			batch = append(batch, r)
			batchBytes += bytes
			d.Counts[field]++
			return nil
		},
	})
	if err != nil {
		return id, err // unpublished generation is retained for explicit recovery
	}
	if err = flush(); err != nil {
		return id, err
	}
	d.SourceHash = hex.EncodeToString(hash.Sum(nil))
	header, err := json.Marshal(d)
	if err != nil {
		return id, err
	}
	g := storage.Generation{ID: id, Header: header}
	if _, _, err = decodeEvidenceHead(g); err != nil {
		return id, err
	}
	if err = e.records.SetStageHeader(ctx, id, header); err != nil {
		return id, err
	}
	return id, e.records.Seal(ctx, id, d.Counts)
}

func (e *EvidenceStore) Publish(ctx context.Context, generation int64) error {
	g, err := e.records.Generation(ctx, generation)
	if err != nil {
		return err
	}
	if g.Domain != vulnerabilityDomain {
		return errors.New("漏洞代际所属域不符")
	}
	if _, _, err = decodeEvidenceHead(g); err != nil {
		return err
	}
	return e.records.Publish(ctx, generation)
}

// VerifyAndPublish requires an actual reverse export to match the original
// source's bounded semantic fingerprint. It also checks the exact source hash
// captured during import so a changed input cannot approve another generation.
func (e *EvidenceStore) VerifyAndPublish(ctx context.Context, generation int64, source io.ReadSeeker) error {
	return e.verifyAndPublish(ctx, generation, source, "")
}

// VerifyAndPublishMatching also binds the separately opened source to the
// exact bytes produced by the authoritative writer. A mismatch never advances
// the active generation, even when the replacement file is otherwise valid.
func (e *EvidenceStore) VerifyAndPublishMatching(ctx context.Context, generation int64, source io.ReadSeeker, expectedSHA256 string) error {
	if len(expectedSHA256) != sha256.Size*2 {
		return errors.New("缺少权威快照摘要，未发布影子证据")
	}
	return e.verifyAndPublish(ctx, generation, source, expectedSHA256)
}

func (e *EvidenceStore) verifyAndPublish(ctx context.Context, generation int64, source io.ReadSeeker, expectedSHA256 string) error {
	g, err := e.records.Generation(ctx, generation)
	if err != nil {
		return err
	}
	_, d, err := decodeEvidenceHead(g)
	if err != nil {
		return err
	}
	if expectedSHA256 != "" && d.SourceHash != expectedSHA256 {
		return errors.New("影子证据与本轮已保存的快照不符，未切换当前代")
	}
	if _, err = source.Seek(0, io.SeekStart); err != nil {
		return err
	}
	arrays := map[string]bool{"findings": true, "sources": true, "coverage": true}
	sourceHash := sha256.New()
	input, err := openSnapshotInput(source, SnapshotReadLimit())
	if err != nil {
		return err
	}
	defer input.Close()
	want, err := storage.FingerprintJSON(ctx, io.TeeReader(input, sourceHash), SnapshotReadLimit(), 2<<20, arrays)
	if err != nil {
		return err
	}
	if d.SourceHash == "" || d.SourceHash != hex.EncodeToString(sourceHash.Sum(nil)) {
		return errors.New("漏洞迁移原件在校验期间变化，未切换当前代")
	}
	reader, writer := io.Pipe()
	result := make(chan error, 1)
	go func() {
		err := e.ExportSnapshot(ctx, generation, writer)
		_ = writer.CloseWithError(err)
		result <- err
	}()
	got, verifyErr := storage.FingerprintJSON(ctx, reader, SnapshotReadLimit(), 2<<20, arrays)
	_ = reader.CloseWithError(verifyErr)
	exportErr := <-result
	if verifyErr != nil || exportErr != nil {
		return errors.Join(verifyErr, exportErr)
	}
	if want != got {
		return errors.New("漏洞迁移逆向对账不一致，保留原件且不发布")
	}
	return e.Publish(ctx, generation)
}

// ExportSnapshot reverses the cold layout without hydrating all findings. It
// retains every raw field (including unknown future fields), array order and
// null/empty distinctions. Whitespace/key order are not part of the JSON schema.
func (e *EvidenceStore) ExportSnapshot(ctx context.Context, generation int64, dst io.Writer) error {
	g, err := e.records.Generation(ctx, generation)
	if err != nil {
		return err
	}
	if g.Domain != vulnerabilityDomain || g.State != "ready" && g.State != "sealed" {
		return storage.ErrGeneration
	}
	_, d, err := decodeEvidenceHead(g)
	if err != nil {
		return err
	}
	write := func(b []byte) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		n, err := dst.Write(b)
		if err == nil && n != len(b) {
			err = io.ErrShortWrite
		}
		return err
	}
	if err = write([]byte("{")); err != nil {
		return err
	}
	keys := make([]string, 0, len(d.Fields))
	for key := range d.Fields {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for i, name := range keys {
		if i > 0 {
			if err = write([]byte(",")); err != nil {
				return err
			}
		}
		key, _ := json.Marshal(name)
		if err = write(append(key, ':')); err != nil {
			return err
		}
		raw := d.Fields[name]
		if name != "findings" && name != "sources" && name != "coverage" || string(raw) == "null" {
			if err = write(raw); err != nil {
				return err
			}
			continue
		}
		if err = write([]byte("[")); err != nil {
			return err
		}
		after, count := int64(-1), int64(0)
		for {
			page, err := e.records.StagedPage(ctx, generation, name, after, 32, true)
			if err != nil {
				return err
			}
			for _, r := range page.Records {
				if count > 0 {
					if err = write([]byte(",")); err != nil {
						return err
					}
				}
				if err = write(r.Body); err != nil {
					return err
				}
				count++
			}
			after = page.After
			if !page.More {
				break
			}
		}
		if count != d.Counts[name] {
			return errors.New("漏洞导出记录计数不一致，未确认导出成功")
		}
		if err = write([]byte("]")); err != nil {
			return err
		}
	}
	return write([]byte("}"))
}

func (e *EvidenceStore) Finding(ctx context.Context, generation int64, id string) (Finding, error) {
	r, err := e.records.Get(ctx, generation, "findings", id)
	if err != nil {
		return Finding{}, err
	}
	var f Finding
	err = json.Unmarshal(r.Body, &f)
	return f, err
}

func (e *EvidenceStore) FindingPage(ctx context.Context, generation int64, after int64, limit int) ([]Finding, int64, bool, error) {
	p, err := e.records.Page(ctx, generation, "findings", after, limit, true)
	if err != nil {
		return nil, 0, false, err
	}
	items := make([]Finding, 0, len(p.Records))
	for _, row := range p.Records {
		var f Finding
		if err = json.Unmarshal(row.Body, &f); err != nil {
			return nil, 0, false, err
		}
		items = append(items, f)
	}
	return items, p.After, p.More, nil
}

// RuntimeFindingPage returns original findings scoped to a single collected
// runtime component. Grouped rows are not suitable for installation drilldown.
func (e *EvidenceStore) RuntimeFindingPage(ctx context.Context, generation int64, runtimeID string, after int64, limit int) ([]Finding, int64, bool, error) {
	page, err := e.records.PageByHeadMember(ctx, storage.DomainGeneration{Domain: vulnerabilityDomain, ID: generation}, "findings", "runtime_component_ids", runtimeID, after, limit)
	if err != nil {
		return nil, 0, false, err
	}
	items := make([]Finding, 0, len(page.Records))
	for _, row := range page.Records {
		var finding Finding
		if err := json.Unmarshal(row.Body, &finding); err != nil || finding.ID != row.ID || !containsString(finding.RuntimeComponentIDs, runtimeID) {
			return nil, 0, false, storage.ErrProjectionData
		}
		items = append(items, finding)
	}
	return items, page.After, page.More, nil
}

// RuntimeViewProofs loads only the proof subset the grouping evaluator uses.
func (e *EvidenceStore) RuntimeViewProofs(ctx context.Context, head EvidenceHead) ([]Coverage, error) {
	var proofs []Coverage
	count, proofBytes := int64(0), 0
	for after := int64(-1); ; {
		page, err := e.records.Page(ctx, head.Generation, "coverage", after, 32, true)
		if err != nil {
			return nil, err
		}
		for _, row := range page.Records {
			var proof Coverage
			if err := json.Unmarshal(row.Body, &proof); err != nil || proof.ID != row.ID {
				return nil, storage.ErrProjectionData
			}
			if proof.Path == "upstream_runtime" && proof.ID != "" {
				proofBytes += len(row.Body)
				if proofBytes > 4<<20 {
					return nil, storage.ErrProjectionBytes
				}
				proofs = append(proofs, proof)
			}
			count++
		}
		if !page.More {
			break
		}
		after = page.After
	}
	if count != head.Counts["coverage"] {
		return nil, storage.ErrProjectionData
	}
	return proofs, nil
}

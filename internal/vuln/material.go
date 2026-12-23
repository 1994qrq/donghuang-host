package vuln

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	stdhash "hash"
	"os"
	"path/filepath"
	"slices"
	"time"

	"donghuang/internal/inventory"
)

type snapshotProof struct {
	file      os.FileInfo
	material  [sha256.Size]byte
	completed time.Time
	identity  string
}

func stableReferences(values []Reference) []Reference {
	refs := slices.Clone(values)
	for i := range refs {
		refs[i].Retrieved = observationPresence(refs[i].Retrieved)
	}
	return refs
}

// The digest covers the whole feed, which changes for reasons that have nothing
// to do with the quoted record. Rows carried from round to round would otherwise
// collect the same passage once for every edition of the feed.
func sameQuote(a, b Reference) bool {
	return a.URL == b.URL && a.Title == b.Title && a.RecordKey == b.RecordKey && a.Excerpt == b.Excerpt
}

func observationPresence(at time.Time) time.Time {
	if at.IsZero() {
		return at
	}
	return time.Unix(1, 0).UTC()
}

// Compare unordered collections as multisets, retaining only one encoded row
// and a fixed-size digest per member even for a large snapshot.
func materialRows[T any](ctx context.Context, dst stdhash.Hash, rows []T, normalize func(T) T) error {
	keys := make([][32]byte, len(rows))
	for i, row := range rows {
		if err := ctx.Err(); err != nil {
			return err
		}
		data, err := json.Marshal(normalize(row))
		if err != nil {
			return err
		}
		keys[i] = sha256.Sum256(data)
	}
	slices.SortFunc(keys, func(a, b [32]byte) int { return bytes.Compare(a[:], b[:]) })
	group := sha256.New()
	for _, key := range keys {
		group.Write(key[:])
	}
	dst.Write(group.Sum(nil))
	return nil
}

func snapshotMaterial(ctx context.Context, s Snapshot) ([32]byte, error) {
	findings, sources, coverage := s.Findings, s.Sources, s.Coverage
	if len(findings) > 50000 || len(sources) > 50000 || len(coverage) > 50000 {
		return [32]byte{}, errors.New("漏洞证据数组超过 50000 条，未发布")
	}
	s.Findings, s.Sources, s.Coverage = nil, nil, nil
	s.Started, s.Completed, s.InventoryTime = time.Time{}, time.Time{}, time.Time{}
	s.Fingerprint = "" // the inventory collector includes per-run times in this digest
	s.AICalls, s.AIEstimatedMinutes = 0, 0
	s.Warnings = slices.Clone(s.Warnings)
	slices.Sort(s.Warnings)
	if s.RuntimeEvidence != nil {
		original := s.RuntimeEvidence
		s.RuntimeEvidence = make(map[string]inventory.RuntimeComponent, len(original))
		for id, component := range original {
			component.Builds = slices.Clone(component.Builds)
			component.DiskBuilds = slices.Clone(component.DiskBuilds)
			for i := range component.Builds {
				component.Builds[i].CheckedAt = time.Time{}
			}
			for i := range component.DiskBuilds {
				component.DiskBuilds[i].CheckedAt = time.Time{}
			}
			s.RuntimeEvidence[id] = component
		}
	}
	h := sha256.New()
	if err := json.NewEncoder(h).Encode(s); err != nil {
		return [32]byte{}, err
	}
	// Generated coverage IDs contain CollectedAt. Rebind edges to the normalized
	// row, so moving a finding to a different proof still changes the digest.
	bindings := make(map[string]string, len(coverage))
	stableCoverage := func(c Coverage) Coverage {
		c.ID = ""
		c.CollectedAt = observationPresence(c.CollectedAt)
		c.References = stableReferences(c.References)
		if !c.ProcessObservedStart.IsZero() && !c.ProcessObservedEnd.Before(c.ProcessObservedStart) {
			c.ProcessObservedStart, c.ProcessObservedEnd = time.Unix(1, 0).UTC(), time.Unix(1, 0).UTC()
		}
		return c
	}
	for _, c := range coverage {
		if err := ctx.Err(); err != nil {
			return [32]byte{}, err
		}
		if c.ID != "" {
			data, err := json.Marshal(stableCoverage(c))
			if err != nil {
				return [32]byte{}, err
			}
			bindings[c.ID] = hash(data)
		}
	}
	if err := materialRows(ctx, h, findings, func(f Finding) Finding {
		if f.LastConfirmedAt.Equal(f.LastSeen) && f.LastConfirmedStatus == f.Status {
			f.LastConfirmedAt = time.Time{}
		}
		f.LastSeen = time.Time{}
		f.References = stableReferences(f.References)
		f.CoverageIDs = slices.Clone(f.CoverageIDs)
		for i, id := range f.CoverageIDs {
			if binding, ok := bindings[id]; ok {
				f.CoverageIDs[i] = "row:" + binding
			}
		}
		slices.Sort(f.CoverageIDs)
		return f
	}); err != nil {
		return [32]byte{}, err
	}
	if err := materialRows(ctx, h, sources, func(s Source) Source {
		s.Retrieved, s.Checked = observationPresence(s.Retrieved), observationPresence(s.Checked)
		return s
	}); err != nil {
		return [32]byte{}, err
	}
	if err := materialRows(ctx, h, coverage, stableCoverage); err != nil {
		return [32]byte{}, err
	}
	return [32]byte(h.Sum(nil)), nil
}

func (e *Engine) PublishScan(ctx context.Context, s Snapshot, scheduled, needDigest bool) (digest string, skipped bool, err error) {
	if err = validateSnapshotItems(s); err != nil {
		e.rejectOversizedScan()
		return "", false, err
	}
	material, err := snapshotMaterial(ctx, s)
	if err != nil {
		return "", false, err
	}
	e.stateMu.Lock()
	defer e.stateMu.Unlock()
	path := filepath.Join(e.Dir, "snapshot.json")
	if err = ctx.Err(); err != nil {
		return "", false, err
	}
	if e.historyReadErr != nil {
		return "", false, e.historyReadErr
	}
	if scheduled && e.proof.file != nil && material == e.proof.material {
		info, err := os.Lstat(path)
		if err != nil {
			e.snapshotProblem("unreadable", "history_stat")
			return "", false, err
		}
		if !os.SameFile(info, e.proof.file) || info.Size() != e.proof.file.Size() || !info.ModTime().Equal(e.proof.file.ModTime()) {
			e.snapshotProblem("unreadable", "history_changed")
			return "", false, errors.New("已发布的漏洞快照发生外部变化，需重新核验")
		}
		if err = e.clearScanReceipt(); err != nil {
			e.historyReadErr = err
			e.snapshotProblem("unreadable", "sync")
			return "", false, &ScanReceiptDurabilityError{err}
		}
		e.snapshotWrites.Skipped.Add(1)
		c := e.SnapshotCapacity()
		c.State, c.Problem = "available", ""
		t := s.Completed
		c.LastCheck = &t
		e.capacity.Store(&c)
		return "", true, nil
	}
	var sum stdhash.Hash
	if needDigest {
		sum = sha256.New()
	}
	if err = e.saveLocked(ctx, s, sum, len(s.Findings) >= compressAtFindings); err != nil {
		return "", false, err
	}
	if sum != nil {
		digest = hex.EncodeToString(sum.Sum(nil))
	}
	if info, statErr := os.Lstat(path); statErr == nil && info.Mode().IsRegular() {
		e.proof = snapshotProof{info, material, s.Completed, s.Fingerprint}
	}
	return digest, false, nil
}

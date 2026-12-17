package vuln

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"donghuang/internal/storage"
)

const (
	groupDomain      = "vulnerability-groups"
	groupMemberKind  = "group-member"
	staticGroupKind  = "static-group"
	runtimeGroupKind = "runtime-group"
)

type EvidenceGroupHead struct {
	Generation    int64            `json:"-"`
	RawGeneration int64            `json:"raw_generation"`
	InventoryKey  string           `json:"inventory_key"`
	InventoryHash string           `json:"inventory_sha256,omitempty"`
	Static        int64            `json:"static_groups"`
	Runtime       int64            `json:"runtime_groups"`
	StaticStatus  map[string]int64 `json:"static_status"`
}

func (e *EvidenceStore) BuildGroupEvidence(ctx context.Context, rawGeneration int64, inventoryKey string, inventory GroupInventory) (_ int64, buildErr error) {
	if rawGeneration < 1 || inventoryKey == "" || len(inventoryKey) > 128 {
		return 0, storage.ErrGeneration
	}
	inventoryHash, err := groupInputHash(inventory)
	if err != nil {
		return 0, err
	}
	active, found, err := e.Head(ctx)
	if err != nil {
		return 0, err
	}
	if !found || active.Generation != rawGeneration {
		return 0, storage.ErrGeneration
	}
	base, _, err := e.records.Active(ctx, groupDomain)
	if err != nil {
		return 0, err
	}
	build, err := e.records.Stage(ctx, groupDomain, base.ID, nil)
	if err != nil {
		return build, err
	}
	defer func() {
		if buildErr == nil {
			return
		}
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 750*time.Millisecond)
		defer cancel()
		for batch := 0; batch < 32; batch++ {
			more, err := e.records.DropBatch(cleanup, build, 32)
			if err != nil || !more {
				buildErr = errors.Join(buildErr, err)
				return
			}
		}
	}()
	prepared := prepareGroups(inventory)
	counts := map[string]int64{groupMemberKind: 0, staticGroupKind: 0, runtimeGroupKind: 0}
	for after := int64(-1); ; {
		page, err := e.records.Page(ctx, rawGeneration, "findings", after, 32, true)
		if err != nil {
			return build, err
		}
		index := make([]storage.ColdRecord, 0, len(page.Records))
		for _, record := range page.Records {
			var finding Finding
			if err := json.Unmarshal(record.Body, &finding); err != nil {
				return build, err
			}
			_, key := prepared.prepare(finding)
			index = append(index, storage.ColdRecord{Ordinal: record.Ordinal, ID: record.ID, Group: key})
		}
		if len(index) != 0 {
			if err := e.records.PutBatch(ctx, build, groupMemberKind, index); err != nil {
				return build, err
			}
		}
		counts[groupMemberKind] += int64(len(index))
		if !page.More {
			break
		}
		after = page.After
	}
	if counts[groupMemberKind] != active.Counts["findings"] {
		return build, errors.New("分组输入与已发布漏洞计数不一致")
	}
	status := map[string]int64{}
	for varAfter := (*string)(nil); ; {
		keys, err := e.records.StagingGroupKeys(ctx, build, groupMemberKind, varAfter, 32)
		if err != nil {
			return build, err
		}
		if len(keys) == 0 {
			break
		}
		batches := map[string][]storage.ColdRecord{}
		batchBytes := map[string]int{}
		flush := func(kind string) error {
			if len(batches[kind]) == 0 {
				return nil
			}
			if err := e.records.PutBatch(ctx, build, kind, batches[kind]); err != nil {
				return err
			}
			batches[kind], batchBytes[kind] = nil, 0
			return nil
		}
		for _, key := range keys {
			members, err := e.records.GroupMembers(ctx, build, rawGeneration, groupMemberKind, "findings", key, true)
			if err != nil {
				return build, err
			}
			core, err := buildEvidenceGroup(ctx, prepared, key, members)
			if err != nil {
				return build, err
			}
			finding := core.entries[0].finding
			kind := staticGroupKind
			row := storage.ColdRecord{ID: key, Group: finding.Vulnerability, Status: finding.Status, Priority: finding.Priority}
			if finding.Path == "upstream_runtime" {
				kind = runtimeGroupKind
				row.Status, row.Priority = "pending_runtime", 0
			} else {
				status[finding.Status]++
				row.Body, err = json.Marshal(finding)
				if err != nil {
					return build, err
				}
				row.Head, err = json.Marshal(findingIndex(finding))
				if err != nil {
					return build, err
				}
			}
			size := len(row.Body) + len(row.Head) + len(row.ID) + len(row.Group) + 256
			if batchBytes[kind]+size > 512<<10 {
				if err := flush(kind); err != nil {
					return build, err
				}
			}
			row.Ordinal = counts[kind]
			counts[kind]++
			batches[kind] = append(batches[kind], row)
			batchBytes[kind] += size
		}
		for _, kind := range []string{staticGroupKind, runtimeGroupKind} {
			if err := flush(kind); err != nil {
				return build, err
			}
		}
		varAfter = &keys[len(keys)-1]
	}
	header, err := json.Marshal(EvidenceGroupHead{RawGeneration: rawGeneration, InventoryKey: inventoryKey, InventoryHash: inventoryHash, Static: counts[staticGroupKind], Runtime: counts[runtimeGroupKind], StaticStatus: status})
	if err != nil {
		return build, err
	}
	if err = e.records.SetStageHeader(ctx, build, header); err != nil {
		return build, err
	}
	return build, e.records.Seal(ctx, build, counts)
}

func buildEvidenceGroup(ctx context.Context, prepared groupPreparer, key string, members []storage.GroupMember) (*FindingCore, error) {
	raw := make([]Finding, len(members))
	for index, member := range members {
		if err := json.Unmarshal(member.Body, &raw[index]); err != nil {
			return nil, err
		}
	}
	core, err := buildPreparedGroupCore(ctx, raw, prepared)
	if err != nil {
		return nil, err
	}
	if len(core.entries) != 1 || core.entries[0].finding.ID != key {
		return nil, errors.New("分组成员与固定资产输入不一致")
	}
	return core, nil
}

func decodeGroupHead(generation storage.Generation) (EvidenceGroupHead, error) {
	var head EvidenceGroupHead
	if generation.Domain != groupDomain || json.Unmarshal(generation.Header, &head) != nil || head.RawGeneration < 1 || head.InventoryKey == "" || head.Static < 0 || head.Runtime < 0 {
		return head, errors.New("漏洞分组绑定缺失或损坏")
	}
	head.Generation = generation.ID
	return head, nil
}

func (e *EvidenceStore) PublishGroupEvidence(ctx context.Context, generation int64, currentInventoryKey string) error {
	stored, err := e.records.Generation(ctx, generation)
	if err != nil {
		return err
	}
	head, err := decodeGroupHead(stored)
	if err != nil {
		return err
	}
	if head.InventoryKey != currentInventoryKey {
		return storage.ErrGeneration
	}
	return e.records.PublishBound(ctx, generation, vulnerabilityDomain, head.RawGeneration)
}

func (e *EvidenceStore) GroupHead(ctx context.Context, rawGeneration int64, inventoryKey string) (EvidenceGroupHead, error) {
	stored, found, err := e.records.Active(ctx, groupDomain)
	if err != nil {
		return EvidenceGroupHead{}, err
	}
	if !found {
		return EvidenceGroupHead{}, storage.ErrGeneration
	}
	head, err := decodeGroupHead(stored)
	if err != nil {
		return EvidenceGroupHead{}, err
	}
	if head.RawGeneration != rawGeneration || head.InventoryKey != inventoryKey {
		return EvidenceGroupHead{}, storage.ErrGeneration
	}
	return head, nil
}

func (e *EvidenceStore) StaticGroup(ctx context.Context, head EvidenceGroupHead, id string) (Finding, error) {
	row, err := e.records.Get(ctx, head.Generation, staticGroupKind, id)
	if err != nil {
		return Finding{}, err
	}
	var finding Finding
	if err := json.Unmarshal(row.Body, &finding); err != nil {
		return Finding{}, err
	}
	if finding.ID != id || finding.Path == "upstream_runtime" {
		return Finding{}, fmt.Errorf("静态分组记录校验失败：%w", storage.ErrGeneration)
	}
	return finding, nil
}

func (e *EvidenceStore) runtimeGroup(ctx context.Context, generation int64, id, inventoryKey string, prepared groupPreparer, runtime GroupRuntimeInput) (Finding, error) {
	stored, err := e.records.Generation(ctx, generation)
	if err != nil {
		return Finding{}, err
	}
	head, err := decodeGroupHead(stored)
	if err != nil {
		return Finding{}, err
	}
	if head.InventoryKey != inventoryKey {
		return Finding{}, storage.ErrGeneration
	}
	if _, err = e.records.Get(ctx, generation, runtimeGroupKind, id); err != nil {
		return Finding{}, err
	}
	return e.finalizeEvidenceRuntimeGroup(ctx, head, id, prepared, prepareRuntimeDisplay(runtime))
}

func (e *EvidenceStore) finalizeEvidenceRuntimeGroup(ctx context.Context, head EvidenceGroupHead, id string, prepared groupPreparer, runtime runtimeDisplayInput) (Finding, error) {
	members, err := e.records.GroupMembers(ctx, head.Generation, head.RawGeneration, groupMemberKind, "findings", id, false)
	if err != nil {
		return Finding{}, err
	}
	core, err := buildEvidenceGroup(ctx, prepared, id, members)
	if err != nil {
		return Finding{}, err
	}
	return finalizeRuntimeEntry(core.entries[0], core.assets, runtime), ctx.Err()
}

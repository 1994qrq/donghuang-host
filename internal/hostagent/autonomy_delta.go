package hostagent

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"time"

	"donghuang/internal/storage"
)

const (
	maxAutonomyDeltaLine    = 32 << 10
	maxAutonomyDeltaBytes   = 2 << 20
	maxAutonomyDeltaRecords = 64
	autonomyCompactInterval = 15 * time.Minute
)

// A typed JSON tree patch preserves array order and exact JSON number tokens.
// Arrays with unique IDs use per-member patches plus an optional order vector;
// other arrays/scalars are replaced whole. No business fields are excluded.
type autonomyPatch struct {
	Value  json.RawMessage          `json:"v,omitempty"`
	Set    map[string]autonomyPatch `json:"s,omitempty"`
	Delete []string                 `json:"d,omitempty"`
	Array  bool                     `json:"a,omitempty"`
	Order  []string                 `json:"o,omitempty"`
}

type autonomyDeltaRecord struct {
	Version     int    `json:"version"`
	Kind        string `json:"kind"`
	Base        string `json:"base_sha256"`
	Sequence    uint64 `json:"sequence"`
	Previous    string `json:"previous_sha256"`
	Patch       []byte `json:"patch_gzip,omitempty"`
	StateSHA    string `json:"state_sha256,omitempty"`
	SnapshotSHA string `json:"snapshot_sha256,omitempty"`
	SHA         string `json:"sha256"`
}

type autonomyDeltaLog struct {
	*hostStateDelta        // shared checked append/fsync/identity I/O, not host replay
	logical         []byte // immutable last journal root, not including a later watch cursor
	lastFull        time.Time
	uncertain       bool
}

func decodeAutonomyJSON(raw []byte) (any, error) {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var v any
	if err := d.Decode(&v); err != nil {
		return nil, err
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return nil, errors.New("自主增量不是单个 JSON")
	}
	return v, nil
}

func idMembers(v []any) (map[string]any, []string, bool) {
	m := map[string]any{}
	order := make([]string, 0, len(v))
	for _, entry := range v {
		obj, ok := entry.(map[string]any)
		if !ok {
			return nil, nil, false
		}
		id, ok := obj["id"].(string)
		if !ok || id == "" {
			return nil, nil, false
		}
		if _, exists := m[id]; exists {
			return nil, nil, false
		}
		m[id] = entry
		order = append(order, id)
	}
	return m, order, true
}

func diffAutonomyJSON(old, next any) autonomyPatch {
	if reflect.DeepEqual(old, next) {
		return autonomyPatch{}
	}
	if left, ok := old.(map[string]any); ok {
		if right, ok := next.(map[string]any); ok {
			p := autonomyPatch{Set: map[string]autonomyPatch{}}
			for k, v := range right {
				if previous, exists := left[k]; !exists || !reflect.DeepEqual(previous, v) {
					p.Set[k] = diffAutonomyJSON(previous, v)
				}
			}
			for k := range left {
				if _, exists := right[k]; !exists {
					p.Delete = append(p.Delete, k)
				}
			}
			sort.Strings(p.Delete)
			return p
		}
	}
	if left, ok := old.([]any); ok {
		if right, ok := next.([]any); ok {
			lm, lo, lv := idMembers(left)
			rm, ro, rv := idMembers(right)
			if lv && rv {
				p := diffAutonomyJSON(lm, rm)
				p.Array = true
				if !reflect.DeepEqual(lo, ro) {
					p.Order = ro
					if p.Order == nil {
						p.Order = []string{}
					}
				}
				// Empty next arrays need an explicit value; omitempty loses [].
				if len(right) == 0 {
					return autonomyPatch{Value: json.RawMessage("[]")}
				}
				return p
			}
		}
	}
	b, _ := json.Marshal(next)
	return autonomyPatch{Value: b}
}

func applyAutonomyPatch(old any, p autonomyPatch, depth int) (any, error) {
	if depth > 64 {
		return nil, errors.New("自主增量嵌套超过限制")
	}
	if len(p.Value) > 0 {
		if len(p.Set)+len(p.Delete)+len(p.Order) > 0 || p.Array {
			return nil, errors.New("自主增量字段冲突")
		}
		return decodeAutonomyJSON(p.Value)
	}
	var obj map[string]any
	var order []string
	if p.Array {
		list, ok := old.([]any)
		if !ok {
			return nil, errors.New("自主增量数组类型不匹配")
		}
		var valid bool
		obj, order, valid = idMembers(list)
		if !valid {
			return nil, errors.New("自主增量数组身份无效")
		}
		if p.Order != nil {
			order = p.Order
		}
	} else {
		var ok bool
		obj, ok = old.(map[string]any)
		if !ok {
			if len(p.Set)+len(p.Delete) == 0 && len(p.Order) == 0 {
				return old, nil
			}
			return nil, errors.New("自主增量对象类型不匹配")
		}
		if len(p.Order) > 0 {
			return nil, errors.New("非数组增量包含顺序")
		}
		clone := make(map[string]any, len(obj))
		for k, v := range obj {
			clone[k] = v
		}
		obj = clone
	}
	for _, k := range p.Delete {
		if _, exists := obj[k]; !exists {
			return nil, errors.New("自主增量删除目标不存在")
		}
		delete(obj, k)
	}
	for k, child := range p.Set {
		v, err := applyAutonomyPatch(obj[k], child, depth+1)
		if err != nil {
			return nil, err
		}
		obj[k] = v
	}
	if !p.Array {
		return obj, nil
	}
	if len(order) != len(obj) {
		return nil, errors.New("自主增量数组顺序不完整")
	}
	seen := map[string]bool{}
	list := make([]any, 0, len(order))
	for _, id := range order {
		v, exists := obj[id]
		if !exists || seen[id] {
			return nil, errors.New("自主增量数组顺序无效")
		}
		seen[id] = true
		list = append(list, v)
	}
	return list, nil
}

func encodeAutonomyDelta(r autonomyDeltaRecord) ([]byte, error) {
	r.SHA = ""
	b, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	r.SHA = stateJSONSHA(b)
	b, err = json.Marshal(r)
	if err == nil && len(b)+1 > maxAutonomyDeltaLine {
		return nil, errors.New("自主增量行超过限制")
	}
	return append(b, '\n'), err
}

func decodeAutonomyDelta(line []byte) (autonomyDeltaRecord, error) {
	var r autonomyDeltaRecord
	d := json.NewDecoder(bytes.NewReader(line))
	d.DisallowUnknownFields()
	if err := d.Decode(&r); err != nil {
		return r, err
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return r, errors.New("自主增量行包含多余 JSON")
	}
	b, err := encodeAutonomyDelta(r)
	if err != nil {
		return r, err
	}
	var checked autonomyDeltaRecord
	_ = json.Unmarshal(b, &checked)
	if r.Version != 1 || len(r.Base) != 64 || r.SHA != checked.SHA {
		return r, errors.New("自主增量版本或校验错误")
	}
	if decoded, err := hex.DecodeString(r.Base); err != nil || len(decoded) != 32 {
		return r, errors.New("自主增量基线摘要格式无效")
	}
	if r.Kind == "checkpoint" {
		if len(r.SnapshotSHA) != 64 || len(r.Patch) > 0 || r.StateSHA != "" {
			return r, errors.New("自主合并见证无效")
		}
	} else if r.Kind != "delta" || len(r.StateSHA) != 64 || len(r.Patch) == 0 || r.SnapshotSHA != "" {
		return r, errors.New("自主增量字段无效")
	}
	return r, nil
}

func replayAutonomyDelta(raw []byte, r autonomyDeltaRecord) ([]byte, error) {
	patchRaw, err := storage.ReadStateJSONReader(bytes.NewReader(r.Patch), 4<<20)
	if err != nil {
		return nil, err
	}
	var patch autonomyPatch
	d := json.NewDecoder(bytes.NewReader(patchRaw))
	d.DisallowUnknownFields()
	if err = d.Decode(&patch); err != nil {
		return nil, err
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return nil, errors.New("自主增量补丁包含多余 JSON")
	}
	old, err := decodeAutonomyJSON(raw)
	if err != nil {
		return nil, err
	}
	next, err := applyAutonomyPatch(old, patch, 0)
	if err != nil {
		return nil, err
	}
	b, err := json.Marshal(next)
	if err != nil || len(b) > 4<<20 {
		return nil, errors.New("自主增量结果超过逻辑限制")
	}
	var typed autonomyStore
	if err = json.Unmarshal(b, &typed); err != nil {
		return nil, err
	}
	b, err = json.Marshal(typed)
	if err != nil || stateJSONSHA(b) != r.StateSHA {
		return nil, errors.New("自主增量重放结果摘要不一致")
	}
	return b, nil
}

func loadAutonomyDelta(path string, raw []byte, s autonomyStore) (*autonomyDeltaLog, error) {
	canonical, err := json.Marshal(s)
	if err != nil {
		return nil, err
	}
	d := &autonomyDeltaLog{hostStateDelta: &hostStateDelta{path: path, base: stateJSONSHA(raw), current: stateJSONSHA(canonical)}, logical: canonical, lastFull: time.Now()}
	d.rootInfo, err = os.Stat(path)
	if err != nil {
		return nil, err
	}
	f, err := openStateDeltaFile(stateDeltaPath(path), os.O_RDONLY)
	if os.IsNotExist(err) {
		return d, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	d.logInfo, err = f.Stat()
	if err != nil {
		return nil, err
	}
	b, err := io.ReadAll(io.LimitReader(f, maxAutonomyDeltaBytes+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxAutonomyDeltaBytes {
		return nil, errors.New("自主增量日志超过限制")
	}
	var records []autonomyDeltaRecord
	for len(b) > 0 {
		end := bytes.IndexByte(b, '\n')
		if end < 0 {
			if len(b) > maxAutonomyDeltaLine {
				return nil, errors.New("自主增量未提交尾部超过行限制")
			}
			d.tail = int64(len(b))
			break
		}
		if end+1 > maxAutonomyDeltaLine {
			return nil, errors.New("自主增量行超过限制")
		}
		r, err := decodeAutonomyDelta(b[:end])
		if err != nil {
			return nil, fmt.Errorf("自主增量完整行损坏，未丢弃证据: %w", err)
		}
		if r.Sequence != d.sequence+1 || r.Previous != d.tip || len(records) >= 2*maxAutonomyDeltaRecords {
			return nil, errors.New("自主增量链顺序无效")
		}
		if len(records) == 0 {
			d.base = r.Base
		} else if r.Base != d.base {
			return nil, errors.New("自主增量混合代次")
		}
		d.sequence, d.tip = r.Sequence, r.SHA
		d.bytes += int64(end + 1)
		records = append(records, r)
		b = b[end+1:]
	}
	if len(records) == 0 {
		return d, nil
	}
	if d.base != stateJSONSHA(raw) {
		last := records[len(records)-1]
		if last.Kind != "checkpoint" || last.SnapshotSHA != stateJSONSHA(raw) {
			return nil, errors.New("自主增量与快照代次不匹配")
		}
		d.stale = true
		return d, nil
	}
	for _, r := range records {
		if r.Kind == "delta" {
			d.logical, err = replayAutonomyDelta(d.logical, r)
			if err != nil {
				return nil, err
			}
			d.current = r.StateSHA
			d.replayed++
		}
	}
	return d, nil
}

func (d *autonomyDeltaLog) appendRecord(r autonomyDeltaRecord, m *storage.WriteMetrics) (err error) {
	defer func() {
		if err != nil && m != nil {
			m.Failures.Add(1)
		}
	}()
	r.Version, r.Base, r.Sequence, r.Previous = 1, d.base, d.sequence+1, d.tip
	b, err := encodeAutonomyDelta(r)
	if err != nil {
		return err
	}
	if d.sequence >= 2*maxAutonomyDeltaRecords || d.bytes+int64(len(b)) > maxAutonomyDeltaBytes {
		return errors.New("自主增量没有可用的有界记录空间")
	}
	var sealed autonomyDeltaRecord
	_ = json.Unmarshal(b, &sealed)
	return d.appendEncoded(b, r.Sequence, sealed.SHA, m)
}

func (a *Agent) tryAutonomyDeltaLocked(next []byte) (bool, error) {
	d := a.autonomyDelta
	if !a.autonomySaved || a.autonomyError != "" || d == nil || d.stale || d.tail > 0 || d.sequence >= maxAutonomyDeltaRecords || d.bytes+2*maxAutonomyDeltaLine > maxAutonomyDeltaBytes || time.Since(d.lastFull) >= autonomyCompactInterval {
		return false, nil
	}
	info, err := os.Stat(d.path)
	if err != nil || d.rootInfo == nil || !os.SameFile(info, d.rootInfo) || info.Size() != d.rootInfo.Size() || info.ModTime() != d.rootInfo.ModTime() {
		return true, errors.New("自主快照被替换，拒绝跨代追加")
	}
	before, err := decodeAutonomyJSON(d.logical)
	if err != nil {
		return true, err
	}
	after, err := decodeAutonomyJSON(next)
	if err != nil {
		return true, err
	}
	// Archive observer membership/errors are the small protected restart index.
	// Preserve its existing full-snapshot durability/readback contract verbatim.
	beforeObject := before.(map[string]any)
	afterObject := after.(map[string]any)
	for _, key := range []string{"unknown_observations", "unknown_observation_errors", "unknown_closures"} {
		if !reflect.DeepEqual(beforeObject[key], afterObject[key]) {
			return false, nil
		}
	}
	patch, err := json.Marshal(diffAutonomyJSON(before, after))
	if err != nil {
		return true, err
	}
	if len(patch) > 4<<20 {
		return false, nil
	}
	var encoded bytes.Buffer
	if err = storage.WriteStateGzip(&encoded, patch); err != nil {
		return true, err
	}
	r := autonomyDeltaRecord{Kind: "delta", Patch: encoded.Bytes(), StateSHA: stateJSONSHA(next)}
	// Validate actual typed replay before acknowledging any durable transition.
	if _, err = replayAutonomyDelta(d.logical, r); err != nil {
		return true, err
	}
	probe := r
	probe.Version, probe.Base, probe.Sequence, probe.Previous = 1, d.base, d.sequence+1, d.tip
	if _, err = encodeAutonomyDelta(probe); err != nil {
		return false, nil
	}
	if err = d.appendRecord(r, &a.persistence.autonomyDeltaFiles); err != nil {
		d.uncertain = true
		return true, err
	}
	d.logical = append(d.logical[:0], next...)
	d.current = r.StateSHA
	a.persistence.autonomyDeltaRecords.Store(d.sequence)
	return true, nil
}

func (a *Agent) writeAutonomySnapshotLocked(raw []byte) (int, error) {
	d := a.autonomyDelta
	path := a.autonomyFile("state")
	f, err := os.CreateTemp(filepath.Dir(path), ".autonomy-state-*")
	if err != nil {
		return 0, err
	}
	name := f.Name()
	defer os.Remove(name)
	var encoded bytes.Buffer
	err = storage.WriteStateGzip(&encoded, raw)
	if err == nil {
		_, err = f.Write(encoded.Bytes())
	}
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		return 0, err
	}
	if d != nil && d.sequence > 0 && !d.stale {
		if err = d.appendRecord(autonomyDeltaRecord{Kind: "checkpoint", SnapshotSHA: stateJSONSHA(raw)}, &a.persistence.autonomyDeltaFiles); err != nil {
			d.uncertain = true
			return 0, err
		}
	}
	if err = os.Rename(name, path); err != nil {
		return 0, err
	}
	a.persistence.autonomyFiles.Record(int64(encoded.Len()))
	if err = syncStateDeltaDirectory(filepath.Dir(path)); err != nil {
		return encoded.Len(), err
	}
	if d != nil {
		if err = d.finishReplace(stateJSONSHA(raw)); err != nil {
			return encoded.Len(), err
		}
		d.logical = append(d.logical[:0], raw...)
		d.lastFull = time.Now()
		a.persistence.autonomyDeltaRecords.Store(0)
	}
	return encoded.Len(), nil
}

// The privileged downgrade compactor follows the same witness-before-rename
// protocol. It preserves metadata before publication and does not run models.
func CompactAutonomyStateToPlain(path string) error {
	s, raw, d, err := readAutonomyDurable(path)
	if err != nil {
		return err
	}
	_, apply, err := readAutonomyCursor(path, d.current, s.CursorPredecessorSHA)
	if err != nil {
		return err
	}
	if apply {
		s.CursorPredecessorSHA = d.current
	}
	plain, err := json.Marshal(s)
	if err != nil || len(plain) > 4<<20 {
		return errors.New("自主状态导出超过逻辑限制")
	}
	_ = raw
	f, err := os.CreateTemp(filepath.Dir(path), ".autonomy-plain-*")
	if err != nil {
		return err
	}
	name := f.Name()
	defer os.Remove(name)
	err = preserveStateFileMetadata(f, d.rootInfo)
	if err == nil {
		_, err = f.Write(plain)
	}
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if d.sequence > 0 && !d.stale {
		if err = d.appendRecord(autonomyDeltaRecord{Kind: "checkpoint", SnapshotSHA: stateJSONSHA(plain)}, nil); err != nil {
			return err
		}
	}
	if err = os.Rename(name, path); err != nil {
		return err
	}
	if err = syncStateDeltaDirectory(filepath.Dir(path)); err != nil {
		return err
	}
	if err = d.finishReplace(stateJSONSHA(plain)); err != nil {
		return err
	}
	if err = os.Remove(autonomyCursorPath(path)); !os.IsNotExist(err) && err != nil {
		return err
	}
	return syncStateDeltaDirectory(filepath.Dir(path))
}

package hostagent

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"donghuang/internal/storage"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"time"
)

const (
	maxStateDeltaBytes   = 1 << 20
	maxStateDeltaLine    = 32 << 10
	maxStateDeltaRecords = 128
	maxDeltaSensorJSON   = 256 << 10 // per record, decoded on demand during replay
)

// A checkpoint is a write-ahead witness, synced BEFORE replacing the snapshot.
// It lets recovery distinguish an incorporated old log from a foreign base,
// including a crash between snapshot rename and log unlink. State is unchanged.
type stateDeltaRecord struct {
	Version       int                        `json:"version"`
	Kind          string                     `json:"kind"`
	Base          string                     `json:"base_sha256"`
	Sequence      uint64                     `json:"sequence"`
	Previous      string                     `json:"previous_sha256"`
	Cursor        string                     `json:"cursor,omitempty"`
	Events        []Event                    `json:"events,omitempty"`
	Removed       []string                   `json:"removed_event_ids,omitempty"`
	Sensors       map[string]json.RawMessage `json:"sensors,omitempty"`
	SensorGzip    []byte                     `json:"sensors_gzip,omitempty"`
	BatchGzip     []byte                     `json:"batch_gzip,omitempty"`
	PortSweeps    *portSweepDelta            `json:"port_sweeps_delta,omitempty"`
	BlockEffects  map[string]BlockEffect     `json:"block_effects,omitempty"`
	EventSequence uint64                     `json:"event_sequence,omitempty"`
	StateSHA      string                     `json:"state_sha256,omitempty"`
	SnapshotSHA   string                     `json:"snapshot_sha256,omitempty"`
	SHA           string                     `json:"sha256,omitempty"`
}

type portSweepDelta struct {
	Upsert map[string]sweepObservation `json:"upsert,omitempty"`
	Delete []string                    `json:"delete,omitempty"`
}

func stateDeltaVersion(r stateDeltaRecord) int {
	if r.BatchGzip != nil {
		return 4
	}
	if r.SensorGzip != nil {
		return 3
	}
	if r.PortSweeps != nil {
		return 2
	}
	return 1
}

// Only an oversized, already admitted observation delta can use this format.
// Keep the cursor, chain, port patch, effect counters and complete target hash
// outside the compressed data. An alert or administrative change never enters it.
type observationBatch struct {
	Sensors map[string]json.RawMessage `json:"sensors,omitempty"`
	Events  []Event                    `json:"events,omitempty"`
	Removed []string                   `json:"removed_event_ids,omitempty"`
}

func packDeltaSensors(r stateDeltaRecord) (stateDeltaRecord, error) {
	if len(r.Sensors)+len(r.Events)+len(r.Removed) == 0 || r.SensorGzip != nil || r.BatchGzip != nil || r.Kind != "delta" {
		return r, errStateDeltaLineLimit
	}
	batch := len(r.Events)+len(r.Removed) > 0
	var payload any = r.Sensors
	if batch {
		payload = observationBatch{Sensors: r.Sensors, Events: r.Events, Removed: r.Removed}
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return r, err
	}
	if len(body) > maxDeltaSensorJSON {
		return r, errStateDeltaLineLimit
	}
	var out bytes.Buffer
	g, err := gzip.NewWriterLevel(&out, gzip.BestSpeed)
	if err != nil {
		return r, err
	}
	if _, err = g.Write(body); err != nil {
		return r, err
	}
	if err = g.Close(); err != nil {
		return r, err
	}
	if batch {
		r.BatchGzip, r.Events, r.Removed = out.Bytes(), nil, nil
	} else {
		r.SensorGzip = out.Bytes()
	}
	r.Sensors = nil
	r.Version = stateDeltaVersion(r)
	return r, nil
}

func unpackDeltaBody(payload []byte) ([]byte, error) {
	if len(payload) == 0 || len(payload) > maxStateDeltaLine {
		return nil, errors.New("传感器增量压缩数据长度无效")
	}
	input := bytes.NewReader(payload)
	g, err := gzip.NewReader(input)
	if err != nil {
		return nil, err
	}
	g.Multistream(false)
	body, err := io.ReadAll(io.LimitReader(g, maxDeltaSensorJSON+1))
	closeErr := g.Close()
	if err != nil || closeErr != nil || len(body) > maxDeltaSensorJSON || input.Len() != 0 {
		return nil, errors.New("传感器增量损坏、超限或包含多余数据")
	}
	return body, nil
}

func unpackDeltaSensors(payload []byte) (map[string]json.RawMessage, error) {
	body, err := unpackDeltaBody(payload)
	if err != nil {
		return nil, err
	}
	var fields map[string]json.RawMessage
	if err = json.Unmarshal(body, &fields); err != nil || len(fields) == 0 {
		return nil, errors.New("传感器增量内容无效")
	}
	return fields, nil
}

type stateDeltaFile interface {
	io.Writer
	Stat() (os.FileInfo, error)
	Sync() error
	Truncate(int64) error
	Close() error
}

// processMu serializes state transitions; stateDeltaMu also protects direct
// full saves. No large cached root or second independent generation is kept.
type hostStateDelta struct {
	path, base, current, tip string
	sequence                 uint64
	bytes, tail              int64
	rootInfo, logInfo        os.FileInfo
	stale                    bool
	replayed                 uint64
	open                     func(string) (stateDeltaFile, error) // local fault injection only
}

func stateDeltaPath(path string) string { return strings.TrimSuffix(path, ".json") + ".delta.ndjson" }

func stateJSONSHA(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func stateJSON(s State) ([]byte, error) {
	b, err := json.Marshal(s)
	if err == nil && len(b) > maxHostStateBytes {
		err = errors.New("主机状态超出容量限制")
	}
	return b, err
}

var errStateDeltaLineLimit = errors.New("状态增量记录超过容量限制")

func sealStateDelta(r stateDeltaRecord) ([]byte, error) {
	r.SHA = ""
	b, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	r.SHA = stateJSONSHA(b)
	b, err = json.Marshal(r)
	if err != nil {
		return nil, err
	}
	if len(b)+1 > maxStateDeltaLine {
		return nil, errStateDeltaLineLimit
	}
	return append(b, '\n'), nil
}

func decodeStateDelta(line []byte) (stateDeltaRecord, error) {
	var r stateDeltaRecord
	d := json.NewDecoder(bytes.NewReader(line))
	d.UseNumber()
	d.DisallowUnknownFields()
	if err := d.Decode(&r); err != nil {
		return r, err
	}
	var extra any
	if err := d.Decode(&extra); err != io.EOF {
		return r, errors.New("状态增量不是单个 JSON")
	}
	b, err := sealStateDelta(r)
	if err != nil {
		return r, err
	}
	var sealed stateDeltaRecord
	if err = json.Unmarshal(b, &sealed); err != nil {
		return r, err
	}
	base, baseErr := hex.DecodeString(r.Base)
	if r.Version != stateDeltaVersion(r) || baseErr != nil || len(base) != 32 || r.SHA != sealed.SHA ||
		(r.Kind != "delta" && r.Kind != "checkpoint") {
		return r, errors.New("状态增量版本、基线或校验无效")
	}
	if r.SensorGzip != nil && (r.Kind != "delta" || len(r.SensorGzip) == 0 || r.Sensors != nil) {
		return r, errors.New("传感器增量封装冲突")
	}
	if r.BatchGzip != nil && !r.validBatchEnvelope() {
		return r, errors.New("观察增量封装冲突")
	}
	if r.Kind == "checkpoint" {
		if len(r.SnapshotSHA) != 64 || r.StateSHA != "" || r.Cursor != "" || len(r.Events)+len(r.Removed)+len(r.Sensors)+len(r.BlockEffects) != 0 || r.EventSequence != 0 || r.PortSweeps != nil {
			return r, errors.New("状态压缩见证格式无效")
		}
	} else if len(r.StateSHA) != 64 || r.SnapshotSHA != "" || r.Cursor == "" || len(r.Cursor) > 4096 {
		return r, errors.New("状态增量字段无效")
	}
	return r, nil
}

func (r stateDeltaRecord) validBatchEnvelope() bool {
	return r.Kind == "delta" && r.Version == 4 && len(r.BatchGzip) > 0 && r.SensorGzip == nil && r.Events == nil && r.Removed == nil && r.Sensors == nil
}

func applyStateDelta(s State, r stateDeltaRecord) (State, error) {
	if r.BatchGzip != nil {
		if !r.validBatchEnvelope() {
			return s, errors.New("观察增量封装冲突")
		}
		body, err := unpackDeltaBody(r.BatchGzip)
		if err != nil {
			return s, err
		}
		var batch observationBatch
		d := json.NewDecoder(bytes.NewReader(body))
		d.DisallowUnknownFields()
		d.UseNumber()
		if err = d.Decode(&batch); err != nil {
			return s, err
		}
		if err = d.Decode(new(any)); err != io.EOF || len(batch.Events)+len(batch.Removed) == 0 {
			return s, errors.New("观察增量内容无效")
		}
		r.Sensors, r.Events, r.Removed = batch.Sensors, batch.Events, batch.Removed
	}
	if r.SensorGzip != nil {
		if r.Sensors != nil || r.Kind != "delta" || r.Version != 3 {
			return s, errors.New("传感器增量封装冲突")
		}
		fields, err := unpackDeltaSensors(r.SensorGzip)
		if err != nil {
			return s, err
		}
		r.Sensors = fields
	}
	removed := make(map[string]bool, len(r.Removed))
	for _, id := range r.Removed {
		if id == "" || removed[id] {
			return s, errors.New("状态增量删除证据无效")
		}
		removed[id] = true
	}
	ids := make(map[string]bool, len(s.Events)+len(r.Events))
	events := make([]Event, 0, len(s.Events)+len(r.Events))
	for _, event := range s.Events {
		if !removed[event.ID] {
			events = append(events, event)
			ids[event.ID] = true
		} else {
			delete(removed, event.ID)
		}
	}
	if len(removed) != 0 {
		return s, errors.New("状态增量删除了不存在的证据")
	}
	for _, event := range r.Events {
		if event.ID == "" || ids[event.ID] {
			return s, errors.New("状态增量事件身份重复")
		}
		ids[event.ID] = true
		events = append(events, event)
	}
	if len(events) > maxHostEvents {
		return s, errors.New("状态增量事件超过容量限制")
	}
	s.Events, s.Cursor, s.EventSequence = events, r.Cursor, r.EventSequence
	if len(r.Sensors) > 0 {
		b, err := json.Marshal(s.Sensors)
		if err != nil {
			return s, err
		}
		var fields map[string]json.RawMessage
		if err = json.Unmarshal(b, &fields); err != nil {
			return s, err
		}
		for key, value := range r.Sensors {
			fields[key] = value
		}
		b, err = json.Marshal(fields)
		if err != nil {
			return s, err
		}
		var sensors SensorState
		decoder := json.NewDecoder(bytes.NewReader(b))
		decoder.UseNumber()
		decoder.DisallowUnknownFields()
		if err = decoder.Decode(&sensors); err != nil {
			return s, err
		}
		s.Sensors = sensors
	}
	if r.BlockEffects != nil {
		s.BlockEffects = r.BlockEffects
	}
	if patch := r.PortSweeps; patch != nil {
		if _, mixed := r.Sensors["port_sweeps"]; mixed || len(patch.Upsert)+len(patch.Delete) == 0 || len(patch.Upsert)+len(patch.Delete) > 2*sweepMaxSources {
			return s, errors.New("端口扫描增量格式无效")
		}
		values := make(map[string]sweepObservation, len(s.Sensors.PortSweeps)+len(patch.Upsert))
		for key, value := range s.Sensors.PortSweeps {
			values[key] = value
		}
		for _, key := range patch.Delete {
			if _, exists := values[key]; key == "" || !exists {
				return s, errors.New("端口扫描增量删除无效")
			}
			if _, mixed := patch.Upsert[key]; mixed {
				return s, errors.New("端口扫描增量重复操作")
			}
			delete(values, key)
		}
		for key, value := range patch.Upsert {
			if key == "" || len(key) > 4096 {
				return s, errors.New("端口扫描增量键无效")
			}
			values[key] = value
		}
		if len(values) > sweepMaxSources {
			return s, errors.New("端口扫描增量超过容量限制")
		}
		s.Sensors.PortSweeps = values
	}
	b, err := stateJSON(s)
	if err != nil {
		return s, err
	}
	if stateJSONSHA(b) != r.StateSHA {
		return s, errors.New("状态增量重放结果校验失败")
	}
	return s, nil
}

// Reads only. A trailing non-newline fragment is uncommitted and replayable
// from the last complete cursor. A corrupt COMPLETE line always stops recovery.
func loadHostStateDelta(path string, raw []byte, s State) (State, *hostStateDelta, error) {
	delta := &hostStateDelta{path: path, base: stateJSONSHA(raw)}
	canonical, err := stateJSON(s)
	if err != nil {
		return s, nil, err
	}
	delta.current = stateJSONSHA(canonical)
	delta.rootInfo, err = os.Stat(path)
	if err != nil && !os.IsNotExist(err) {
		return s, nil, err
	}
	f, err := openStateDeltaFile(stateDeltaPath(path), os.O_RDONLY)
	if os.IsNotExist(err) {
		return s, delta, nil
	}
	if err != nil {
		return s, nil, err
	}
	defer f.Close()
	if len(raw) == 0 {
		return s, nil, errors.New("存在状态增量但缺少主快照；未覆盖证据")
	}
	delta.logInfo, err = f.Stat()
	if err != nil || !delta.logInfo.Mode().IsRegular() {
		return s, nil, errors.New("状态增量文件类型无效")
	}
	b, err := io.ReadAll(io.LimitReader(f, maxStateDeltaBytes+1))
	if err != nil {
		return s, nil, err
	}
	if len(b) > maxStateDeltaBytes {
		return s, nil, errors.New("状态增量文件超过容量限制")
	}
	var records []stateDeltaRecord
	for len(b) > 0 {
		end := bytes.IndexByte(b, '\n')
		if end < 0 {
			delta.tail = int64(len(b))
			break
		}
		if end+1 > maxStateDeltaLine {
			return s, nil, errors.New("状态增量行超过容量限制")
		}
		r, err := decodeStateDelta(b[:end])
		if err != nil {
			return s, nil, fmt.Errorf("状态增量损坏，未丢弃完整证据: %w", err)
		}
		if r.Sequence != delta.sequence+1 || r.Previous != delta.tip || len(records) >= 2*maxStateDeltaRecords {
			return s, nil, errors.New("状态增量链顺序无效")
		}
		if len(records) == 0 {
			delta.base = r.Base
		} else if r.Base != delta.base {
			return s, nil, errors.New("状态增量跨代混合")
		}
		delta.sequence, delta.tip = r.Sequence, r.SHA
		delta.bytes += int64(end + 1)
		records = append(records, r)
		b = b[end+1:]
	}
	if len(records) == 0 {
		return s, delta, nil
	}
	if delta.base != stateJSONSHA(raw) {
		last := records[len(records)-1]
		if last.Kind != "checkpoint" || last.SnapshotSHA != stateJSONSHA(raw) {
			return s, nil, errors.New("状态增量与主快照不匹配；未静默跳过证据")
		}
		delta.stale = true // complete old chain incorporated by this exact snapshot
		return s, delta, nil
	}
	for _, r := range records {
		if r.Kind == "delta" {
			if s, err = applyStateDelta(s, r); err != nil {
				return s, nil, err
			}
			delta.current = r.StateSHA
			delta.replayed++
		}
	}
	return s, delta, nil
}

func makeStateDelta(old, next State) (stateDeltaRecord, deltaFallback, error) {
	r := stateDeltaRecord{Cursor: next.Cursor, EventSequence: next.EventSequence}
	before := make(map[string]Event, len(old.Events))
	after := make(map[string]bool, len(next.Events))
	for _, e := range old.Events {
		before[e.ID] = e
	}
	for _, e := range next.Events {
		after[e.ID] = true
		if prior, found := before[e.ID]; !found {
			r.Events = append(r.Events, e)
		} else if !reflect.DeepEqual(prior, e) {
			return r, deltaEventChanged, nil
		}
	}
	for _, e := range old.Events {
		if !after[e.ID] {
			r.Removed = append(r.Removed, e.ID)
		}
	}
	// Keep the complete original state admission and guard every other field.
	check := next
	check.Cursor, check.EventSequence, check.Events, check.Sensors, check.BlockEffects = old.Cursor, old.EventSequence, old.Events, old.Sensors, old.BlockEffects
	if !reflect.DeepEqual(check, old) {
		// stateCopyLocked normalizes omitted nil maps/slices. Compare their
		// actual JSON representation too; non-omitted null/[] stays distinct.
		left, err := stateJSON(old)
		if err != nil {
			return r, deltaNone, err
		}
		right, err := stateJSON(check)
		if err != nil {
			return r, deltaNone, err
		}
		if !bytes.Equal(left, right) {
			return r, deltaOtherField, nil
		}
	}
	if !reflect.DeepEqual(old.Sensors, next.Sensors) {
		left, err := json.Marshal(old.Sensors)
		if err != nil {
			return r, deltaNone, err
		}
		right, err := json.Marshal(next.Sensors)
		if err != nil {
			return r, deltaNone, err
		}
		var a, b map[string]json.RawMessage
		if err = json.Unmarshal(left, &a); err != nil {
			return r, deltaNone, err
		}
		if err = json.Unmarshal(right, &b); err != nil {
			return r, deltaNone, err
		}
		r.Sensors = map[string]json.RawMessage{}
		for key, value := range b {
			if !bytes.Equal(value, a[key]) {
				r.Sensors[key] = value
			}
		}
		for key := range a {
			if _, exists := b[key]; !exists {
				r.Sensors[key] = json.RawMessage("null")
			}
		}
		if _, changed := r.Sensors["port_sweeps"]; changed {
			patch := &portSweepDelta{Upsert: map[string]sweepObservation{}}
			for key, value := range next.Sensors.PortSweeps {
				if prior, found := old.Sensors.PortSweeps[key]; !found || !reflect.DeepEqual(prior, value) {
					patch.Upsert[key] = value
				}
			}
			for key := range old.Sensors.PortSweeps {
				if _, found := next.Sensors.PortSweeps[key]; !found {
					patch.Delete = append(patch.Delete, key)
				}
			}
			sort.Strings(patch.Delete)
			delete(r.Sensors, "port_sweeps")
			if len(patch.Upsert)+len(patch.Delete) > 0 {
				r.PortSweeps = patch
			}
		}
	}
	if !reflect.DeepEqual(old.BlockEffects, next.BlockEffects) {
		// Small sampled counters are copied with the evidence, never omitted.
		// Nil clearing or a large patch falls back to the full atomic save.
		if next.BlockEffects == nil {
			return r, deltaClearedEffects, nil
		}
		r.BlockEffects = next.BlockEffects
	}
	b, err := stateJSON(next)
	if err != nil {
		return r, deltaNone, err
	}
	r.StateSHA = stateJSONSHA(b)
	_, err = applyStateDelta(old, r) // exact encoded state hash includes all fields
	if err != nil {
		return r, deltaReplayMismatch, nil
	}
	return r, deltaNone, nil
}

func (d *hostStateDelta) append(r stateDeltaRecord, metrics *storage.WriteMetrics) error {
	r.Version, r.Base, r.Sequence, r.Previous = stateDeltaVersion(r), d.base, d.sequence+1, d.tip
	b, err := sealStateDelta(r)
	if err != nil {
		return err
	}
	var sealed stateDeltaRecord
	if err = json.Unmarshal(b, &sealed); err != nil {
		return err
	}
	return d.appendEncoded(b, r.Sequence, sealed.SHA, metrics)
}

// Shared bounded-file I/O only. Each caller owns its typed log framing,
// checksum/replay protocol and capacity admission before calling this method.
func (d *hostStateDelta) appendEncoded(b []byte, sequence uint64, tip string, metrics *storage.WriteMetrics) error {
	release, err := storage.Reserve(filepath.Dir(d.path), int64(len(b)))
	if err != nil {
		return err
	}
	defer release()
	path := stateDeltaPath(d.path)
	before, statErr := os.Lstat(path)
	if statErr != nil && !os.IsNotExist(statErr) {
		return statErr
	}
	if os.IsNotExist(statErr) && d.logInfo != nil {
		return errors.New("状态增量文件丢失")
	}
	if statErr == nil && (!before.Mode().IsRegular() || d.logInfo == nil || !os.SameFile(before, d.logInfo) || before.Size() != d.bytes+d.tail) {
		return errors.New("状态增量目标被替换或改变")
	}
	if d.tail > 0 {
		// Windows append handles do not grant truncation rights. Repair only
		// the verified uncommitted tail using a separate regular read/write FD.
		tailFile, err := openStateDeltaFile(path, os.O_RDWR)
		if err != nil {
			return err
		}
		info, err := tailFile.Stat()
		if err == nil && (!os.SameFile(info, before) || info.Size() != d.bytes+d.tail) {
			err = errors.New("状态增量尾部目标已改变")
		}
		if err == nil {
			err = tailFile.Truncate(d.bytes)
		}
		if err == nil {
			err = tailFile.Sync()
		}
		if err == nil {
			before, err = tailFile.Stat()
		}
		closeErr := tailFile.Close()
		if err == nil {
			err = closeErr
		}
		if err != nil {
			return err
		}
		d.tail, d.logInfo = 0, before
	}
	var f stateDeltaFile
	if d.open != nil {
		f, err = d.open(path)
	} else {
		f, err = openStateDeltaFile(path, os.O_CREATE|os.O_RDWR|os.O_APPEND)
	}
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || statErr == nil && !os.SameFile(info, before) {
		return errors.New("状态增量打开目标无效")
	}
	if info.Size() != d.bytes+d.tail {
		return errors.New("状态增量长度发生变化")
	}
	n, err := f.Write(b)
	if err == nil && n != len(b) {
		err = io.ErrShortWrite
	}
	if err == nil {
		err = f.Sync()
	}
	if err == nil && os.IsNotExist(statErr) {
		err = syncStateDeltaDirectory(filepath.Dir(path))
	}
	if err != nil {
		return err
	}
	d.logInfo, err = f.Stat()
	if err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	d.sequence, d.tip = sequence, tip
	d.bytes += int64(len(b))
	if metrics != nil {
		metrics.Writes.Add(1)
		metrics.Bytes.Add(uint64(len(b)))
	}
	return nil
}

func (d *hostStateDelta) prepareReplace(hash string, metrics *storage.WriteMetrics) error {
	if d.sequence == 0 {
		info, err := os.Lstat(stateDeltaPath(d.path))
		if os.IsNotExist(err) && d.logInfo == nil {
			return nil
		}
		if err != nil {
			return err
		}
		if d.logInfo == nil || !info.Mode().IsRegular() || !os.SameFile(info, d.logInfo) || info.Size() != d.bytes+d.tail {
			return errors.New("状态替换遇到未核验的增量文件")
		}
		return nil
	}
	return d.append(stateDeltaRecord{Kind: "checkpoint", SnapshotSHA: hash}, metrics)
}

func (d *hostStateDelta) finishReplace(hash string) error {
	path := stateDeltaPath(d.path)
	if info, err := os.Lstat(path); err == nil {
		if d.logInfo == nil || !info.Mode().IsRegular() || !os.SameFile(info, d.logInfo) || info.Size() != d.bytes+d.tail {
			return errors.New("状态增量清理目标已改变")
		}
	} else if !os.IsNotExist(err) || d.logInfo != nil {
		return errors.New("状态增量清理目标不可核验")
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	if d.logInfo != nil {
		if err := syncStateDeltaDirectory(filepath.Dir(path)); err != nil {
			return err
		}
	}
	info, err := os.Stat(d.path)
	if err != nil {
		return err
	}
	d.base, d.current, d.tip = hash, hash, ""
	d.sequence, d.bytes, d.tail, d.stale = 0, 0, 0, false
	d.rootInfo, d.logInfo = info, nil
	return nil
}

func (a *Agent) tryJournalDelta(old, next State) (bool, error) {
	a.stateDeltaMu.Lock()
	defer a.stateDeltaMu.Unlock()
	d := a.stateDelta
	fallback := func(reason deltaFallback) (bool, error) {
		a.persistence.deltaFallback[reason].Add(1)
		return false, nil
	}
	switch {
	case d == nil:
		return fallback(deltaMissing)
	case d.path != a.path:
		return fallback(deltaDifferentPath)
	case d.rootInfo == nil:
		return fallback(deltaNoBase)
	case d.stale:
		return fallback(deltaStale)
	case d.tail != 0:
		return fallback(deltaTail)
	case d.sequence >= maxStateDeltaRecords:
		return fallback(deltaRecordLimit)
	case d.bytes+2*maxStateDeltaLine > maxStateDeltaBytes:
		return fallback(deltaFileBudget)
	}
	info, err := os.Stat(a.path)
	if err != nil || !os.SameFile(info, d.rootInfo) || info.Size() != d.rootInfo.Size() || info.ModTime() != d.rootInfo.ModTime() {
		return true, errors.New("主状态快照被替换或改变，未追加跨代增量")
	}
	b, err := stateJSON(old)
	if err != nil {
		return true, err
	}
	if stateJSONSHA(b) != d.current {
		return fallback(deltaOldStateHash)
	} // unpersisted administrative/root changes require a full save
	r, reason, err := makeStateDelta(old, next)
	if err != nil {
		return true, err
	}
	if reason != deltaNone {
		return fallback(reason)
	}
	r.Kind, r.Version, r.Base, r.Sequence, r.Previous = "delta", stateDeltaVersion(r), d.base, d.sequence+1, d.tip
	committedEvents := len(r.Events)
	if _, err = sealStateDelta(r); errors.Is(err, errStateDeltaLineLimit) {
		packed, packErr := packDeltaSensors(r)
		if packErr == nil {
			_, packErr = sealStateDelta(packed)
		}
		if errors.Is(packErr, errStateDeltaLineLimit) {
			a.persistence.deltaLargeField[largeDeltaField(r.Sensors)].Add(1)
			return fallback(deltaLineLimit)
		}
		if packErr != nil {
			return fallback(deltaEncodeRejected)
		}
		if _, packErr = applyStateDelta(old, packed); packErr != nil {
			return fallback(deltaReplayMismatch)
		}
		r = packed
	} else if err != nil {
		return fallback(deltaEncodeRejected)
	}
	// Only this directory is managed by the system installer/updater. Standalone
	// instances and isolated test stores do not share its installation lock.
	if r.Version >= 2 && filepath.Clean(filepath.Dir(a.path)) == "/var/lib/donghuang-host" {
		release, ok := holdDeltaUpgradeGuard("/run/donghuang-update.lock")
		if !ok {
			return fallback(deltaUpgradeActive)
		}
		defer release()
	}
	if err = d.append(r, &a.persistence.deltaFiles); err != nil {
		return true, err
	}
	d.current = r.StateSHA
	if r.SensorGzip != nil || r.BatchGzip != nil {
		a.persistence.deltaSensorPacked.Add(1)
	}
	a.persistence.deltaRecords.Store(d.sequence)
	a.persistence.deltaEvents.Add(uint64(committedEvents))
	return true, nil
}

// Like commitEvidenceFor, publish only AFTER the synchronous durable boundary.
// lastCursorPersist deliberately stays at the last FULL checkpoint: a stream
// of small durable appends must not postpone compaction forever.
func (a *Agent) commitJournalDelta(state State, now time.Time) (bool, error) {
	numberEvents(&state)
	a.mu.Lock()
	old := a.state
	a.mu.Unlock()
	used, err := a.tryJournalDelta(old, state)
	if !used {
		return false, nil
	}
	if err != nil {
		a.persistence.deltaFiles.Failures.Add(1)
		a.mu.Lock()
		a.status.StorageOK = false
		a.pendingCursor, a.pendingState = "", nil
		a.touchReadModelLocked()
		a.mu.Unlock()
		return true, fmt.Errorf("证据增量保存失败，停止推进游标和处置: %w", err)
	}
	attention := buildAttentionProjection(state, now)
	a.mu.Lock()
	if webSemanticChanged(a.state.Sensors, state.Sensors) {
		a.assetRevision++
		a.touchReadModelLocked()
	}
	a.publishStateLocked(state, attention)
	a.pendingCursor, a.pendingState = "", nil
	a.urgentEvidence = false
	a.mu.Unlock()
	return true, nil
}

// These tools use the same replay/compaction code as the Agent, without loading
// model configuration, starting collectors, or executing security actions.
func ExportHostStateJSON(path string) ([]byte, error) {
	s, _, err := readHostStateForExport(path)
	if err != nil {
		return nil, err
	}
	return stateJSON(s)
}

func readHostStateForExport(path string) (State, *hostStateDelta, error) {
	raw, err := storage.ReadStateJSON(path, maxHostStateBytes)
	if err != nil {
		return State{}, nil, err
	}
	var s State
	if err = json.Unmarshal(raw, &s); err != nil {
		return s, nil, err
	}
	if s.Version != 1 {
		return s, nil, errors.New("主机状态版本无效")
	}
	return loadHostStateDelta(path, raw, s)
}

func CompactHostStateToPlain(path string) error {
	s, d, err := readHostStateForExport(path)
	if err != nil {
		return err
	}
	ops := defaultStatePersistOps()
	ops.gzip = false
	ops.createTemp = func(dir, pattern string) (statePersistFile, error) {
		f, err := os.CreateTemp(dir, pattern)
		if err != nil {
			return nil, err
		}
		if err = preserveStateFileMetadata(f, d.rootInfo); err != nil {
			f.Close()
			os.Remove(f.Name())
			return nil, err
		}
		return f, nil
	}
	ops.prepareReplace = func(hash string) error { return d.prepareReplace(hash, nil) }
	ops.finishReplace = d.finishReplace
	return persistHostStateFor(saveOther, path, s, &persistenceMetrics{}, ops)
}

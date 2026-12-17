package hostagent

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"

	"donghuang/internal/storage"
)

// The base checksum binds progress to an exact full snapshot. A full snapshot
// names its predecessor so a crash after rename but before sidecar cleanup can
// recognize the superseded cursor without dropping any observation bindings.
type autonomyCursorRecord struct {
	Version int    `json:"version"`
	Base    string `json:"base_sha256"`
	Cursor  string `json:"cursor"`
	SHA     string `json:"sha256"`
}

func autonomyCursorPath(path string) string {
	return filepath.Join(filepath.Dir(path), "autonomy-watch-cursor.json")
}

func autonomySemanticSHA(s autonomyStore) [32]byte {
	s.UnknownWatchCursor = ""
	b, _ := json.Marshal(s) // same typed value was successfully marshaled by caller
	return sha256.Sum256(b)
}

func encodeAutonomyCursor(r autonomyCursorRecord) ([]byte, error) {
	r.SHA = ""
	b, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	r.SHA = stateJSONSHA(b)
	return json.Marshal(r)
}

func readAutonomyCursor(path, base, predecessor string) (string, bool, error) {
	f, err := openStateDeltaFile(autonomyCursorPath(path), os.O_RDONLY)
	if os.IsNotExist(err) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > 4096 {
		return "", false, errors.New("自主观察游标文件无效或超出限制")
	}
	raw, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil || len(raw) > 4096 {
		return "", false, errors.New("自主观察游标读取失败或超出限制")
	}
	var r autonomyCursorRecord
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err = d.Decode(&r); err != nil {
		return "", false, err
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return "", false, errors.New("自主观察游标不是单个 JSON")
	}
	encoded, err := encodeAutonomyCursor(r)
	var checked autonomyCursorRecord
	if err != nil || json.Unmarshal(encoded, &checked) != nil {
		return "", false, errors.New("自主观察游标校验失败")
	}
	decoded, decodeErr := hex.DecodeString(r.Base)
	if r.Version != 1 || decodeErr != nil || len(decoded) != 32 || r.SHA != checked.SHA || (r.Cursor != "" && !repairID(r.Cursor)) {
		return "", false, errors.New("自主观察游标版本、绑定或校验无效")
	}
	if r.Base == base {
		return r.Cursor, true, nil
	}
	if predecessor != "" && r.Base == predecessor {
		// The new snapshot includes the cursor and ALL associated store changes.
		// Only this explicitly named predecessor is safely superseded.
		return "", false, nil
	}
	return "", false, errors.New("自主观察游标与快照代次不匹配")
}

func readMergedAutonomy(path string) (autonomyStore, []byte, error) {
	s, raw, _, err := readAutonomyDurable(path)
	return s, raw, err
}

func readAutonomyDurable(path string) (autonomyStore, []byte, *autonomyDeltaLog, error) {
	var s autonomyStore
	raw, err := storage.ReadStateJSON(path, 4<<20)
	if err != nil {
		return s, raw, nil, err
	}
	if err = json.Unmarshal(raw, &s); err != nil {
		return s, raw, nil, err
	}
	d, err := loadAutonomyDelta(path, raw, s)
	if err != nil {
		return s, raw, nil, err
	}
	if err = json.Unmarshal(d.logical, &s); err != nil {
		return s, raw, nil, err
	}
	cursor, apply, err := readAutonomyCursor(path, d.current, s.CursorPredecessorSHA)
	if err == nil && apply {
		s.UnknownWatchCursor = cursor
	}
	return s, raw, d, err
}

func (a *Agent) autonomyCursorBase() string {
	if a.autonomyDelta != nil {
		return a.autonomyDelta.current
	}
	return a.autonomyBaseSHA
}

func (a *Agent) persistAutonomyCursorLocked() error {
	path := a.autonomyFile("state")
	info, err := os.Lstat(path)
	if err != nil || a.autonomyBaseInfo == nil || !info.Mode().IsRegular() || !os.SameFile(info, a.autonomyBaseInfo) || info.Size() != a.autonomyBaseInfo.Size() || info.ModTime() != a.autonomyBaseInfo.ModTime() {
		return errors.New("自主快照被替换，未保存跨代观察游标")
	}
	if _, _, err = readAutonomyCursor(path, a.autonomyCursorBase(), a.autonomy.CursorPredecessorSHA); err != nil {
		return err
	}
	b, err := encodeAutonomyCursor(autonomyCursorRecord{Version: 1, Base: a.autonomyCursorBase(), Cursor: a.autonomy.UnknownWatchCursor})
	if err != nil {
		return err
	}
	return a.writeConfigBytes(autonomyCursorPath(path), b)
}

func (a *Agent) prepareAutonomyFullSaveLocked() error {
	path := a.autonomyFile("state")
	_, apply, err := readAutonomyCursor(path, a.autonomyCursorBase(), a.autonomy.CursorPredecessorSHA)
	if err != nil || apply {
		return err
	}
	// Remove an already incorporated predecessor before creating another
	// generation, so the binding chain never has to skip an unbounded history.
	if err = os.Remove(autonomyCursorPath(path)); os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	return syncStateDeltaDirectory(filepath.Dir(path))
}

func (a *Agent) finishAutonomyFullSaveLocked(raw []byte) error {
	path := a.autonomyFile("state")
	a.autonomyBaseSHA = stateJSONSHA(raw)
	var err error
	a.autonomyBaseInfo, err = os.Stat(path)
	if err != nil {
		return err
	}
	if a.autonomyDelta == nil {
		a.autonomyDelta, err = loadAutonomyDelta(path, raw, a.autonomy)
		if err != nil {
			return err
		}
	}
	if _, _, err = readAutonomyCursor(path, a.autonomyBaseSHA, a.autonomy.CursorPredecessorSHA); err != nil {
		return err
	}
	if err = os.Remove(autonomyCursorPath(path)); os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	return syncStateDeltaDirectory(filepath.Dir(path))
}

func (a *Agent) cleanMergedAutonomyCursorLocked() error {
	path := a.autonomyFile("state")
	_, apply, err := readAutonomyCursor(path, a.autonomyCursorBase(), a.autonomy.CursorPredecessorSHA)
	if err != nil {
		return err
	}
	if apply {
		return errors.New("自主增量尚未合入观察游标")
	}
	if err = os.Remove(autonomyCursorPath(path)); os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	return syncStateDeltaDirectory(filepath.Dir(path))
}

// Export runs only after the updater quiesces the service. The predecessor
// witness lets the current reader restart even if conversion stops after the
// plain snapshot rename but before the old sidecar is durably removed.
func ExportAutonomyStateJSON(path string) ([]byte, error) {
	s, _, d, err := readAutonomyDurable(path)
	if err != nil {
		return nil, err
	}
	_, apply, err := readAutonomyCursor(path, d.current, s.CursorPredecessorSHA)
	if err != nil {
		return nil, err
	}
	if apply {
		s.CursorPredecessorSHA = d.current
	}
	b, err := json.Marshal(s)
	if err == nil && len(b) > 4<<20 {
		err = errors.New("自主记录超过存储预算")
	}
	return b, err
}

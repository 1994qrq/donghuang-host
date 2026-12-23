package hostagent

import (
	"bytes"
	"donghuang/internal/storage"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
)

// Independent v39 persist oracle. Only filesystem calls and the Linux branch
// are mechanically redirected through per-test ops; encoding, limit, write,
// error precedence, publication and counters retain the original implementation.
// It never invokes the candidate writer, finish, cleanup or persist helpers.
func persistStateV39Oracle(path string, s State, metrics *persistenceMetrics, ops statePersistOps) error {
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	if len(b) > 32<<20 {
		return errors.New("主机状态超出容量限制")
	}
	f, err := ops.createTemp(filepath.Dir(path), ".host-state-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer ops.remove(tmp)
	if _, err = f.Write(b); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err = ops.rename(tmp, path); err != nil {
		return err
	}
	metrics.writes.Add(1)
	metrics.bytes.Add(uint64(len(b)))
	if ops.openDir != nil {
		dir, err := ops.openDir(filepath.Dir(path))
		if err != nil {
			return err
		}
		defer dir.Close()
		return dir.Sync()
	}
	return nil
}

func statePersistFixture() State {
	at := time.Date(2026, 11, 17, 1, 2, 3, 456789123, time.FixedZone("fixture", 8*60*60))
	lost := uint64(0)
	return State{
		Version: 1, Cursor: "cursor<>&\"\\\n东皇钟\u2028\u2029",
		Events:           []Event{{ID: "event", Time: at, Kind: "fixture", Summary: "<script>&", Detail: string([]byte{'x', 0xff})}},
		Alerts:           []Alert{{ID: "alert", Time: at, Evidence: []string{"event", ""}, Summary: "说明"}},
		BehaviorFiles:    map[string]string{"z": "last", "a": "<>&", "无效": string([]byte{0xff})},
		BehaviorBaseline: true, ConfigRevision: ^uint64(0), ConfigDigest: "digest", EventSequence: 23,
		Blocks:       map[string]time.Time{"192.0.2.1": at, "192.0.2.2": {}},
		ManualBlocks: map[string]time.Time{}, Reviews: map[string]AlertReview{},
		Sensors: SensorState{
			Initialized: true, LearningUntil: at, AuditLoss: 3, Incomplete: 2,
			Tools:           map[string]ToolEvidence{"tool": {BootID: "boot", Updated: at, Process: ProcessEvidence{PID: 19, Executable: "/fixture/程序"}}},
			AuditHealth:     AuditHealth{State: "ready", Lost: &lost, Updated: at, UIDs: []int{}, WebRoots: []string{"/fixture/web"}},
			PendingBehavior: []Event{}, Overrides: map[string]time.Time{"fixture.service": at},
		},
	}
}

func statePersistNoTemps(t *testing.T, dir string) {
	t.Helper()
	matches, err := filepath.Glob(filepath.Join(dir, ".host-state-*"))
	if err != nil || len(matches) != 0 {
		t.Fatalf("temporary state files remain: %v (%v)", matches, err)
	}
}

func TestStatePersistMatchesIndependentV39Bytes(t *testing.T) {
	cases := map[string]State{
		"zero": {}, "nil": {Version: 1},
		"empty": {Version: 1, Events: []Event{}, Alerts: []Alert{}, BehaviorFiles: map[string]string{}},
		"rich":  statePersistFixture(),
	}
	for name, state := range cases {
		t.Run(name, func(t *testing.T) {
			oldDir, newDir := t.TempDir(), t.TempDir()
			oldPath, newPath := filepath.Join(oldDir, "host-state.json"), filepath.Join(newDir, "host-state.json")
			before, err := json.Marshal(state)
			if err != nil {
				t.Fatal(err)
			}
			var oldMetrics persistenceMetrics
			if err := persistStateV39Oracle(oldPath, state, &oldMetrics, defaultStatePersistOps()); err != nil {
				t.Fatal(err)
			}
			agent := &Agent{path: newPath}
			if err := agent.persist(state); err != nil {
				t.Fatal(err)
			}
			oldBytes, err := os.ReadFile(oldPath)
			if err != nil {
				t.Fatal(err)
			}
			newBytes, err := storage.ReadStateJSON(newPath, maxHostStateBytes)
			if err != nil || !bytes.Equal(oldBytes, newBytes) || !bytes.Equal(before, newBytes) {
				t.Fatalf("complete raw state bytes changed: %v", err)
			}
			var oldState, newState State
			if json.Unmarshal(oldBytes, &oldState) != nil || json.Unmarshal(newBytes, &newState) != nil || !reflect.DeepEqual(oldState, newState) {
				t.Fatal("normalized JSON values/nil-empty shapes changed")
			}
			after, err := json.Marshal(state)
			if err != nil || !bytes.Equal(before, after) {
				t.Fatal("persist mutated its input")
			}
			if agent.persistence.writes.Load() != oldMetrics.writes.Load() || agent.persistence.bytes.Load() != oldMetrics.bytes.Load() || agent.persistence.bytes.Load() != uint64(len(before)) {
				t.Fatal("persistence metric meaning changed")
			}
			if runtime.GOOS != "windows" {
				info, err := os.Stat(newPath)
				if err != nil || info.Mode().Perm() != 0600 {
					t.Fatal("temporary file permissions changed", err)
				}
			}
			statePersistNoTemps(t, oldDir)
			statePersistNoTemps(t, newDir)
		})
	}
}

type stateEncoderRecorder struct {
	calls int
	data  []byte
}

func (w *stateEncoderRecorder) Write(p []byte) (int, error) {
	w.calls++
	w.data = append(w.data, p...)
	return len(p), nil
}

// Run with the release toolchain/GOEXPERIMENT flags. A changed Encoder write
// contract must be found during build validation, not after deployment.
func TestStatePersistActualEncoderSingleWriteContract(t *testing.T) {
	values := []any{
		State{}, statePersistFixture(),
		map[string]any{"duration": 7*time.Second + time.Nanosecond, "nil": nil, "empty": []string{}, "html": "<>&\u2028\u2029", "bytes": []byte{0, 1, 255}},
		strings.Repeat("<>&东皇钟", 4096),
	}
	for i, value := range values {
		want, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		var writer stateEncoderRecorder
		if err := json.NewEncoder(&writer).Encode(value); err != nil {
			t.Fatal(err)
		}
		if writer.calls != 1 || len(writer.data) != len(want)+1 || writer.data[len(writer.data)-1] != '\n' || !bytes.Equal(writer.data[:len(want)], want) {
			t.Fatalf("case %d: release Encoder does not meet the byte-exact single-Write contract", i)
		}
	}
}

func statePersistSized(t *testing.T, size int) State {
	t.Helper()
	state := State{Version: 1}
	base, err := json.Marshal(state)
	if err != nil || size < len(base) {
		t.Fatal("invalid boundary fixture", err)
	}
	state.Cursor = strings.Repeat("x", size-len(base))
	return state
}

func TestStatePersistThirtyTwoMiBBoundary(t *testing.T) {
	if maxHostStateBytes != 32<<20 {
		t.Fatal("v39 persistence capacity was changed")
	}
	for _, size := range []int{(32 << 20) - 1, 32 << 20, (32 << 20) + 1} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			state := statePersistSized(t, size)
			oldDir, newDir := t.TempDir(), t.TempDir()
			oldPath, newPath := filepath.Join(oldDir, "host-state.json"), filepath.Join(newDir, "host-state.json")
			var oldMetrics, newMetrics persistenceMetrics
			oldErr := persistStateV39Oracle(oldPath, state, &oldMetrics, defaultStatePersistOps())
			newErr := persistHostState(newPath, state, &newMetrics, defaultStatePersistOps())
			if (oldErr == nil) != (newErr == nil) || oldErr != nil && oldErr.Error() != newErr.Error() {
				t.Fatalf("capacity error changed: old=%v new=%v", oldErr, newErr)
			}
			if size <= 32<<20 {
				oldBytes, e1 := os.ReadFile(oldPath)
				newBytes, e2 := storage.ReadStateJSON(newPath, maxHostStateBytes)
				if oldErr != nil || e1 != nil || e2 != nil || len(newBytes) != size || !bytes.Equal(oldBytes, newBytes) || newMetrics.bytes.Load() != uint64(size) || newMetrics.writes.Load() != 1 {
					t.Fatal("accepted boundary changed", oldErr, e1, e2)
				}
			} else {
				_, statErr := os.Stat(newPath)
				if newErr == nil || newErr.Error() != "主机状态超出容量限制" || !os.IsNotExist(statErr) || newMetrics.writes.Load() != 0 {
					t.Fatal("oversized state was published", newErr, statErr)
				}
			}
			statePersistNoTemps(t, oldDir)
			statePersistNoTemps(t, newDir)
		})
	}
}

type statePersistFaults struct {
	t                 *testing.T
	fail              map[string]error
	short             bool
	events            []string
	closeCalls        int
	metrics           *persistenceMetrics
	writesAtDirectory uint64
	bytesAtDirectory  uint64
}

func (fs *statePersistFaults) ops() statePersistOps {
	return statePersistOps{
		createTemp: func(dir, pattern string) (statePersistFile, error) {
			fs.events = append(fs.events, "create")
			if pattern != ".host-state-*" {
				fs.t.Fatal("temporary file prefix changed")
			}
			if err := fs.fail["create"]; err != nil {
				return nil, err
			}
			file, err := os.CreateTemp(dir, pattern)
			if err != nil {
				return nil, err
			}
			return &statePersistFaultFile{File: file, owner: fs}, nil
		},
		rename: func(from, to string) error {
			fs.events = append(fs.events, "rename")
			if err := fs.fail["rename"]; err != nil {
				return err
			}
			return os.Rename(from, to)
		},
		remove: func(path string) error {
			fs.events = append(fs.events, "remove")
			return os.Remove(path)
		},
		openDir: func(string) (statePersistDirectory, error) {
			fs.events = append(fs.events, "open_dir")
			if fs.metrics != nil {
				fs.writesAtDirectory = fs.metrics.writes.Load()
				fs.bytesAtDirectory = fs.metrics.bytes.Load()
			}
			if err := fs.fail["open_dir"]; err != nil {
				return nil, err
			}
			return &statePersistFaultDir{owner: fs}, nil
		},
	}
}

type statePersistFaultFile struct {
	*os.File
	owner *statePersistFaults
}

func (f *statePersistFaultFile) Write(p []byte) (int, error) {
	f.owner.events = append(f.owner.events, "write")
	if err := f.owner.fail["write"]; err != nil {
		n, _ := f.File.Write(p[:min(2, len(p))])
		return n, err
	}
	if f.owner.short {
		return f.File.Write(p[:len(p)/2])
	}
	return f.File.Write(p)
}

func (f *statePersistFaultFile) Sync() error {
	f.owner.events = append(f.owner.events, "sync")
	if err := f.owner.fail["sync"]; err != nil {
		return err
	}
	return f.File.Sync()
}

func (f *statePersistFaultFile) Close() error {
	f.owner.events = append(f.owner.events, "close")
	f.owner.closeCalls++
	err := f.File.Close()
	if injected := f.owner.fail["close"]; injected != nil {
		return injected
	}
	return err
}

type statePersistFaultDir struct{ owner *statePersistFaults }

func (d *statePersistFaultDir) Sync() error {
	d.owner.events = append(d.owner.events, "dir_sync")
	return d.owner.fail["dir_sync"]
}

func (d *statePersistFaultDir) Close() error {
	d.owner.events = append(d.owner.events, "dir_close")
	return d.owner.fail["dir_close"]
}

func TestStatePersistFailureOrderMatchesV39(t *testing.T) {
	state := statePersistFixture()
	encoded, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	for _, stages := range [][]string{nil, {"create"}, {"write"}, {"sync"}, {"close"}, {"rename"}, {"open_dir"}, {"dir_sync"}, {"dir_close"}, {"write", "close"}, {"sync", "close"}} {
		name := strings.Join(stages, "+")
		if name == "" {
			name = "success"
		}
		t.Run(name, func(t *testing.T) {
			faults := map[string]error{}
			for _, stage := range stages {
				faults[stage] = errors.New("injected " + stage)
			}
			var events []string
			var oracleErr error
			for _, old := range []bool{true, false} {
				dir := t.TempDir()
				path := filepath.Join(dir, "host-state.json")
				previous := []byte("previous state remains untouched")
				if err := os.WriteFile(path, previous, 0600); err != nil {
					t.Fatal(err)
				}
				var metrics persistenceMetrics
				fs := &statePersistFaults{t: t, fail: faults, metrics: &metrics}
				var saveErr error
				if old {
					saveErr = persistStateV39Oracle(path, state, &metrics, fs.ops())
					oracleErr, events = saveErr, fs.events
				} else {
					saveErr = persistHostState(path, state, &metrics, fs.ops())
					if saveErr != oracleErr || !reflect.DeepEqual(events, fs.events) {
						t.Fatalf("error/operation order changed: old=%v %v new=%v %v", oracleErr, events, saveErr, fs.events)
					}
				}
				committed := name == "success" || name == "open_dir" || name == "dir_sync" || name == "dir_close"
				want := previous
				if committed {
					want = encoded
					if metrics.writes.Load() != 1 || metrics.bytes.Load() != uint64(len(encoded)) || fs.writesAtDirectory != 1 || fs.bytesAtDirectory != uint64(len(encoded)) {
						t.Fatal("replacement/metric/directory-sync ordering changed")
					}
				} else if metrics.writes.Load() != 0 || metrics.bytes.Load() != 0 {
					t.Fatal("failed replacement advanced metrics")
				}
				got, err := os.ReadFile(path)
				if err != nil || !bytes.Equal(got, want) {
					t.Fatal("wrong target after persistence failure", err)
				}
				if name != "create" && fs.closeCalls != 1 {
					t.Fatal("file was not closed exactly once", fs.closeCalls)
				}
				statePersistNoTemps(t, dir)
			}
		})
	}
}

func TestStatePersistEncodingAndCapacityPrecedeFilesystem(t *testing.T) {
	badTime := State{Blocks: map[string]time.Time{"bad": time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)}}
	oversize := statePersistSized(t, (32<<20)+1)
	both := oversize
	both.Blocks = badTime.Blocks
	for name, state := range map[string]State{"encoding": badTime, "capacity": oversize, "encoding_before_capacity": both} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "missing-directory", "host-state.json")
			var oldMetrics, newMetrics persistenceMetrics
			oldFS := &statePersistFaults{t: t, fail: map[string]error{"create": os.ErrPermission}}
			newFS := &statePersistFaults{t: t, fail: map[string]error{"create": os.ErrPermission}}
			oldErr := persistStateV39Oracle(path, state, &oldMetrics, oldFS.ops())
			newErr := persistHostState(path, state, &newMetrics, newFS.ops())
			if oldErr == nil || newErr == nil || oldErr.Error() != newErr.Error() || len(oldFS.events) != 0 || len(newFS.events) != 0 {
				t.Fatalf("JSON/capacity error lost priority: old=%v %v new=%v %v", oldErr, oldFS.events, newErr, newFS.events)
			}
			if name != "capacity" && !strings.Contains(newErr.Error(), "Time.MarshalJSON") {
				t.Fatal("invalid time did not take precedence", newErr)
			}
		})
	}
}

func TestStatePersistWriterContractFailuresNeverPublish(t *testing.T) {
	cases := []string{"nil", "empty", "only_newline", "missing_newline", "zero_writes", "multiple_writes", "encode_error_after_write", "positive_short_write", "sticky_write_error"}
	for _, name := range cases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "host-state.json")
			previous := []byte("previous")
			if err := os.WriteFile(path, previous, 0600); err != nil {
				t.Fatal(err)
			}
			var metrics persistenceMetrics
			injected := errors.New("injected failure")
			fs := &statePersistFaults{t: t, fail: map[string]error{}, short: name == "positive_short_write"}
			var gotErr error
			func() {
				writer := statePersistWriter{path: path, ops: fs.ops()}
				defer writer.cleanup()
				var encodeErr error
				switch name {
				case "nil":
					_, encodeErr = writer.Write(nil)
				case "empty":
					_, encodeErr = writer.Write([]byte{})
				case "only_newline":
					_, encodeErr = writer.Write([]byte("\n"))
				case "missing_newline":
					_, encodeErr = writer.Write([]byte("{}"))
				case "multiple_writes":
					if n, err := writer.Write([]byte("{}\n")); n != 3 || err != nil {
						t.Fatal("terminator was not counted as consumed", n, err)
					}
					_, _ = writer.Write([]byte("{}\n")) // Even a swallowed error must block finish.
				case "encode_error_after_write":
					if _, err := writer.Write([]byte("{}\n")); err != nil {
						t.Fatal(err)
					}
					encodeErr = injected
				case "positive_short_write":
					_, encodeErr = writer.Write([]byte("{}\n"))
				case "sticky_write_error":
					fs.fail["write"] = injected
					_, _ = writer.Write([]byte("{}\n"))
					_, _ = writer.Write([]byte("{}\n"))
				}
				gotErr = writer.finish(encodeErr, &metrics)
			}()
			if gotErr == nil || metrics.writes.Load() != 0 || metrics.bytes.Load() != 0 {
				t.Fatal("invalid encoder completion was accepted", gotErr)
			}
			if name == "positive_short_write" && !errors.Is(gotErr, io.ErrShortWrite) || (name == "encode_error_after_write" || name == "sticky_write_error") && gotErr != injected {
				t.Fatal("primary error was lost", gotErr)
			}
			got, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(got, previous) {
				t.Fatal("invalid encoder published target", err)
			}
			for _, event := range fs.events {
				if event == "sync" || event == "rename" || event == "open_dir" {
					t.Fatal("invalid encoding reached publication", fs.events)
				}
			}
			if len(fs.events) > 0 && fs.closeCalls != 1 {
				t.Fatal("temporary file not closed exactly once", fs.events)
			}
			statePersistNoTemps(t, dir)
		})
	}
}

func TestStatePersistWriterDoesNotRetainEncoderBytes(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "host-state.json")
	var metrics persistenceMetrics
	writer := statePersistWriter{path: path, ops: defaultStatePersistOps()}
	defer writer.cleanup()
	encoded := []byte("{\"version\":1}\n")
	want := append([]byte(nil), encoded[:len(encoded)-1]...)
	if n, err := writer.Write(encoded); n != len(encoded) || err != nil {
		t.Fatal(n, err)
	}
	for i := range encoded {
		encoded[i] = 'x'
	}
	if err := writer.finish(nil, &metrics); err != nil {
		t.Fatal(err)
	}
	got, err := storage.ReadStateJSON(path, maxHostStateBytes)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatal("writer retained the recycled encoding buffer", err)
	}
}

func TestStatePersistDefaultDirectorySync(t *testing.T) {
	ops := defaultStatePersistOps()
	if runtime.GOOS != "linux" {
		if ops.openDir != nil {
			t.Fatal("non-Linux persistence unexpectedly enables directory sync")
		}
		return
	}
	if ops.openDir == nil {
		t.Fatal("Linux persistence omitted directory sync")
	}
	dir, err := ops.openDir(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	syncErr := dir.Sync()
	closeErr := dir.Close()
	if syncErr != nil || closeErr != nil {
		t.Fatalf("real Linux directory sync/close failed: sync=%v close=%v", syncErr, closeErr)
	}
}

// gzip emits a few hundred bytes at a time. One save of a real host's state
// made more than four thousand write calls.
func TestCompressedStateUsesFewWritesAndReportsTheirErrors(t *testing.T) {
	state := statePersistFixture()
	for i := 0; i < 20000; i++ {
		state.Events = append(state.Events, Event{ID: sensorID(fmt.Sprint(i)), Kind: "fixture", Hash: sensorID(fmt.Sprint("hash", i))})
	}
	for _, fault := range []string{"", "write", "short"} {
		path := filepath.Join(t.TempDir(), "host-state.json")
		fs := &statePersistFaults{t: t, fail: map[string]error{}, short: fault == "short"}
		if fault == "write" {
			fs.fail["write"] = errors.New("disk full")
		}
		ops := fs.ops()
		ops.gzip = true
		var metrics persistenceMetrics
		err := persistHostStateFor(saveOther, path, state, &metrics, ops)
		if fault != "" {
			if _, statErr := os.Stat(path); err == nil || !os.IsNotExist(statErr) || metrics.writes.Load() != 0 {
				t.Fatalf("%s: a partial state was published: %v %v", fault, err, statErr)
			}
			statePersistNoTemps(t, filepath.Dir(path))
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		writes := 0
		for _, e := range fs.events {
			if e == "write" {
				writes++
			}
		}
		info, err := os.Stat(path)
		if err != nil || writes > int(info.Size()>>17)+2 {
			t.Fatalf("%d writes for %d bytes: %v", writes, info.Size(), err)
		}
		if uint64(info.Size()) != metrics.persistedBytes.Load() {
			t.Fatal("persisted byte count is wrong")
		}
		raw, err := storage.ReadStateJSON(path, maxHostStateBytes)
		want, _ := json.Marshal(state)
		if err != nil || !bytes.Equal(raw, want) {
			t.Fatal("compressed state does not read back")
		}
	}
}

package hostagent

import (
	"bytes"
	"context"
	"donghuang/internal/storage"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func sensorRestartFixture(t *testing.T, change func(*State)) *Agent {
	t.Helper()
	c := DefaultConfig()
	state := State{Version: 1, Cursor: "durable-fixture-cursor", Events: []Event{}, Alerts: []Alert{},
		ConfigRevision: 7, ConfigDigest: hostConfigDigest(c), Sensors: SensorState{Initialized: true}}
	if change != nil {
		change(&state)
	}
	dir := t.TempDir()
	data, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "host-state.json"), data, 0600); err != nil {
		t.Fatal(err)
	}
	a, err := New(c, dir, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeSummaryReader(t, a) })
	return a
}

func sensorFixtureRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	for path, content := range map[string]string{
		"proc/sys/kernel/random/boot_id": "12345678-1234-1234-1234-123456789012\n",
		"proc/stat":                      "cpu 1 2 3 4\nbtime 1700000000\n",
	} {
		path = filepath.Join(root, filepath.FromSlash(path))
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func TestSensorInitializationReusesExactDurableConstructorRootOnce(t *testing.T) {
	a := sensorRestartFixture(t, nil)
	if a.sensorInitProof == nil {
		t.Fatal("constructor did not issue proof for initialized normalized state")
	}
	proof := *a.sensorInitProof
	if proof.generation != a.readStateGeneration || proof.revision != a.state.ConfigRevision || proof.configDigest != a.state.ConfigDigest || proof.persistedAt.IsZero() {
		t.Fatal("proof was not bound to constructor publication")
	}
	before, err := storage.ReadStateJSON(a.path, maxHostStateBytes)
	if err != nil {
		t.Fatal(err)
	}
	stateBytes, err := json.Marshal(a.state)
	if err != nil || !bytes.Equal(before, stateBytes) {
		t.Fatal("proof's state was not the persisted root", err)
	}
	stamp := time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)
	if err := os.Chtimes(a.path, stamp, stamp); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(a.path)
	if err != nil {
		t.Fatal(err)
	}
	writes, generation, readGeneration := a.persistence.writes.Load(), a.readStateGeneration, a.ReadModelGeneration()
	a.correlationReads.dirty.Store(false)
	root := sensorFixtureRoot(t)
	if err := a.InitSensors(root); err != nil {
		t.Fatal(err)
	}
	after, err := storage.ReadStateJSON(a.path, maxHostStateBytes)
	if err != nil {
		t.Fatal(err)
	}
	afterInfo, err := os.Stat(a.path)
	if err != nil {
		t.Fatal(err)
	}
	if a.persistence.writes.Load() != writes || !info.ModTime().Equal(afterInfo.ModTime()) || !bytes.Equal(before, after) {
		t.Fatal("unchanged initialized state was rewritten")
	}
	stateAfter, _ := json.Marshal(a.state)
	if !bytes.Equal(stateBytes, stateAfter) || a.readStateGeneration != generation {
		t.Fatal("fast path mutated or republished the durable State")
	}
	if a.sensorInitProof != nil || !a.lastCursorPersist.Equal(proof.persistedAt) || a.state.Cursor != "durable-fixture-cursor" {
		t.Fatal("proof was reused or an unwritten cursor checkpoint was claimed")
	}
	if a.sensorRoot != root || a.localProbes || a.sensorBootID != "12345678123412341234123456789012" || a.sensorBootTime.Unix() != 1700000000 || a.ReadModelGeneration() <= readGeneration || !a.correlationReads.dirty.Load() {
		t.Fatal("runtime sensor fields or read-model invalidation were lost")
	}
	if err := a.InitSensors(root); err != nil {
		t.Fatal(err)
	}
	if a.persistence.writes.Load() != writes+1 || a.readStateGeneration != generation+1 {
		t.Fatal("one-use proof skipped a second InitSensors invocation")
	}
}

func TestSensorInitializationProofRejectsEveryChangedPrecondition(t *testing.T) {
	cases := []struct {
		name   string
		change func(*Agent)
	}{
		{"generation", func(a *Agent) { a.readStateGeneration++ }},
		{"revision", func(a *Agent) { a.revision++ }},
		{"state_revision", func(a *Agent) { a.state.ConfigRevision++ }},
		{"state_digest", func(a *Agent) { a.state.ConfigDigest = "changed" }},
		{"config", func(a *Agent) { a.config.FailureThreshold++ }},
		{"storage_failed", func(a *Agent) { a.status.StorageOK = false }},
		{"not_initialized", func(a *Agent) { a.state.Sensors.Initialized = false }},
		{"pending_cursor", func(a *Agent) { a.pendingCursor = "not-durable" }},
		{"pending_state", func(a *Agent) { next := a.state; a.pendingState = &next }},
		{"wall_clock_rollback", func(a *Agent) { a.sensorInitProof.persistedAt = time.Now().Add(time.Hour).Round(0) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := sensorRestartFixture(t, nil)
			a.mu.Lock()
			tc.change(a)
			_, ok := a.consumeSensorInitializationProofLocked(time.Now().UTC())
			if ok || a.sensorInitProof != nil {
				t.Fatal("stale proof was accepted or retained")
			}
			if _, ok := a.consumeSensorInitializationProofLocked(time.Now().Add(2 * time.Hour)); ok {
				t.Fatal("failed proof was revived")
			}
			a.mu.Unlock()
		})
	}
}

func TestSensorInitializationFallbackPreservesLearningPendingAndStorageErrors(t *testing.T) {
	t.Run("first_initialization", func(t *testing.T) {
		c := DefaultConfig()
		c.Sensors.LearningSeconds = 90
		a, err := New(c, t.TempDir(), false)
		if err != nil {
			t.Fatal(err)
		}
		defer closeSummaryReader(t, a)
		if a.sensorInitProof != nil {
			t.Fatal("uninitialized state received proof")
		}
		before := time.Now().UTC()
		writes := a.persistence.writes.Load()
		if err := a.InitSensors(t.TempDir()); err != nil {
			t.Fatal(err)
		}
		if !a.state.Sensors.Initialized || a.state.Sensors.LearningUntil.Before(before.Add(90*time.Second)) || a.persistence.writes.Load() != writes+1 {
			t.Fatal("initialization/learning no longer persisted")
		}
	})
	t.Run("pending_checkpoint", func(t *testing.T) {
		a := sensorRestartFixture(t, nil)
		a.mu.Lock()
		next := a.stateCopyLocked("pending")
		next.Events = append(next.Events, Event{ID: "pending-event", Kind: "audit_exec"})
		a.pendingState, a.pendingCursor = &next, "pending"
		a.mu.Unlock()
		writes := a.persistence.writes.Load()
		if err := a.InitSensors(t.TempDir()); err != nil {
			t.Fatal(err)
		}
		if a.persistence.writes.Load() != writes+1 || a.state.Cursor != "pending" || len(a.state.Events) != 1 || a.pendingState != nil || a.pendingCursor != "" {
			t.Fatal("pending checkpoint was bypassed")
		}
	})
	t.Run("generation_change", func(t *testing.T) {
		a := sensorRestartFixture(t, nil)
		a.mu.Lock()
		next := a.stateCopyLocked(a.state.Cursor)
		next.Events = append(next.Events, Event{ID: "new-event", Kind: "audit_exec"})
		a.mu.Unlock()
		a.processMu.Lock()
		err := a.commitEvidence(next, time.Now())
		a.processMu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
		writes := a.persistence.writes.Load()
		if err := a.InitSensors(t.TempDir()); err != nil {
			t.Fatal(err)
		}
		if a.persistence.writes.Load() != writes+1 || len(a.state.Events) != 1 {
			t.Fatal("later published root reused constructor proof")
		}
	})
	t.Run("write_failure", func(t *testing.T) {
		a := sensorRestartFixture(t, nil)
		a.pendingCursor = "cannot-persist"
		a.path = filepath.Join(t.TempDir(), "missing-directory", "host-state.json")
		if err := a.InitSensors(t.TempDir()); err == nil || a.status.StorageOK || a.sensorInitProof != nil || a.state.Cursor != "durable-fixture-cursor" {
			t.Fatal("failed durable write did not fail closed")
		}
	})
}

func TestSensorInitializationMatchesLegacyNormalizedDiskBytes(t *testing.T) {
	cases := []struct {
		name   string
		change func(*State)
		proof  bool
	}{
		{"nil_optional", nil, true},
		{"nil_events", func(s *State) { s.Events = nil }, false},
		{"nil_alerts", func(s *State) { s.Alerts = nil }, false},
		{"empty_optional", func(s *State) {
			s.Actions = []ActionReceipt{}
			s.Suppressions = []SuppressionRule{}
			s.Blocks = map[string]time.Time{}
			s.ManualBlocks = map[string]time.Time{}
			s.BehaviorFiles = map[string]string{}
			s.Reviews = map[string]AlertReview{}
			s.CorrelationLoss.Examples = []CorrelationLossExample{}
			s.BlockEffects = map[string]BlockEffect{}
		}, true},
		{"nested_shapes_and_numbering", func(s *State) {
			s.Events = []Event{{ID: "event", Kind: "audit_exec"}}
			s.Alerts = []Alert{{ID: "alert", Kind: "suspicious_process", Severity: "medium", Evidence: []string{"event"}}}
			s.Actions = []ActionReceipt{{ID: "pending-action", Status: "pending"}}
			s.BehaviorFiles = map[string]string{"/fixture": "hash"}
			s.BehaviorBaseline = true
			s.CorrelationLoss = CorrelationLossSummary{Count: 2, Examples: []CorrelationLossExample{{AlertID: "old", Reason: "event_evicted"}}}
			s.BlockEffects = map[string]BlockEffect{"203.0.113.2": {Packets: 2}}
			s.Sensors.Audit = map[string]AuditRecord{"record": {Paths: nil, Emitted: []string{}, Chain: nil}}
			s.Sensors.Clients = map[string]ClientObservation{"client": {AssetIDs: nil}}
			s.Sensors.Deployments = map[string]DeploymentApproval{"deployment": {Paths: nil}}
			s.Sensors.PendingBehavior = []Event{{ID: "pending"}}
			s.Sensors.Logs = map[string]LogCursor{"log": {Offset: 5}}
		}, true},
		{"suppression_already_normalized", func(s *State) {
			now := time.Now().UTC()
			s.Suppressions = []SuppressionRule{{ID: strings.Repeat("a", 32), Kind: "port_scan", Created: now.Add(-time.Hour), Expires: now.Add(time.Hour)}}
			s.Alerts = []Alert{{ID: "alert", Kind: "port_scan", Time: now, Severity: "medium"}}
		}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := sensorRestartFixture(t, tc.change)
			if (a.sensorInitProof != nil) != tc.proof {
				t.Fatal("wrong proof shape admission")
			}
			a.mu.Lock()
			legacy := a.stateCopyLocked(a.effectiveCursorLocked())
			a.mu.Unlock()
			numberEvents(&legacy)
			want, err := json.Marshal(legacy)
			if err != nil {
				t.Fatal(err)
			}
			writes := a.persistence.writes.Load()
			if err := a.InitSensors(t.TempDir()); err != nil {
				t.Fatal(err)
			}
			got, err := storage.ReadStateJSON(a.path, maxHostStateBytes)
			if err != nil || !bytes.Equal(want, got) {
				t.Fatal("optimized disk representation differs from legacy initialization", err)
			}
			expectedWrites := writes
			if !tc.proof {
				expectedWrites++
			}
			if a.persistence.writes.Load() != expectedWrites {
				t.Fatal("shape fallback performed wrong number of writes")
			}
		})
	}
}

func TestSensorInitializationRefreshesCurrentAttentionAndRecoversClockContention(t *testing.T) {
	now := time.Now().UTC()
	a := sensorRestartFixture(t, func(s *State) {
		s.Alerts = []Alert{{ID: "expired", Kind: "port_scan", Severity: "high", Action: "blocked", Source: "203.0.113.2", Expires: now.Add(-time.Minute)}}
	})
	old := buildAttentionProjection(a.state, now.Add(-time.Hour))
	a.attention.Store(old)
	if old.ItemsTotal != 0 {
		t.Fatal("fixture should suppress still-active recorded block")
	}
	writes := a.persistence.writes.Load()
	if err := a.InitSensors(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	if view := a.attention.Load(); view.ItemsTotal != 1 || view.Counts.Urgent != 1 || !view.CapturedAt.After(old.CapturedAt) {
		t.Fatal("fast path retained expired attention")
	}
	if a.persistence.writes.Load() != writes {
		t.Fatal("attention-only expiry rewrote State")
	}
	// The existing refresh helper is intentionally bounded under contention. A
	// failed attempt preserves its prior view; a later scheduled attempt recovers.
	a.attention.Store(old)
	a.mu.Lock()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	a.refreshAttentionClock(ctx, now)
	if a.attention.Load() != old {
		t.Fatal("failed refresh replaced previous view")
	}
	a.mu.Unlock()
	a.refreshAttentionClock(context.Background(), now)
	if a.attention.Load().Counts.Urgent != 1 {
		t.Fatal("later attention refresh did not recover")
	}
}

func TestSensorInitializationStateCopyCoversEveryDeclaredField(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), "agent.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	fields := map[string]bool{}
	found := 0
	for _, declaration := range file.Decls {
		fn, ok := declaration.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "stateCopyLocked" {
			continue
		}
		ast.Inspect(fn.Body, func(node ast.Node) bool {
			literal, ok := node.(*ast.CompositeLit)
			if !ok {
				return true
			}
			name, ok := literal.Type.(*ast.Ident)
			if !ok || name.Name != "State" {
				return true
			}
			found++
			for _, element := range literal.Elts {
				pair, ok := element.(*ast.KeyValueExpr)
				if !ok {
					t.Fatal("State copy must explicitly name every field")
				}
				field, ok := pair.Key.(*ast.Ident)
				if !ok || fields[field.Name] {
					t.Fatal("invalid or duplicate State copy field")
				}
				fields[field.Name] = true
			}
			return false
		})
	}
	typ := reflect.TypeOf(State{})
	if found != 1 || len(fields) != typ.NumField() {
		t.Fatalf("State copy/schema coverage drift: literals=%d fields=%d schema=%d", found, len(fields), typ.NumField())
	}
	for i := 0; i < typ.NumField(); i++ {
		if !fields[typ.Field(i).Name] {
			t.Errorf("State field %s omitted by stateCopyLocked", typ.Field(i).Name)
		}
	}
}

func TestSensorInitializationSerializesConcurrentStateCommit(t *testing.T) {
	for attempt := 0; attempt < 12; attempt++ {
		a := sensorRestartFixture(t, nil)
		root := t.TempDir()
		start, results := make(chan struct{}), make(chan error, 2)
		writes := a.persistence.writes.Load()
		go func() { <-start; results <- a.InitSensors(root) }()
		go func() {
			<-start
			a.processMu.Lock()
			defer a.processMu.Unlock()
			a.mu.Lock()
			next := a.stateCopyLocked("concurrent-event-cursor")
			next.Events = append(next.Events, Event{ID: "concurrent-event", Kind: "audit_exec"})
			a.mu.Unlock()
			results <- a.commitEvidence(next, time.Now())
		}()
		close(start)
		for i := 0; i < 2; i++ {
			if err := <-results; err != nil {
				t.Fatal(err)
			}
		}
		written := a.persistence.writes.Load() - writes
		if written != 1 && written != 2 {
			t.Fatalf("serialization wrote %d times", written)
		}
		// Init wins: one event commit. Event wins: that commit plus the legacy
		// InitSensors write. Both orders must retain exactly the same event/cursor.
		if a.sensorInitProof != nil || len(a.state.Events) != 1 || a.state.Events[0].ID != "concurrent-event" || a.state.Cursor != "concurrent-event-cursor" {
			t.Fatal("concurrent durable state lost or stale proof retained")
		}
		want, err := json.Marshal(a.state)
		if err != nil {
			t.Fatal(err)
		}
		got, err := storage.ReadStateJSON(a.path, maxHostStateBytes)
		if err != nil || !bytes.Equal(want, got) {
			t.Fatal("concurrent publication differs from durable disk", err)
		}
	}
}

func sensorStateShape(t *testing.T, value reflect.Value, shape, depth int) {
	t.Helper()
	if depth > 24 {
		t.Fatal("State schema became recursively nested")
	}
	if value.Type() == reflect.TypeOf(time.Time{}) {
		return
	}
	switch value.Kind() {
	case reflect.Struct:
		for i := 0; i < value.NumField(); i++ {
			if value.Field(i).CanSet() {
				sensorStateShape(t, value.Field(i), shape, depth+1)
			}
		}
	case reflect.Pointer:
		if shape == 0 || shape == 2 {
			value.SetZero()
			return
		}
		value.Set(reflect.New(value.Type().Elem()))
		sensorStateShape(t, value.Elem(), shape, depth+1)
	case reflect.Map:
		if shape == 0 {
			value.SetZero()
			return
		}
		value.Set(reflect.MakeMap(value.Type()))
		if shape == 1 {
			return
		}
		if value.Type().Key().Kind() != reflect.String {
			t.Fatal("State fixture needs a new map-key policy")
		}
		entry := reflect.New(value.Type().Elem()).Elem()
		sensorStateShape(t, entry, shape, depth+1)
		key := reflect.New(value.Type().Key()).Elem()
		key.SetString("fixture")
		value.SetMapIndex(key, entry)
	case reflect.Slice:
		if shape == 0 {
			value.SetZero()
			return
		}
		kind := value.Type().Elem().Kind()
		leaf := kind != reflect.Struct && kind != reflect.Pointer && kind != reflect.Map && kind != reflect.Slice
		if leaf && shape == 3 {
			value.SetZero()
			return
		}
		length := 1
		if shape == 1 || leaf && shape == 4 {
			length = 0
		}
		value.Set(reflect.MakeSlice(value.Type(), length, length))
		for i := 0; i < length; i++ {
			sensorStateShape(t, value.Index(i), shape, depth+1)
		}
	case reflect.Array:
		for i := 0; i < value.Len(); i++ {
			sensorStateShape(t, value.Index(i), shape, depth+1)
		}
	}
}

func TestSensorInitializationGeneratedNestedShapesMatchLegacy(t *testing.T) {
	for shape := 0; shape < 6; shape++ {
		t.Run(fmt.Sprint(shape), func(t *testing.T) {
			a := sensorRestartFixture(t, func(state *State) { sensorStateShape(t, reflect.ValueOf(state).Elem(), shape, 0) })
			a.mu.Lock()
			legacy := a.stateCopyLocked(a.effectiveCursorLocked())
			a.mu.Unlock()
			numberEvents(&legacy)
			want, err := json.Marshal(legacy)
			if err != nil {
				t.Fatal(err)
			}
			writes, proof := a.persistence.writes.Load(), a.sensorInitProof != nil
			if err := a.InitSensors(t.TempDir()); err != nil {
				t.Fatal(err)
			}
			got, err := storage.ReadStateJSON(a.path, maxHostStateBytes)
			if err != nil || !bytes.Equal(want, got) {
				t.Fatal("generated nested disk shape differs from legacy", err)
			}
			if !proof {
				writes++
			}
			if a.persistence.writes.Load() != writes {
				t.Fatal("generated shape bypassed the appropriate proof/fallback path")
			}
		})
	}
}

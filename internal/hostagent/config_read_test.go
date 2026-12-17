package hostagent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func configReadWire(t *testing.T, a *Agent) *httptest.ResponseRecorder {
	t.Helper()
	token := strings.Repeat("synthetic-config-", 3)
	handler := hostHandler(a, token, "127.0.0.1:18083", os.DirFS(t.TempDir()), nil)
	r := httptest.NewRequest("GET", "http://127.0.0.1:18083/api/config", nil)
	r.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	return w
}

func assertConfigReadMatchesLive(t *testing.T, a *Agent) {
	t.Helper()
	c, revision := a.ConfigSnapshot()
	var expected bytes.Buffer
	if err := json.NewEncoder(&expected).Encode(map[string]any{"config": c, "revision": revision}); err != nil {
		t.Fatal(err)
	}
	w := configReadWire(t, a)
	if w.Code != 200 || !bytes.Equal(w.Body.Bytes(), expected.Bytes()) {
		t.Fatalf("config/revision response differs from authoritative live JSON: %d", w.Code)
	}
}

func TestConfigReadPreservesWireFormatAndDoesNotReencodeTelemetry(t *testing.T) {
	a, _ := newConfiguredAgent(t)
	a.mu.Lock()
	a.config.AI.LLM.Endpoint = "https://example.invalid/a?x=<test>&y=1"
	a.config.AI.LLM.Secret = "SYNTHETIC_SECRET_MUST_NOT_APPEAR"
	a.revision++
	a.touchReadModelLocked()
	view := a.configRead.Load()
	for i := 0; i < 1000; i++ {
		a.touchReadModelLocked()
	}
	unchanged := view == a.configRead.Load()
	a.mu.Unlock()
	assertConfigReadMatchesLive(t, a)
	if !unchanged || !bytes.HasSuffix(view.body, []byte("\n")) || bytes.Contains(view.body, []byte("SYNTHETIC_SECRET")) || !bytes.Contains(view.body, []byte(`\u003ctest\u003e`)) {
		t.Fatal("telemetry re-encoded config or changed original JSON escaping/redaction")
	}
	var decoded map[string]any
	_ = json.Unmarshal(view.body, &decoded)
	decoded["config"].(map[string]any)["mode"] = "mutated-client-copy"
	assertConfigReadMatchesLive(t, a)
}

func TestConfigReadTracksCommitRollbackAndAppliedReceiptFailure(t *testing.T) {
	for _, scenario := range []string{"success", "rollback", "receipt_failure"} {
		t.Run(scenario, func(t *testing.T) {
			a, _ := newConfiguredAgent(t)
			before := a.configRead.Load()
			next, revision := a.ConfigSnapshot()
			next.ScanPorts++
			runner := &transactionRunner{}
			if scenario == "rollback" {
				runner.failAt = map[int]bool{1: true}
			}
			if scenario == "receipt_failure" {
				runner.onApply = func(int) { a.path = filepath.Join(t.TempDir(), "missing", "state.json") }
			}
			err := a.UpdateConfig(context.Background(), next, revision, runner)
			if scenario == "success" && err != nil || scenario != "success" && err == nil {
				t.Fatal("unexpected transaction outcome", err)
			}
			assertConfigReadMatchesLive(t, a)
			if scenario == "rollback" && a.configRead.Load() != before {
				t.Fatal("failed transaction published temporary configuration")
			}
			if scenario == "receipt_failure" {
				var operation *ConfigOperationError
				if !errors.As(err, &operation) || !operation.Applied || a.configRead.Load().revision != revision+1 || a.status.StorageOK {
					t.Fatal("already-applied configuration was hidden by receipt failure")
				}
			}
			if scenario == "success" {
				if err := a.UpdateConfig(context.Background(), next, revision, runner); !errors.Is(err, ErrHostConfigConflict) {
					t.Fatal("old GET revision bypassed live update authorization", err)
				}
			}
		})
	}
}

func TestConfigReadUnavailableNeverFallsBackToOldOrLiveState(t *testing.T) {
	a, _ := newConfiguredAgent(t)
	// The current Config schema cannot produce a JSON encoding error; exercise
	// the explicit unavailable marker rather than invent a new response cap.
	a.configRead.Store(&configReadSnapshot{revision: a.revision + 1})
	for _, target := range []*Agent{a, {}} {
		target.mu.Lock()
		started := time.Now()
		w := configReadWire(t, target)
		target.mu.Unlock()
		if w.Code != 503 || time.Since(started) > 250*time.Millisecond || !bytes.Contains(w.Body.Bytes(), []byte(`"code":"config_unavailable"`)) {
			t.Fatal("unavailable config used an old view or waited for live state", w.Code)
		}
	}
}

func TestConfigReadLargeValidatedConfigKeepsOriginalEncoderCompatibility(t *testing.T) {
	c := DefaultConfig()
	for i := 0; i < 32; i++ {
		c.Sensors.ManualLogs = append(c.Sensors.ManualLogs, LogSource{Path: "/var/log/" + strings.Repeat("a&/", 300) + fmt.Sprintf("log-%d", i), Format: "combined"})
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	a, err := New(c, t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	cleanupTestReadModels(t, a)
	if len(a.configRead.Load().body) <= 64<<10 {
		t.Fatal("fixture did not exceed former arbitrary response cap")
	}
	assertConfigReadMatchesLive(t, a)
}

func TestConfigReadConcurrentUpdatesKeepOneRevisionAndConfig(t *testing.T) {
	a, _ := newConfiguredAgent(t)
	runner := &transactionRunner{}
	stop := make(chan struct{})
	issues := make(chan string, 1)
	var reads sync.WaitGroup
	for i := 0; i < 4; i++ {
		reads.Add(1)
		go func() {
			defer reads.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				view := a.configRead.Load()
				var response struct {
					Config   Config `json:"config"`
					Revision uint64 `json:"revision"`
				}
				if view == nil || json.Unmarshal(view.body, &response) != nil || response.Revision != view.revision || response.Config.ScanPorts != DefaultConfig().ScanPorts+int(response.Revision)-1 {
					select {
					case issues <- "mixed configuration revision":
					default:
					}
					return
				}
			}
		}()
	}
	for i := 0; i < 8; i++ {
		next, revision := a.ConfigSnapshot()
		next.ScanPorts++
		if err := a.UpdateConfig(context.Background(), next, revision, runner); err != nil {
			close(stop)
			reads.Wait()
			t.Fatal(err)
		}
	}
	close(stop)
	reads.Wait()
	select {
	case issue := <-issues:
		t.Fatal(issue)
	default:
	}
	assertConfigReadMatchesLive(t, a)
}

func TestConfigReadEveryRuntimeRevisionWriterPublishesBeforeUnlock(t *testing.T) {
	// This source guard checks the reviewed runtime revision writers; real
	// update/rollback/read races above exercise the serialized response contract.
	expected := map[string]bool{"PerformAction": false, "serveMaintenance": false, "SetMaintenanceWindow": false, "performPortAction": false, "reviewPosture": false, "performRemedy": false, "performService": false, "BulkReview": false, "Suppress": false, "applyAutonomyServiceReceipt": false}
	files, _ := filepath.Glob("*.go")
	fs := token.NewFileSet()
	for _, path := range files {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fs, path, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, declaration := range file.Decls {
			fn, ok := declaration.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			ast.Inspect(fn.Body, func(node ast.Node) bool {
				block, ok := node.(*ast.BlockStmt)
				if !ok {
					return true
				}
				for i, statement := range block.List {
					increment, ok := statement.(*ast.IncDecStmt)
					if !ok {
						continue
					}
					field, ok := increment.X.(*ast.SelectorExpr)
					if !ok || field.Sel.Name != "revision" {
						continue
					}
					owner, ok := field.X.(*ast.Ident)
					if !ok || owner.Name != "a" || fn.Name.Name == "NewWithConfig" {
						continue
					}
					if _, known := expected[fn.Name.Name]; !known {
						t.Errorf("unreviewed revision writer %s", fn.Name.Name)
					}
					expected[fn.Name.Name] = true
					if i+1 >= len(block.List) {
						t.Errorf("missing publication after revision in %s", fn.Name.Name)
						continue
					}
					expr, ok := block.List[i+1].(*ast.ExprStmt)
					if !ok {
						t.Errorf("missing publication after revision in %s", fn.Name.Name)
						continue
					}
					call, ok := expr.X.(*ast.CallExpr)
					if !ok {
						t.Errorf("missing publication after revision in %s", fn.Name.Name)
						continue
					}
					method, ok := call.Fun.(*ast.SelectorExpr)
					if !ok || method.Sel.Name != "touchReadModelLocked" {
						t.Errorf("revision not published before unlock in %s", fn.Name.Name)
					}
				}
				return true
			})
		}
	}
	for name, found := range expected {
		if !found {
			t.Errorf("revision writer disappeared without review: %s", name)
		}
	}
}

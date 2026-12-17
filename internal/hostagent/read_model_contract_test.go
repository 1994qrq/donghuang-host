package hostagent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"donghuang/internal/inventory"
	"donghuang/internal/vuln"
)

// The guard covers direct published-root writes, including indexed/nested
// assignments and delete/clear. It does not claim whole-program alias analysis;
// real mutation paths are exercised concurrently below and under Linux -race.
func TestReadModelPublicationAndGroupingHaveSingleOwners(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) == 0 {
		t.Fatal("cannot inspect hostagent source", err)
	}
	fs := token.NewFileSet()
	groupCalls := 0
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
			name, receiver := fn.Name.Name, "a"
			agentReceiver := true
			if fn.Recv != nil && len(fn.Recv.List) == 1 && len(fn.Recv.List[0].Names) == 1 {
				receiver = fn.Recv.List[0].Names[0].Name
				receiverType := fn.Recv.List[0].Type
				if pointer, ok := receiverType.(*ast.StarExpr); ok {
					receiverType = pointer.X
				}
				id, ok := receiverType.(*ast.Ident)
				agentReceiver = ok && id.Name == "Agent"
			}
			changesProjection, publishes := false, false
			checkWrite := func(expression ast.Expr) {
				if !agentReceiver {
					return // a source-local batch.status is not Agent.status
				}
				parts := publishedSelectorPath(expression, receiver)
				if len(parts) == 0 {
					return
				}
				switch parts[0] {
				case "state", "inventory", "vulnState", "status", "config", "revision", "inventoryState", "inventoryDetail", "posture", "sensorRoot", "services", "webSensor", "webDropped", "workReviewLatest", "workReviewError", "localProbes", "retests":
					changesProjection = true
				}
				allowed := name == "NewWithConfig"
				switch parts[0] {
				case "state":
					allowed = allowed || path == "read_model_publish.go" && name == "publishStateLocked" && len(parts) == 1
				case "inventory":
					allowed = allowed || path == "group_read.go" && name == "publishInventoryReadLocked" && len(parts) == 1 || path == "inventory.go" && name == "profileInventory"
				case "vulnState":
					allowed = allowed || path == "group_read.go" && name == "publishVulnerabilityReadLocked" && len(parts) == 1 || path == "read_model_capture.go" && name == "releaseSummaryGroups" && len(parts) == 1
					allowed = allowed || path == "vulnerabilities.go" && (name == "scanAdmittedVulnerabilities" || name == "captureVulnerabilityScan") && len(parts) == 2 && (parts[1] == "State" || parts[1] == "Detail" || parts[1] == "Started")
				default:
					return
				}
				if !allowed {
					t.Errorf("%s: %s writes published %s outside its reviewed owner", fs.Position(expression.Pos()), name, strings.Join(parts, "."))
				}
			}
			ast.Inspect(fn.Body, func(node ast.Node) bool {
				switch item := node.(type) {
				case *ast.AssignStmt:
					for _, lhs := range item.Lhs {
						checkWrite(lhs)
					}
				case *ast.IncDecStmt:
					checkWrite(item.X)
				case *ast.CallExpr:
					if builtin, ok := item.Fun.(*ast.Ident); ok && (builtin.Name == "delete" || builtin.Name == "clear") && len(item.Args) > 0 {
						checkWrite(item.Args[0])
					}
					if method, ok := item.Fun.(*ast.SelectorExpr); ok {
						switch method.Sel.Name {
						case "touchReadModelLocked", "publishStateLocked", "publishInventoryReadLocked", "publishVulnerabilityReadLocked", "commitEvidenceFor":
							if target, ok := method.X.(*ast.Ident); ok && target.Name == receiver {
								publishes = true
							}
						}
						switch method.Sel.Name {
						case "GroupFindings", "GroupFindingsContext", "BuildGroupCore", "FinalizeGroupCore":
							groupCalls++
							if path != "group_read.go" || name != "buildCurrentGroup" {
								t.Errorf("%s: grouping escapes the sole group worker", fs.Position(item.Pos()))
							}
						case "buildCurrentGroup":
							if path != "group_read.go" || name != "buildGroupSafely" {
								t.Errorf("%s: caller bypasses group waiting and owns a shared build", fs.Position(item.Pos()))
							}
						case "loadRetests", "loadWorkReviews":
							if name != "NewWithConfig" {
								t.Errorf("%s: startup-only root loader now has a runtime caller", fs.Position(item.Pos()))
							}
						case "migrateRetests":
							if name != "loadRetests" {
								t.Errorf("%s: startup-only retest migration now has a runtime caller", fs.Position(item.Pos()))
							}
						}
					}
				}
				return true
			})
			// This syntactic guard is deliberately not a proof of every branch;
			// it catches new mutation entry points before path/race tests audit them.
			if changesProjection && !publishes && name != "NewWithConfig" && name != "releaseSummaryGroups" && name != "loadRetests" && name != "loadWorkReviews" && name != "migrateRetests" {
				t.Errorf("%s: %s changes a captured projection without a publication signal", fs.Position(fn.Pos()), name)
			}
		}
	}
	if groupCalls != 2 {
		t.Fatalf("expected the audited core/finalize pair, found %d grouping calls", groupCalls)
	}
}

func publishedSelectorPath(expression ast.Expr, receiver string) []string {
	switch item := expression.(type) {
	case *ast.ParenExpr:
		return publishedSelectorPath(item.X, receiver)
	case *ast.IndexExpr:
		return publishedSelectorPath(item.X, receiver)
	case *ast.SelectorExpr:
		if root, ok := item.X.(*ast.Ident); ok && root.Name == receiver {
			return []string{item.Sel.Name}
		}
		if parent := publishedSelectorPath(item.X, receiver); len(parent) > 0 {
			return append(parent, item.Sel.Name)
		}
	}
	return nil
}

func TestReadModelDetachedRootsSurviveRealMutationPaths(t *testing.T) {
	a, err := New(DefaultConfig(), t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	defer closeSummaryReader(t, a)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	now := time.Now().UTC()
	for i := 1; i <= a.config.FailureThreshold; i++ {
		if err := a.Process(ctx, journalLine(i, now, "Failed password for admin from 203.0.113.4 port 50000 ssh2", nil), now); err != nil {
			t.Fatal(err)
		}
	}
	if len(a.state.Alerts) == 0 {
		t.Fatal("real detector did not produce the fixture's alert")
	}
	alertID := a.state.Alerts[0].ID
	projection, _, generation, release, err := a.captureReadProjection(ctx, true)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	encode := func(p *Agent) ([]byte, error) {
		return json.Marshal(struct {
			State           State
			Inventory       inventory.Snapshot
			Vulnerabilities vuln.Snapshot
			Config          Config
			Status          Status
		}{p.state, p.inventory, p.vulnState, p.config, p.status})
	}
	before, err := encode(projection)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, revision := a.ConfigSnapshot()
		if _, err := a.BulkReview(ctx, BulkReviewRequest{IDs: []string{alertID}, Status: "resolve", Reason: "isolated publication regression"}, revision); err != nil {
			done <- err
			return
		}
		_, revision = a.ConfigSnapshot()
		if _, err := a.SetMaintenanceWindow(ctx, &MaintenanceWindowRequest{Minutes: 5, Reason: "isolated publication regression"}, revision); err != nil {
			done <- err
			return
		}
		a.BehaviorState("scanning", "isolated publication regression")
		if err := a.Process(ctx, journalLine(200, now.Add(time.Second), "Accepted password for admin from 203.0.113.4 port 50000 ssh2", nil), now.Add(time.Second)); err != nil {
			done <- err
			return
		}
		done <- nil
	}()
	for {
		after, err := encode(projection)
		if err != nil || !bytes.Equal(before, after) {
			t.Fatal("a real writer mutated an already captured read projection", err)
		}
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
			if a.ReadModelGeneration() <= generation {
				t.Fatal("real mutations failed to advance read generation")
			}
			after, err = encode(projection)
			if err != nil || !bytes.Equal(before, after) {
				t.Fatal("completed mutations changed borrowed roots", err)
			}
			return
		case <-ctx.Done():
			t.Fatal("real mutation regression did not finish", ctx.Err())
		default:
			time.Sleep(time.Millisecond)
		}
	}
}

func TestReadModelPublicationGenerationsSeparateEvidenceFromDisplay(t *testing.T) {
	a, err := New(DefaultConfig(), t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	defer closeSummaryReader(t, a)
	a.mu.Lock()
	base, invGeneration, vulnGeneration := a.ReadModelGeneration(), a.inventoryEvidenceGeneration, a.vulnEvidenceGeneration
	old := a.groupInputs
	a.touchReadModelLocked()
	if a.ReadModelGeneration() <= base || a.inventoryEvidenceGeneration != invGeneration || a.vulnEvidenceGeneration != vulnGeneration || a.groupInputs != old {
		a.mu.Unlock()
		t.Fatal("a display-only change invalidated evidence or failed to signal")
	}
	nextInventory := a.inventory
	a.mu.Unlock()
	nextInventory.CollectedAt = time.Now().UTC()
	ip, err := prepareGroupInventory(nextInventory)
	if err != nil {
		t.Fatal(err)
	}
	a.mu.Lock()
	a.publishInventoryReadLocked(nextInventory, ip)
	if a.inventoryEvidenceGeneration != invGeneration+1 || a.vulnEvidenceGeneration != vulnGeneration || a.groupInputs.vulnerabilities != old.vulnerabilities {
		a.mu.Unlock()
		t.Fatal("inventory publication lost the other immutable input")
	}
	previousInventory := a.groupInputs.inventory
	newScan := a.vulnState
	a.mu.Unlock()
	newScan.Completed = time.Now().UTC()
	newScan.Findings = []vuln.Finding{{ID: "synthetic-publication", Status: "unknown"}}
	vp, err := prepareGroupVulnerabilities(newScan)
	if err != nil {
		t.Fatal(err)
	}
	a.mu.Lock()
	a.publishVulnerabilityReadLocked(newScan, vp)
	if a.vulnEvidenceGeneration != vulnGeneration+1 || a.groupInputs.inventory != previousInventory {
		a.mu.Unlock()
		t.Fatal("vulnerability publication lost the current inventory root")
	}
	a.mu.Unlock()
	if len(old.vulnerabilities.findings) != 0 || !old.inventory.runtime.CollectedAt.IsZero() {
		t.Fatal("new publications mutated the original input roots")
	}
}

func TestReadModelContractGuardRejectsNestedWrites(t *testing.T) {
	for _, source := range []string{"a.state.Alerts[0].Severity", "a.inventory.Assets[0].Profile.Status", "a.vulnState.Findings[0].Status"} {
		expression, err := parser.ParseExpr(source)
		if err != nil || len(publishedSelectorPath(expression, "a")) < 2 {
			t.Fatal("publication guard missed nested root write", source, err)
		}
	}
	// Ensure this test suite is run from actual repository source, not from a
	// binary without the static boundary checks used by the release gate.
	if _, err := os.Stat("group_read.go"); err != nil {
		t.Fatal(fmt.Errorf("missing reviewed production source: %w", err))
	}
}

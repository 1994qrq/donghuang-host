package vuln

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"donghuang/internal/inventory"
)

func runtimeReadSpare[T any](visible, spare T) []T {
	values := []T{visible, spare, spare, spare}
	return values[:1]
}

func runtimeReadOwnershipFixture() ([]Finding, inventory.Snapshot, []Coverage) {
	now := time.Date(2026, 11, 16, 10, 0, 0, 0, time.UTC)
	snapshot := inventory.Snapshot{CollectedAt: now, RuntimeHostKey: "synthetic-host", Assets: []inventory.Asset{{ID: "asset", Protocol: "tcp", BindScope: "all_interfaces"}}}
	var raw []Finding
	var coverage []Coverage
	for _, id := range []string{"b", "a"} {
		component, subject, evidence := "component-"+id, "subject-"+id, "evidence-"+id
		f := Finding{
			ID: "runtime-" + id, Path: "upstream_runtime", Ecosystem: "php", Component: "php", Vulnerability: "CVE-SYNTHETIC-OWNERSHIP",
			Installed: "8.3.15", Fixed: "8.3.16", Status: "not_affected", Severity: "high", RuntimeHostKey: "synthetic-host", RuntimeSubjectKey: subject,
			AssetIDs: runtimeReadSpare("asset", "unused-asset"), Aliases: runtimeReadSpare("alias-"+id, "unused-alias"),
			EvidenceIDs: runtimeReadSpare(evidence, "unused-evidence"), RuntimeTargetKeys: runtimeReadSpare(subject, "unused-subject"),
			RuntimeComponentIDs: runtimeReadSpare(component, "unused-component"), DirectAssetIDs: runtimeReadSpare("asset", "unused-direct"),
			IndirectAssetIDs:     runtimeReadSpare("indirect", "unused-indirect"),
			Conditions:           runtimeReadSpare(Condition{Status: "checked", EvidenceIDs: runtimeReadSpare(evidence, "unused-condition")}, Condition{Status: "spare"}),
			References:           runtimeReadSpare(Reference{URL: "https://example.invalid/" + id}, Reference{URL: "https://example.invalid/spare"}),
			RuntimeMembers:       runtimeReadSpare(RuntimeMemberAssessment{ID: "old-member", ComponentIDs: runtimeReadSpare("old-component", "unused-old")}, RuntimeMemberAssessment{ID: "unused-member"}),
			UnassessedRuntimeIDs: runtimeReadSpare("old-unassessed", "unused-unassessed"), RuntimeProcesses: runtimeReadSpare("old-process", "unused-process"),
			Packages: runtimeReadSpare(PackageAssessment{Name: "raw-package"}, PackageAssessment{Name: "unused-package"}),
		}
		proof := Coverage{
			RuntimeProofVersion: 4, RuntimeProofID: "proof-" + id, Path: f.Path, Ecosystem: f.Ecosystem, Component: f.Component, Version: f.Installed,
			State: "checked", Detail: "synthetic checked receipt", CollectedAt: now, EvidenceDigest: "synthetic-digest-" + id,
			EvidenceIDs: runtimeReadSpare(evidence, "unused-proof-evidence"), SourceHashes: runtimeReadSpare("synthetic-source-hash", "unused-source-hash"),
			RuntimeComponentIDs: runtimeReadSpare(component, "unused-proof-component"), TargetKeys: runtimeReadSpare(subject, "unused-proof-target"),
			Facts:          map[string]string{"runtime_subject_key": subject, "runtime_host_key": "synthetic-host", "untouched": "proof-map-sentinel"},
			SeverityCounts: map[string]int{"critical": 0},
		}
		proof.ID = identity("runtime-coverage-v1", f.ID, component, proof.State, proof.Detail, proof.EvidenceDigest, strings.Join(proof.SourceHashes, ","), proof.CollectedAt.String())
		f.CoverageIDs = runtimeReadSpare(proof.ID, "unused-coverage")
		raw = append(raw, f)
		coverage = append(coverage, proof)
		snapshot.RuntimeComponents = append(snapshot.RuntimeComponents, inventory.RuntimeComponent{ID: component, Component: "php", Ownership: "source", SubjectKey: subject, EvidenceID: evidence, State: "consistent", Persistent: true})
	}
	return raw, snapshot, coverage
}

// Inspect spare capacity as well as visible values. JSON of a Finding alone
// would hide nil/empty differences on omitempty fields and borrowed-array writes.
func runtimeReadOwnershipImage(value any) []byte {
	var image func(reflect.Value) any
	image = func(v reflect.Value) any {
		if !v.IsValid() {
			return nil
		}
		if v.Kind() == reflect.Interface {
			if v.IsNil() {
				return nil
			}
			return image(v.Elem())
		}
		if v.Type() == reflect.TypeFor[time.Time]() {
			return v.Interface().(time.Time).Format(time.RFC3339Nano)
		}
		switch v.Kind() {
		case reflect.Ptr:
			if v.IsNil() {
				return map[string]any{"nil_pointer": true}
			}
			return image(v.Elem())
		case reflect.Slice:
			values := []any{}
			full := v.Slice(0, v.Cap())
			for i := 0; i < full.Len(); i++ {
				values = append(values, image(full.Index(i)))
			}
			return map[string]any{"nil": v.IsNil(), "len": v.Len(), "cap": v.Cap(), "values": values}
		case reflect.Array:
			values := []any{}
			for i := 0; i < v.Len(); i++ {
				values = append(values, image(v.Index(i)))
			}
			return values
		case reflect.Map:
			values := map[string]any{}
			for _, key := range v.MapKeys() {
				values[fmt.Sprint(key.Interface())] = image(v.MapIndex(key))
			}
			return map[string]any{"nil": v.IsNil(), "values": values}
		case reflect.Struct:
			values := map[string]any{}
			for i := 0; i < v.NumField(); i++ {
				field := v.Type().Field(i)
				if field.PkgPath == "" {
					values[field.Name] = image(v.Field(i))
				}
			}
			return values
		default:
			return v.Interface()
		}
	}
	data, err := json.Marshal(image(reflect.ValueOf(value)))
	if err != nil {
		panic(err)
	}
	return data
}

func runtimeReadCoreImage(core *FindingCore) []byte {
	findings := []Finding{}
	members := [][]Finding{}
	refs := [][]string{}
	for _, entry := range core.entries {
		findings = append(findings, entry.finding)
		members = append(members, entry.members)
		for _, ref := range entry.refs {
			refs = append(refs, ref.assets)
		}
	}
	return runtimeReadOwnershipImage([]any{findings, members, refs, core.assets})
}

func TestRuntimeFinalizeKeepsPublishedViewsAndCoreImmutable(t *testing.T) {
	raw, snapshot, proofs := runtimeReadOwnershipFixture()
	inputBefore := runtimeReadOwnershipImage([]any{raw, snapshot, proofs})
	core, err := BuildGroupCore(context.Background(), raw, GroupInventoryInput(snapshot))
	if err != nil {
		t.Fatal(err)
	}
	coreBefore := runtimeReadCoreImage(core)
	old, err := FinalizeGroupCore(context.Background(), core, RuntimeGroupInput(snapshot, proofs))
	if err != nil || old.Len() != 1 || old.At(0).Status != "not_affected" {
		t.Fatal("bound runtime proof did not produce an assessed baseline")
	}
	oldBefore := runtimeReadOwnershipImage(old.Materialize())
	stale := snapshot
	stale.CollectedAt = stale.CollectedAt.Add(time.Minute)
	extra := snapshot
	extra.RuntimeComponents = append(append([]inventory.RuntimeComponent(nil), snapshot.RuntimeComponents...), inventory.RuntimeComponent{ID: "unassessed-new", Component: "php", Ownership: "source", State: "unknown"})
	variants := []GroupRuntimeInput{RuntimeGroupInput(snapshot, proofs), RuntimeGroupInput(stale, proofs), RuntimeGroupInput(extra, proofs), RuntimeGroupInput(snapshot, nil)}
	start := make(chan struct{})
	failures := make(chan string, 1)
	fail := func(message string) {
		select {
		case failures <- message:
		default:
		}
	}
	var workers sync.WaitGroup
	workers.Add(1)
	go func() {
		defer workers.Done()
		<-start
		for i := 0; i < 256; i++ {
			if !bytes.Equal(runtimeReadOwnershipImage(old.Materialize()), oldBefore) {
				fail("new finalization changed the old published view")
				return
			}
			if !bytes.Equal(runtimeReadCoreImage(core), coreBefore) {
				fail("new finalization changed shared core arrays or maps")
				return
			}
		}
	}()
	for _, input := range variants {
		workers.Add(1)
		go func(input GroupRuntimeInput) {
			defer workers.Done()
			<-start
			for i := 0; i < 64; i++ {
				view, err := FinalizeGroupCore(context.Background(), core, input)
				if err != nil || view.Len() != 1 {
					fail("concurrent finalization failed")
					return
				}
				f := view.At(0)
				if !input.CollectedAt.Equal(snapshot.CollectedAt) && f.Status != "unknown" {
					fail("stale proof did not become unknown")
					return
				}
				if len(input.Components) > len(snapshot.RuntimeComponents) && !containsString(f.UnassessedRuntimeIDs, "unassessed-new") {
					fail("new unassessed component did not belong to its new view")
					return
				}
			}
		}(input)
	}
	close(start)
	workers.Wait()
	select {
	case failure := <-failures:
		t.Fatal(failure)
	default:
	}
	if !bytes.Equal(runtimeReadOwnershipImage([]any{raw, snapshot, proofs}), inputBefore) {
		t.Fatal("finalization changed input or spare backing capacity")
	}
	if !bytes.Equal(runtimeReadCoreImage(core), coreBefore) || !bytes.Equal(runtimeReadOwnershipImage(old.Materialize()), oldBefore) {
		t.Fatal("finalization changed an immutable baseline")
	}
}

func TestRuntimeFinalizePreservesNilAndNonNilEmptySlices(t *testing.T) {
	raw, snapshot, proofs := runtimeReadOwnershipFixture()
	for _, empty := range []bool{false, true} {
		t.Run(fmt.Sprintf("empty=%v", empty), func(t *testing.T) {
			findings := append([]Finding(nil), raw...)
			for i := range findings {
				findings[i].RuntimeProcesses, findings[i].OriginHashes, findings[i].RuntimeObservations = nil, nil, nil
				if empty {
					findings[i].RuntimeProcesses = []string{}
					findings[i].OriginHashes = []string{}
					findings[i].RuntimeObservations = []RuntimeObservation{}
				}
			}
			core, err := BuildGroupCore(context.Background(), findings, GroupInventoryInput(snapshot))
			if err != nil {
				t.Fatal(err)
			}
			if len(core.entries) != 1 || core.entries[0].finding.Packages == nil {
				t.Fatal("runtime grouping must retain the existing nonnil empty package-list contract")
			}
			view, err := FinalizeGroupCore(context.Background(), core, RuntimeGroupInput(snapshot, proofs))
			if err != nil {
				t.Fatal(err)
			}
			f := view.At(0)
			if f.Packages == nil || len(f.Packages) != 0 || f.UnassessedRuntimeIDs == nil || len(f.UnassessedRuntimeIDs) != 0 {
				t.Fatal("finalization collapsed a nonnil empty slice; JSON omitempty would conceal this regression")
			}
			if (f.RuntimeProcesses != nil) != empty || (f.OriginHashes != nil) != empty || (f.RuntimeObservations != nil) != empty {
				t.Fatal("finalization changed nil/empty shape of untouched slices")
			}
		})
	}
	for _, raw := range [][]Finding{nil, {}} {
		core, err := BuildGroupCore(context.Background(), raw, GroupInventory{})
		if err != nil {
			t.Fatal(err)
		}
		view, err := FinalizeGroupCore(context.Background(), core, GroupRuntimeInput{})
		if err != nil {
			t.Fatal(err)
		}
		if got := view.Materialize(); got == nil || len(got) != 0 {
			t.Fatal("empty findings must retain the nonnil empty exported result")
		}
	}
}

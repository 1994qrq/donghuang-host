package vuln

import (
	"encoding/json"
	"reflect"
	"sync"
	"testing"

	"donghuang/internal/inventory"
)

var groupOwnedFields = []string{"AssetIDs", "Aliases", "EvidenceIDs", "References", "Conditions", "CoverageIDs", "RuntimeTargetKeys", "RuntimeComponentIDs", "PendingRuntimeProcesses", "DirectAssetIDs", "IndirectAssetIDs"}

func groupSpareCapacity[T any](value T) []T {
	values := []T{value, value, value, value}
	return values[:1]
}

// Include spare capacity: an append into a borrowed source array is a mutation
// even when the original visible slice length has not changed.
func groupBackingSnapshot(raw []Finding) []byte {
	values := []any{raw}
	for i := range raw {
		row := reflect.ValueOf(raw[i])
		for _, field := range groupOwnedFields {
			value := row.FieldByName(field)
			values = append(values, value.Slice(0, value.Cap()).Interface())
		}
	}
	data, _ := json.Marshal(values)
	return data
}

func TestGroupMergesOwnOutputSlicesAndNeverBorrowSourceCapacity(t *testing.T) {
	if data, err := json.Marshal(GroupFindings(nil, inventory.Snapshot{})); err != nil || string(data) != "[]" {
		t.Fatal(string(data), err)
	}
	for _, mode := range []string{"ubuntu", "recent_ai", "osv_current_carrier", "ubuntu_first_empty"} {
		t.Run(mode, func(t *testing.T) {
			s := inventory.Snapshot{Packages: []inventory.Package{{Name: "pkg-a", Source: "fixture-source (1)", Version: "1"}, {Name: "pkg-b", Source: "fixture-source (1)", Version: "1"}}, Assets: []inventory.Asset{{
				ID: "current-asset", Protocol: "tcp", BindScope: "all_interfaces",
				Packages:     []inventory.Package{{Name: "pkg-a", Source: "fixture-source (1)", Version: "1"}, {Name: "pkg-b", Source: "fixture-source (1)", Version: "1"}},
				Dependencies: []inventory.Dependency{{Name: "fixture-source", Ecosystem: "npm", Version: "1", VersionKind: "installed"}},
			}}}
			raw := make([]Finding, 3)
			for i, id := range []string{"first", "second", "third"} {
				f := Finding{ID: id, Path: mode, Ecosystem: "ubuntu", SourcePackage: "fixture-source", Component: "pkg-" + string(rune('a'+i)), Vulnerability: "CVE-fixture", Installed: "1", Status: "affected", Severity: "high",
					AssetIDs: groupSpareCapacity("current-asset"), Aliases: groupSpareCapacity(id), EvidenceIDs: groupSpareCapacity("evidence-" + id),
					References: groupSpareCapacity(Reference{URL: "https://example.invalid/" + id}), Conditions: groupSpareCapacity(Condition{Status: "unknown"}),
					CoverageIDs: groupSpareCapacity("coverage-" + id), RuntimeTargetKeys: groupSpareCapacity("target-" + id), RuntimeComponentIDs: groupSpareCapacity("runtime-" + id),
					PendingRuntimeProcesses: groupSpareCapacity(RuntimeObservation{Process: id, Version: "1", TargetKey: "target-" + id}),
					DirectAssetIDs:          groupSpareCapacity("old-direct-" + id), IndirectAssetIDs: groupSpareCapacity("old-indirect-" + id),
				}
				if mode == "recent_ai" {
					f.Component, f.SourcePackage = "fixture-source", ""
				}
				if mode == "osv_current_carrier" {
					f.Path, f.Ecosystem, f.Component, f.AssetIDs = "osv", "npm", "fixture-source", groupSpareCapacity("old-asset")
				}
				if mode == "ubuntu_first_empty" {
					f.Path = "ubuntu"
					if i == 0 {
						for _, field := range groupOwnedFields {
							value := reflect.ValueOf(&f).Elem().FieldByName(field)
							value.Set(reflect.Zero(value.Type()))
						}
					}
				}
				raw[i] = f
			}
			before := string(groupBackingSnapshot(raw))
			stop := make(chan struct{})
			var reader sync.WaitGroup
			reader.Add(1)
			go func() {
				defer reader.Done()
				for {
					select {
					case <-stop:
						return
					default:
						_ = groupBackingSnapshot(raw)
					}
				}
			}()
			for n := 0; n < 8; n++ {
				out := GroupFindings(raw, s)
				if len(out) != 1 {
					close(stop)
					reader.Wait()
					t.Fatal("expected merged group", len(out))
				}
				for _, field := range groupOwnedFields {
					value := reflect.ValueOf(&out[0]).Elem().FieldByName(field)
					if value.Len() > 0 {
						value.Index(0).Set(reflect.Zero(value.Index(0).Type()))
					}
					value.Set(reflect.Append(value, reflect.Zero(value.Type().Elem())))
				}
			}
			close(stop)
			reader.Wait()
			if string(groupBackingSnapshot(raw)) != before {
				t.Fatal("group merge or output mutation changed raw finding backing arrays")
			}
		})
	}
}

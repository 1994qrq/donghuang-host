package vuln

import (
	"strings"

	"donghuang/internal/inventory"
)

// scanEvidence remembers answers about one inventory for the length of a pass.
// Thousands of advisories ask about the same few hundred packages, and each
// answer walks every service on the host.
type scanEvidence struct {
	inventory    inventory.Snapshot
	observations map[string][]RuntimeObservation
	targets      map[string][]string
	proofs       map[string]string
}

func newScanEvidence(s inventory.Snapshot) *scanEvidence {
	return &scanEvidence{inventory: s, observations: map[string][]RuntimeObservation{}, targets: map[string][]string{}, proofs: map[string]string{}}
}

// An application or a separately installed runtime is its own subject. Every
// other finding is answered from the listed fields alone.
func ownSubject(f *Finding) bool {
	return f.AppInstallationID != "" || f.Path == "alinux_kernel" || f.Path == "upstream_runtime" && len(f.RuntimeComponentIDs) > 0
}

// runtimeObservations returns a list callers must not modify in place.
func (e *scanEvidence) runtimeObservations(f *Finding) []RuntimeObservation {
	if ownSubject(f) {
		return runtimeObservations(e.inventory, *f)
	}
	if len(f.AssetIDs) == 0 {
		return []RuntimeObservation{}
	}
	key := strings.Join(append([]string{f.Path, f.Ecosystem, f.Component, f.Installed, f.Architecture}, f.AssetIDs...), "\x00")
	values, ok := e.observations[key]
	if !ok {
		values = runtimeObservations(e.inventory, *f)
		values = values[:len(values):len(values)]
		e.observations[key] = values
	}
	return values
}

// targetKeys returns a list callers must not modify in place.
func (e *scanEvidence) targetKeys(f *Finding) []string {
	if ownSubject(f) {
		return findingTargetKeys(e.inventory, *f)
	}
	if len(f.AssetIDs) == 0 {
		return []string{}
	}
	key := strings.Join(f.AssetIDs, "\x00")
	values, ok := e.targets[key]
	if !ok {
		values = shared(findingTargetKeys(e.inventory, *f))
		e.targets[key] = values
	}
	return values
}

func (e *scanEvidence) runtimeProof(name, architecture string) string {
	key := name + "\x00" + architecture
	proof, ok := e.proofs[key]
	if !ok {
		proof = inventory.PackageRuntimeProof(e.inventory, name, architecture)
		e.proofs[key] = proof
	}
	return proof
}

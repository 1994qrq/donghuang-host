package hostagent

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
)

// Normalize only known collection clocks and their derived fingerprint. The
// original bytes are always written; live snapshots/proof IDs are never changed.
// UseNumber preserves integer identity (including values larger than 2^53).
// Process/member identity, versions, profiles, coverage failures and all unknown
// fields remain in the digest. Loaded inventory is marked stale on restart.
func inventoryPersistenceDigest(raw []byte) ([32]byte, error) {
	var root map[string]any
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if err := d.Decode(&root); err != nil {
		return [32]byte{}, err
	}
	delete(root, "collected_at")
	delete(root, "duration_ms")
	delete(root, "fingerprint")
	object := func(v any) map[string]any { m, _ := v.(map[string]any); return m }
	array := func(v any) []any { a, _ := v.([]any); return a }
	if sweep := object(root["process_sweep"]); sweep != nil {
		delete(sweep, "started_at")
		delete(sweep, "ended_at")
		delete(sweep, "evidence_id") // ID embeds these two clocks
	}
	for _, v := range array(root["assets"]) {
		asset := object(v)
		delete(object(asset["listener_identity"]), "application_observed_at")
		for _, p := range array(asset["processes"]) {
			delete(object(object(p)["source_runtime"]), "verified_at")
		}
	}
	for _, v := range array(root["runtime_components"]) {
		component := object(v)
		for _, key := range []string{"builds", "disk_builds"} {
			for _, b := range array(component[key]) {
				delete(object(b), "checked_at")
			}
		}
	}
	for _, v := range array(root["app_environments"]) {
		delete(object(v), "collected_at")
	}
	h := sha256.New()
	if err := json.NewEncoder(h).Encode(root); err != nil {
		return [32]byte{}, err
	}
	var digest [32]byte
	copy(digest[:], h.Sum(nil))
	return digest, nil
}

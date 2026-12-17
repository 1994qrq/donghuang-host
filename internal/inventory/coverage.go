package inventory

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"
	"strconv"
	"strings"
)

// RuntimeProcessKey is compatible with the identity stored by the vulnerability
// scanner. It identifies an execution instance, not just a reusable PID.
func RuntimeProcessKey(p Process) string {
	b, _ := json.Marshal([]string{strconv.Itoa(p.PID), p.StartTicks, strings.TrimSuffix(p.Executable, " (deleted)")})
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:16])
}

// Liveness does not depend on an executable pathname: renaming a running
// executable must not make its old process look terminated. An exec with the
// same PID/start remains conservatively alive until independent code proof.
func RuntimeLivenessKey(p Process, bootID string) string {
	if p.PID <= 0 || p.StartTicks == "" || bootID == "" {
		return ""
	}
	return digest("process-liveness-v1", bootID, strconv.Itoa(p.PID), p.StartTicks)
}

// CollectionComplete distinguishes unrelated partial collectors. Legacy snapshots
// can supply a positive result only when the entire collection was ready.
func CollectionComplete(s Snapshot, scopes ...string) bool {
	for _, scope := range scopes {
		if state, ok := s.CollectionStatus[scope]; ok {
			if state != "complete" {
				return false
			}
		} else if s.Status != "ready" {
			return false
		}
	}
	return s.Status != "error"
}

// TargetKeys survive PID/socket replacement while binding the service and
// installation. Only hashes are exposed in verification receipts.
func TargetKeys(s Snapshot, ids []string) []string {
	wanted, keys := map[string]bool{}, map[string]bool{}
	for _, id := range ids {
		wanted[id] = true
	}
	for _, a := range s.Assets {
		if !wanted[a.ID] {
			continue
		}
		for _, p := range a.Processes {
			if p.Executable == "" {
				continue
			}
			bind := p.Unit
			if bind == "" {
				bind = a.Protocol + "/" + a.Address + "/" + strconv.Itoa(int(a.Port))
			}
			parts := []string{"target-v1", a.Namespace, bind, strings.TrimSuffix(p.Executable, " (deleted)"), p.WorkingDirectory, a.Protocol, a.Address, strconv.Itoa(int(a.Port))}
			if scope := p.ExecutionScope; scope != nil && (!scope.HostDerived() || !p.HostExecutable) {
				parts[0] = "target-v2"
				parts = append(parts, scope.ID, scope.Kind)
			}
			keys[digest(parts...)] = true
		}
	}
	out := []string{}
	for key := range keys {
		out = append(out, key)
	}
	sort.Strings(out)
	return out
}

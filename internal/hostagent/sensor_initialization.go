package hostagent

import "time"

// This one-use proof describes the exact root that the constructor persisted
// and then published. It never retains the root's large backing arrays and
// cannot be reconstructed from a later/current generation or a successful read.
// Access is under a.mu (and processMu in InitSensors).
type sensorInitializationProof struct {
	generation, revision uint64
	configDigest         string
	persistedAt          time.Time
}

func newSensorInitializationProof(state State, generation uint64, persistedAt time.Time) *sensorInitializationProof {
	// stateCopyLocked normalizes nil Events/Alerts to non-nil empty arrays.
	// These two fields are not omitempty: null and [] have different disk bytes.
	// Other clone normalizations already ran in NewWithConfig or are omitted
	// when empty. Differential fixtures exercise these shapes; a separate schema
	// guard requires stateCopyLocked to account for every top-level State field.
	if !state.Sensors.Initialized || state.Events == nil || state.Alerts == nil || generation == 0 || persistedAt.IsZero() {
		return nil
	}
	return &sensorInitializationProof{generation: generation, revision: state.ConfigRevision, configDigest: state.ConfigDigest, persistedAt: persistedAt.Round(0)}
}

func (a *Agent) consumeSensorInitializationProofLocked(now time.Time) (time.Time, bool) {
	proof := a.sensorInitProof
	a.sensorInitProof = nil // A failed first attempt cannot authorize a later one.
	if proof == nil || !a.status.StorageOK || !a.state.Sensors.Initialized || a.pendingState != nil || a.pendingCursor != "" ||
		a.readStateGeneration != proof.generation || a.revision != proof.revision ||
		a.state.ConfigRevision != proof.revision || a.state.ConfigDigest != proof.configDigest ||
		hostConfigDigest(a.config) != proof.configDigest || now.Round(0).Before(proof.persistedAt) {
		return time.Time{}, false
	}
	return proof.persistedAt, true
}

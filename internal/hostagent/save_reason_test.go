package hostagent

import "time"

func (a *Agent) persist(s State) error { return a.persistFor(saveOther, s) }
func (a *Agent) commitEvidence(s State, now time.Time) error {
	return a.commitEvidenceFor(saveOther, s, now)
}
func persistHostState(path string, s State, m *persistenceMetrics, ops statePersistOps) error {
	return persistHostStateFor(saveOther, path, s, m, ops)
}

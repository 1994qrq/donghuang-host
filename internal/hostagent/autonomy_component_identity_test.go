package hostagent

import (
	"slices"
	"testing"
	"time"

	"donghuang/internal/inventory"
	"donghuang/internal/vuln"
)

func duplicateInstallationFixture() (inventory.Snapshot, []vuln.Finding) {
	dep := inventory.AppDependency{ID: "host-install", Name: "imagecodec", NormalizedName: "imagecodec", Version: "1.0", Ecosystem: "PyPI", Path: "/opt/example/lib/site-packages", MetadataPath: "/opt/example/lib/site-packages/imagecodec.dist-info/METADATA", Origin: "index_unspecified", State: "collected", EvidenceID: "same-metadata-bytes"}
	host := inventory.AppEnvironment{ID: "host-environment", HostKey: "host-key", ScopeKind: "host", ScopeID: "host-scope", Path: dep.Path, DirectoryIdentity: "device/inode", Dependencies: []inventory.AppDependency{dep}}
	derived := host
	derived.ID, derived.ScopeKind, derived.ScopeID = "derived-environment", "host_derived", "private-mount-scope"
	dep.ID = "derived-install"
	derived.Dependencies = []inventory.AppDependency{dep}
	f := vuln.Finding{ID: "host-finding", Vulnerability: "TEST-advisory", Component: "imagecodec", Ecosystem: "PyPI", Installed: "1.0", Fixed: "1.1", AppInstallationID: "host-install", AppInstallationPath: dep.Path, Status: "suspected", Severity: "high", ReasonCode: "app_metadata_match"}
	g := f
	g.ID, g.AppInstallationID = "derived-finding", "derived-install"
	return inventory.Snapshot{Status: "ready", CollectedAt: time.Now(), AppEnvironments: []inventory.AppEnvironment{host, derived}}, []vuln.Finding{g, f}
}

func componentFixtureTasks(a *Agent) map[string]autonomyTask {
	out := map[string]autonomyTask{}
	a.componentTasksLocked(time.Now(), out, nil)
	return out
}

func TestComponentProvenDuplicateInstallationSharesInvestigation(t *testing.T) {
	s, rows := duplicateInstallationFixture()
	a := &Agent{inventory: s}
	a.vulnState.Findings = rows[1:]
	base := componentFixtureTasks(a)
	id := componentID(&rows[1])
	before := base[id]
	a.vulnState.Findings = rows
	after := componentFixtureTasks(a)
	if len(after) != 1 || after[id].Component.Total != 1 || after[id].Fingerprint != before.Fingerprint {
		t.Fatal("identical physical metadata changed task/fingerprint", after)
	}
	aliases := componentTaskAliases(s)
	if aliasedInvestigationGroup(componentID(&rows[0]), aliases) != aliasedInvestigationGroup(id, aliases) {
		t.Fatal("history did not share the same proven identity")
	}
	// Distinct runtime exposure on an alias is meaningful, even for one install.
	a.vulnState.Findings[0].DirectAssetIDs = []string{"another-listener"}
	after = componentFixtureTasks(a)
	if after[id].Component.Total != 2 || after[id].Fingerprint == before.Fingerprint {
		t.Fatal("coalescing hid different exposure evidence")
	}
}

func TestComponentSameNameOrPathDoesNotProveSharedInstallation(t *testing.T) {
	for _, fault := range []string{"foreign", "host", "directory", "metadata", "version", "missing_identity"} {
		t.Run(fault, func(t *testing.T) {
			s, rows := duplicateInstallationFixture()
			e := &s.AppEnvironments[1]
			switch fault {
			case "foreign":
				e.ScopeKind = "foreign"
			case "host":
				e.HostKey = "another-host"
			case "directory":
				e.DirectoryIdentity = "another/inode"
			case "metadata":
				e.Dependencies[0].EvidenceID = "different-bytes"
			case "version":
				e.Dependencies[0].Version = "2.0"
			case "missing_identity":
				e.DirectoryIdentity = ""
			}
			a := &Agent{inventory: s}
			a.vulnState.Findings = rows
			if len(componentFixtureTasks(a)) != 2 {
				t.Fatal("independent installations collapsed", fault)
			}
		})
	}
}

func TestComponentMissingEvidenceKeepsInspectedHistoryOutsideWindow(t *testing.T) {
	a, p, control := hostAllInTestAgent(t)
	s, rows := duplicateInstallationFixture()
	a.inventory, a.vulnState.Findings = s, rows
	now := time.Now().UTC()
	a.reconcileAutonomyTasksLocked(now)
	id := componentID(&rows[1])
	index := slices.IndexFunc(a.autonomy.Tasks, func(task autonomyTask) bool { return task.ID == id })
	if index < 0 {
		t.Fatal("component not queued")
	}
	old := a.autonomy.Tasks[index]
	old.State, old.LastCaseID, old.LastChecked, old.Retries = "incomplete", "prior-case", now, 2
	a.autonomy.TaskHistory[id] = taskHistory(old)
	a.autonomy.Tasks = nil // the bounded display window rotated away from it
	for i := range a.vulnState.Findings {
		a.vulnState.Findings[i].Status, a.vulnState.Findings[i].ReasonCode = "unknown", "feed_unavailable"
	}
	a.vulnEvidenceGeneration++
	a.reconcileAutonomyTasksLocked(now.Add(time.Minute))
	index = slices.IndexFunc(a.autonomy.Tasks, func(task autonomyTask) bool { return task.ID == id })
	waiting := a.autonomy.Tasks[index]
	if !waiting.WaitingEvidence || waiting.State != "waiting_evidence" || eligibleAutonomyTask(waiting, now.Add(24*time.Hour)) {
		t.Fatal(waiting)
	}
	if h := a.autonomy.TaskHistory[id]; h.Fingerprint != old.Fingerprint || h.Retries != 2 || h.LastCaseID != "prior-case" {
		t.Fatal("outage erased investigation memory", h)
	}
	a.autonomy.Tasks = []autonomyTask{waiting}
	a.scheduleHostAutonomyLocked(control, p, now.Add(2*time.Minute), true)
	if len(a.autonomy.Cases) != 0 || len(a.autonomy.Reservations) != 0 {
		t.Fatal("waiting evidence started a model case")
	}
	// Evidence recovery does not reset retry counters or claim the problem fixed.
	for i := range a.vulnState.Findings {
		a.vulnState.Findings[i].Status, a.vulnState.Findings[i].ReasonCode = "suspected", "app_metadata_match"
	}
	a.vulnEvidenceGeneration++
	a.reconcileAutonomyTasksLocked(now.Add(3 * time.Minute))
	index = slices.IndexFunc(a.autonomy.Tasks, func(task autonomyTask) bool { return task.ID == id })
	restored := a.autonomy.Tasks[index]
	if restored.State != "incomplete" || restored.Retries != 2 || eligibleAutonomyTask(restored, now.Add(24*time.Hour)) {
		t.Fatal(restored)
	}
}

func TestComponentFreshCriticalFindingSurvivesPartialSourceGap(t *testing.T) {
	s, rows := duplicateInstallationFixture()
	a := &Agent{inventory: s}
	a.vulnState.Findings = rows[1:]
	a.vulnState.Findings[0].Status, a.vulnState.Findings[0].ReasonCode = "unknown", "feed_unavailable"
	fresh := rows[1]
	fresh.ID, fresh.Vulnerability, fresh.Status, fresh.ReasonCode, fresh.Severity = "new", "TEST-new", "suspected", "app_metadata_match", "critical"
	a.vulnState.Findings = append(a.vulnState.Findings, fresh)
	for _, task := range componentFixtureTasks(a) {
		if task.WaitingEvidence || !eligibleAutonomyTask(task, time.Now()) {
			t.Fatal("new verified risk hidden by unrelated missing source", task)
		}
	}
}

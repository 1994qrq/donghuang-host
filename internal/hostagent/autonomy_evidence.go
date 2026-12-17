package hostagent

import (
	"slices"
	"strings"
	"time"
)

// Native collectors create this typed value before redaction. It is never
// parsed from model-visible text, arbitrary JSON fields or alias placeholders.
// runCheckContext removes the private carrier before any model serialization.
const executionFactsKey = "_native_execution_facts"

type checkExecutionFacts struct {
	Sources      []string        `json:"sources,omitempty"`
	Ports        []uint16        `json:"ports,omitempty"`
	AssetIDs     []string        `json:"asset_ids,omitempty"`
	EventIDs     []string        `json:"event_ids,omitempty"`
	Paths        []string        `json:"paths,omitempty"`
	ContainerIDs []string        `json:"container_ids,omitempty"`
	HostChecks   []string        `json:"host_checks,omitempty"`
	Unit         string          `json:"unit,omitempty"`
	Exists       *bool           `json:"exists,omitempty"`
	Running      *bool           `json:"running,omitempty"`
	PID          int             `json:"pid,omitempty"`
	StartTicks   string          `json:"start_ticks,omitempty"`
	Executable   string          `json:"executable,omitempty"`
	Packages     []RepairPackage `json:"packages,omitempty"`
}

func nativeFacts(result map[string]any, facts *checkExecutionFacts) map[string]any {
	result[executionFactsKey] = facts
	return result
}

func deriveCheckExecutionFacts(_ string, result map[string]any, _ *aliaser) *checkExecutionFacts {
	f, _ := result[executionFactsKey].(*checkExecutionFacts)
	delete(result, executionFactsKey)
	return f
}

func factBool(v bool) *bool { return &v }

// A successful lookup establishes coverage only for an intersecting native
// target. An unrelated lookup or evidence from before this case is incomplete.
func (a *Agent) hostTaskEvidence(x autonomyCase, checks []ChatCheck, now time.Time) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	valid := []ChatCheck{}
	for _, check := range checks {
		if check.ExecutionFacts != nil && !check.Failed && !check.Running && check.Result != "" && !check.ObservedAt.IsZero() && !check.ObservedAt.Before(x.Created) && !check.ObservedAt.After(now) && now.Sub(check.ObservedAt) <= time.Hour {
			valid = append(valid, check)
		}
	}
	// Asset links are context, not evidence that a vulnerability's component
	// or applicability was checked. Every finding in this small batch needs an
	// exact observed component version; a global listeners lookup cannot pass.
	vulnerabilityRefs := 0
	for _, ref := range x.Refs {
		if ref.Kind != "vulnerability" {
			continue
		}
		vulnerabilityRefs++
		matched := false
		for _, finding := range a.vulnState.Findings {
			if finding.ID != ref.ID {
				continue
			}
			if strings.TrimSpace(finding.Component) == "" || strings.TrimSpace(finding.Installed) == "" {
				return false
			}
			for _, check := range valid {
				for _, pkg := range check.ExecutionFacts.Packages {
					if pkg.Name == finding.Component && pkg.InstalledVersion == finding.Installed {
						matched = true
					}
				}
			}
		}
		if !matched {
			return false
		}
	}
	if vulnerabilityRefs > 0 {
		return true
	}
	for _, check := range valid {
		f := check.ExecutionFacts
		if f == nil || check.Failed || check.Running || check.Result == "" || check.ObservedAt.IsZero() || check.ObservedAt.Before(x.Created) || check.ObservedAt.After(now) || now.Sub(check.ObservedAt) > time.Hour {
			continue
		}
		for _, ref := range x.Refs {
			switch ref.Kind {
			case "asset":
				if slices.Contains(f.AssetIDs, ref.ID) {
					return true
				}
				for _, asset := range a.inventory.Assets {
					if asset.ID != ref.ID {
						continue
					}
					for _, proc := range asset.Processes {
						if f.Unit != "" && f.Unit == proc.Unit && f.Exists != nil && *f.Exists || f.PID > 1 && f.PID == proc.PID && f.Executable == strings.TrimSuffix(proc.Executable, " (deleted)") {
							return true
						}
					}
				}
			case "alert":
				for _, alert := range a.state.Alerts {
					if alert.ID != ref.ID {
						continue
					}
					for _, id := range alert.Evidence {
						if slices.Contains(f.EventIDs, id) {
							return true
						}
					}
				}
			case "vulnerability":
				for _, finding := range a.vulnState.Findings {
					if finding.ID != ref.ID {
						continue
					}
					for _, pkg := range f.Packages {
						if pkg.Name == finding.Component && pkg.InstalledVersion == finding.Installed {
							return true
						}
					}
				}
			case "host":
				switch x.TaskID {
				case "host:scheduled":
					if slices.Contains(f.HostChecks, "scheduled") {
						return true
					}
				case "host:processes":
					if slices.Contains(f.HostChecks, "processes") || f.PID > 1 {
						return true
					}
				case "host:accounts":
					if slices.Contains(f.HostChecks, "accounts") {
						return true
					}
				default:
					if strings.HasPrefix(x.TaskID, "packages:") {
						for _, task := range a.autonomy.Tasks {
							if task.ID != x.TaskID {
								continue
							}
							for _, pkg := range f.Packages {
								if slices.Contains(task.Hints, pkg.Name+"="+pkg.InstalledVersion) {
									return true
								}
							}
						}
					}
				}
			}
		}
	}
	return false
}

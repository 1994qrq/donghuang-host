package intelligence

import (
	"encoding/json"
	"slices"
	"sort"
)

// Pointers distinguish a missing provider declaration from an explicit false.
type ReasoningCapability struct {
	Supported         *bool    `json:"supported,omitempty"`
	Levels            []string `json:"levels,omitempty"`
	UnsupportedLevels []string `json:"unsupported_levels,omitempty"`
	Adaptive          *bool    `json:"adaptive,omitempty"`
}

// Optional metadata is decoded separately: a gateway extension with a
// different schema must never stop the operator fetching the model IDs.
type catalogModel struct {
	ID           string          `json:"id"`
	Capabilities json.RawMessage `json:"capabilities"`
	Efforts      json.RawMessage `json:"supported_reasoning_efforts"`
	Levels       json.RawMessage `json:"supported_reasoning_levels"`
	EffortLevels json.RawMessage `json:"reasoning_effort_levels"`
}

func (m catalogModel) reasoning(protocol string) (ReasoningCapability, bool) {
	type support struct {
		Supported *bool `json:"supported"`
	}
	var caps struct {
		Effort   json.RawMessage `json:"effort"`
		Thinking json.RawMessage `json:"thinking"`
	}
	var out ReasoningCapability
	names := map[string]bool{}
	for _, raw := range []json.RawMessage{m.Efforts, m.Levels, m.EffortLevels} {
		var list []json.RawMessage
		if json.Unmarshal(raw, &list) != nil {
			continue
		}
		for _, entry := range list {
			var id string
			if json.Unmarshal(entry, &id) != nil {
				var obj struct {
					Effort string `json:"effort"`
				}
				if json.Unmarshal(entry, &obj) != nil {
					continue
				}
				id = obj.Effort
			}
			if effortID.MatchString(id) {
				names[id] = true
			}
		}
	}
	if json.Unmarshal(m.Capabilities, &caps) == nil {
		var thinking struct {
			Types struct {
				Adaptive support `json:"adaptive"`
			} `json:"types"`
		}
		if protocol == ProtocolAnthropic && json.Unmarshal(caps.Thinking, &thinking) == nil {
			out.Adaptive = thinking.Types.Adaptive.Supported
		}
		var effort map[string]json.RawMessage
		_ = json.Unmarshal(caps.Effort, &effort)
		var supported *bool
		if json.Unmarshal(effort["supported"], &supported) == nil {
			out.Supported = supported
		}
		for name, raw := range effort {
			if name == "supported" || !effortID.MatchString(name) {
				continue
			}
			var level support
			if json.Unmarshal(raw, &level) == nil && level.Supported != nil {
				names[name] = *level.Supported
			}
		}
	}
	for name, supported := range names {
		if !supported {
			out.UnsupportedLevels = append(out.UnsupportedLevels, name)
		} else if out.Supported == nil || *out.Supported {
			out.Levels = append(out.Levels, name)
		}
	}
	ordered := func(values []string) []string {
		order := []string{"none", "minimal", "low", "medium", "high", "xhigh", "max", "ultra"}
		sort.Slice(values, func(i, j int) bool {
			a, b := slices.Index(order, values[i]), slices.Index(order, values[j])
			if a == b {
				return values[i] < values[j]
			}
			return a != -1 && (b == -1 || a < b)
		})
		return values[:min(32, len(values))]
	}
	out.Levels, out.UnsupportedLevels = ordered(out.Levels), ordered(out.UnsupportedLevels)
	return out, out.Supported != nil || out.Adaptive != nil || len(out.Levels)+len(out.UnsupportedLevels) > 0
}

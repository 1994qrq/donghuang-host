package vuln

import (
	"encoding/json"
	"strings"
)

type nvdConfiguration struct {
	Nodes    []nvdNode `json:"nodes"`
	Operator string    `json:"operator"`
	Negate   bool      `json:"negate"`
	raw      string
}

func (c *nvdConfiguration) UnmarshalJSON(data []byte) error {
	type plain nvdConfiguration
	var value plain
	if err := json.Unmarshal(data, &value); err != nil {
		return err
	}
	*c = nvdConfiguration(value)
	c.raw = string(data)
	return nil
}

func runtimeNVDRange(r UpstreamRange, component string) (UpstreamRange, bool) {
	if component != "nodejs" {
		valid := (r.Lower != "" || r.Upper != "") && (r.Lower == "" || upstreamRelease.MatchString(r.Lower)) && (r.Upper == "" || upstreamRelease.MatchString(r.Upper))
		if r.Lower != "" && r.Upper != "" {
			valid = valid && (CompareDeb(r.Lower, r.Upper) < 0 || r.Lower == r.Upper && r.LowerInclusive && r.UpperInclusive)
		}
		return r, valid
	}
	// A partial inclusive upper may denote an entire minor line. Do not turn
	// that ambiguous boundary into a proof excluding later patch releases.
	if r.UpperInclusive && len(strings.Split(r.Upper, ".")) == 2 {
		return r, false
	}
	normalize := func(v string) (string, bool) {
		if v == "" {
			return "", true
		}
		if len(strings.Split(v, ".")) == 2 {
			v += ".0"
		}
		parsed, ok := parseNodeRelease(v)
		return parsed.String(), ok
	}
	var ok bool
	if r.Lower, ok = normalize(r.Lower); !ok {
		return r, false
	}
	if r.Upper, ok = normalize(r.Upper); !ok {
		return r, false
	}
	if r.Lower == "" && r.Upper == "" {
		return r, false
	}
	if r.Lower != "" && r.Upper != "" && (CompareDeb(r.Lower, r.Upper) > 0 || r.Lower == r.Upper && (!r.LowerInclusive || !r.UpperInclusive)) {
		return r, false
	}
	return r, true
}

// For the ambiguous inclusive x.y upper, <=x.y.0 is a subset under either
// interpretation. A hit can preserve a risk assertion; a miss proves nothing.
func nodePartialUpperDefiniteHit(r UpstreamRange, version string) bool {
	if !r.UpperInclusive || len(strings.Split(r.Upper, ".")) != 2 {
		return false
	}
	r.Upper += ".0"
	parsed, valid := runtimeNVDRange(r, "nodejs")
	return valid && parsed.contains(version)
}

// Expanding non-version qualifiers is safe only for disproving a positive
// version constraint. Never do this through a negation or unknown operator.
// This receipt clears a version conflict, not a vendor repair verdict by itself.
func nodeVersionScopeExcluded(nodes []nvdNode, version string) (seen, safe bool) {
	safe = true
	for _, node := range nodes {
		if node.Negate || node.Operator != "" && node.Operator != "OR" && node.Operator != "AND" {
			return false, false
		}
		for _, match := range node.Matches {
			p := strings.Split(match.Criteria, ":")
			if len(p) < 5 || p[2] != "a" || p[3]+":"+p[4] != runtimeProducts["nodejs"] || !match.Vulnerable {
				continue
			}
			if len(p) != 13 {
				return false, false
			}
			for i := 6; i < 13; i++ {
				p[i] = "*"
			}
			copy := match
			copy.Criteria = strings.Join(p, ":")
			ranges, _ := nvdRanges([]nvdNode{{Matches: []nvdMatch{copy}}}, "nodejs", "", Source{})
			if len(ranges) == 0 {
				return false, false
			}
			seen = true
			for _, raw := range ranges {
				r, ok := runtimeNVDRange(raw, "nodejs")
				if !ok {
					return false, false
				}
				safe = safe && !r.contains(version)
			}
		}
		for _, children := range [][]nvdNode{node.Children, node.Nodes} {
			if len(children) == 0 {
				continue
			}
			has, excluded := nodeVersionScopeExcluded(children, version)
			seen = seen || has
			safe = safe && excluded
		}
	}
	return seen, safe
}

func nvdConfigurationReferences(configurations []nvdConfiguration, rawURL string, src Source) []Reference {
	out := []Reference{}
	for _, c := range configurations {
		if c.raw != "" {
			out = append(out, Reference{URL: rawURL, Title: "本轮 NVD 原始适用条件（保留版本及布尔约束）", Excerpt: clip(c.raw, 6000), SHA256: src.SHA256, Retrieved: src.Retrieved})
			if len(out) >= 4 {
				break
			}
		}
	}
	return out
}

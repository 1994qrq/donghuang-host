package vuln

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"sort"
	"strings"
)

type osvEvent struct {
	Introduced   string `json:"introduced,omitempty"`
	Fixed        string `json:"fixed,omitempty"`
	LastAffected string `json:"last_affected,omitempty"`
	Limit        string `json:"limit,omitempty"`
}

func (e *osvEvent) UnmarshalJSON(data []byte) error {
	d := json.NewDecoder(bytes.NewReader(data))
	start, err := d.Token()
	if err != nil || start != json.Delim('{') {
		return errors.New("OSV event must be an object")
	}
	key, err := d.Token()
	if err != nil {
		return err
	}
	k, ok := key.(string)
	if !ok {
		return errors.New("invalid event key")
	}
	var v string
	if err = d.Decode(&v); err != nil {
		return err
	}
	if d.More() {
		return errors.New("OSV event must have exactly one key, without duplicates")
	}
	end, err := d.Token()
	if err != nil || end != json.Delim('}') {
		return errors.New("invalid event end")
	}
	if _, err = d.Token(); err != io.EOF {
		return errors.New("trailing event data")
	}
	*e = osvEvent{}
	if v == "" || len(v) > 200 {
		return errors.New("invalid OSV version event")
	}
	switch k {
	case "introduced":
		e.Introduced = v
	case "fixed":
		e.Fixed = v
	case "last_affected":
		e.LastAffected = v
	case "limit":
		e.Limit = v
	default:
		return errors.New("unknown OSV event")
	}
	return nil
}

func appVersionCompare(ecosystem, a, b string) (int, bool) {
	if ecosystem == "npm" {
		return compareSemver(a, b)
	}
	if ecosystem == "PyPI" {
		return comparePythonVersion(a, b)
	}
	return 0, false
}

func normalizeOSVName(ecosystem, name string) string {
	if ecosystem != "PyPI" {
		return name
	}
	return strings.Join(strings.FieldsFunc(strings.ToLower(name), func(r rune) bool { return r == '.' || r == '_' || r == '-' }), "-")
}

// OSV's numbered range algorithm: interval union, then the range's limit gate.
// A limit is not a fixed event. Unsupported GIT semantics cannot prove repair.
func osvAppRangeStatus(ecosystem, version string, r osvRange) (string, []string) {
	if ecosystem == "npm" && r.Type != "SEMVER" || ecosystem == "PyPI" && r.Type != "ECOSYSTEM" {
		return "unknown", nil
	}
	if _, ok := appVersionCompare(ecosystem, version, version); !ok {
		return "unknown", nil
	}
	if len(r.Events) == 0 || len(r.Events) > 256 {
		return "unknown", nil
	}
	type point struct{ kind, version string }
	points := []point{}
	limited, belowLimit := false, false
	for _, e := range r.Events {
		count := 0
		for _, v := range []string{e.Introduced, e.Fixed, e.LastAffected, e.Limit} {
			if v != "" {
				count++
			}
		}
		if count != 1 {
			return "unknown", nil
		}
		if e.Limit != "" {
			limited = true
			if e.Limit == "*" {
				belowLimit = true
				continue
			}
			cmp, ok := appVersionCompare(ecosystem, version, e.Limit)
			if !ok {
				return "unknown", nil
			}
			belowLimit = belowLimit || cmp < 0
			continue
		}
		p := point{"introduced", e.Introduced}
		if e.Fixed != "" {
			p = point{"fixed", e.Fixed}
		}
		if e.LastAffected != "" {
			p = point{"last_affected", e.LastAffected}
		}
		if !(p.kind == "introduced" && p.version == "0") {
			if _, ok := appVersionCompare(ecosystem, p.version, p.version); !ok {
				return "unknown", nil
			}
		}
		points = append(points, p)
	}
	if len(points) == 0 {
		return "unknown", nil
	}
	less := func(a, b point) int {
		if a.kind == "introduced" && a.version == "0" {
			if b.kind == "introduced" && b.version == "0" {
				return 0
			}
			return -1
		}
		if b.kind == "introduced" && b.version == "0" {
			return 1
		}
		n, _ := appVersionCompare(ecosystem, a.version, b.version)
		return n
	}
	sort.Slice(points, func(i, j int) bool { return less(points[i], points[j]) < 0 })
	active, hit := false, false
	lower := ""
	fixes := []string{}
	for i, p := range points {
		if i > 0 && less(points[i-1], p) == 0 {
			return "unknown", nil
		}
		if p.kind == "introduced" {
			if active {
				return "unknown", nil
			}
			lower = p.version
			active = true
			continue
		}
		if !active {
			return "unknown", nil
		}
		lo := 1
		if lower != "0" {
			lo, _ = appVersionCompare(ecosystem, version, lower)
		}
		hi, _ := appVersionCompare(ecosystem, version, p.version)
		inside := lo >= 0 && (hi < 0 || p.kind == "last_affected" && hi == 0)
		hit = hit || inside
		if inside && p.kind == "fixed" {
			fixes = appendUnique(fixes, p.version)
		}
		active = false
	}
	if active {
		lo := 1
		if lower != "0" {
			lo, _ = appVersionCompare(ecosystem, version, lower)
		}
		hit = hit || lo >= 0
	}
	if limited && !belowLimit {
		return "not_affected", nil
	}
	if hit {
		return "affected", fixes
	}
	return "not_affected", nil
}

func osvAppStatus(ad osvRecord, ecosystem, name, version string) (string, []string) {
	if ad.Withdrawn != "" {
		return "unknown", nil
	}
	matched, hasRange, unknown, hit := false, false, false, false
	fixes := []string{}
	for _, a := range ad.Affected {
		if a.Package.Ecosystem != ecosystem || normalizeOSVName(ecosystem, a.Package.Name) != normalizeOSVName(ecosystem, name) {
			continue
		}
		matched = true
		if len(a.Versions) > 8192 {
			return "unknown", nil
		}
		for _, v := range a.Versions {
			cmp, ok := appVersionCompare(ecosystem, version, v)
			if !ok {
				unknown = true
			} else if cmp == 0 {
				hit = true
			}
		}
		if len(a.Ranges) == 0 {
			unknown = true
		}
		hasVersionRange := false
		for _, r := range a.Ranges {
			hasVersionRange = hasVersionRange || ecosystem == "npm" && r.Type == "SEMVER" || ecosystem == "PyPI" && r.Type == "ECOSYSTEM"
		}
		for _, r := range a.Ranges {
			// A package version is evaluated with the publisher's explicit version
			// ranges. Parallel GIT metadata describes commits, not this version key.
			if r.Type == "GIT" && hasVersionRange {
				continue
			}
			hasRange = true
			status, targets := osvAppRangeStatus(ecosystem, version, r)
			hit = hit || status == "affected"
			unknown = unknown || status == "unknown"
			for _, f := range targets {
				fixes = appendUnique(fixes, f)
			}
		}
	}
	if hit {
		return "affected", fixes
	}
	if !matched || !hasRange || unknown {
		return "unknown", nil
	}
	return "not_affected", nil
}

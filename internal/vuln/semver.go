package vuln

import (
	"regexp"
	"strings"
)

var semanticVersion = regexp.MustCompile(`^v?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$`)

func numeric(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}
func integerOrder(a, b string) int {
	if len(a) < len(b) {
		return -1
	}
	if len(a) > len(b) {
		return 1
	}
	return strings.Compare(a, b)
}
func compareSemver(a, b string) (int, bool) {
	x, y := semanticVersion.FindStringSubmatch(a), semanticVersion.FindStringSubmatch(b)
	if x == nil || y == nil {
		return 0, false
	}
	for _, m := range [][]string{x, y} {
		for _, p := range strings.Split(m[4], ".") {
			if numeric(p) && len(p) > 1 && p[0] == '0' {
				return 0, false
			}
		}
	}
	for i := 1; i <= 3; i++ {
		if c := integerOrder(x[i], y[i]); c != 0 {
			return c, true
		}
	}
	if x[4] == y[4] {
		return 0, true
	}
	if x[4] == "" {
		return 1, true
	}
	if y[4] == "" {
		return -1, true
	}
	xp, yp := strings.Split(x[4], "."), strings.Split(y[4], ".")
	for i := 0; i < min(len(xp), len(yp)); i++ {
		xn, yn := numeric(xp[i]), numeric(yp[i])
		if xn && !yn {
			return -1, true
		}
		if !xn && yn {
			return 1, true
		}
		c := strings.Compare(xp[i], yp[i])
		if xn && yn {
			c = integerOrder(xp[i], yp[i])
		}
		if c != 0 {
			return c, true
		}
	}
	if len(xp) < len(yp) {
		return -1, true
	}
	return 1, true
}

var versionClause = regexp.MustCompile(`^\s*(<=|>=|<|>|=)?\s*(v?[0-9][0-9A-Za-z.+-]*)\s*$`)

// Only the explicitly supported npm comparison grammar can establish a
// negative. Unsupported/wildcard/ecosystem-specific syntax remains unknown.
func npmRangeStatus(version, expression string) string {
	if _, ok := compareSemver(version, version); !ok || len(expression) > 2000 || expression == "" {
		return "unknown"
	}
	known := true
	for _, branch := range strings.Split(expression, "||") {
		matches, branchKnown := true, true
		for _, clause := range strings.Split(branch, ",") {
			m := versionClause.FindStringSubmatch(clause)
			if m == nil {
				branchKnown = false
				break
			}
			c, ok := compareSemver(version, m[2])
			if !ok {
				branchKnown = false
				break
			}
			hit := false
			switch m[1] {
			case "", "=":
				hit = c == 0
			case "<":
				hit = c < 0
			case "<=":
				hit = c <= 0
			case ">":
				hit = c > 0
			case ">=":
				hit = c >= 0
			}
			matches = matches && hit
		}
		if branchKnown && matches {
			return "affected"
		}
		known = known && branchKnown
	}
	if known {
		return "not_affected"
	}
	return "unknown"
}
func relevantFixes(version string, r osvRange) []string {
	out := []string{}
	active := false
	for _, event := range r.Events {
		if event.Introduced != "" {
			if event.Introduced == "0" {
				active = true
			} else {
				cmp, ok := compareSemver(version, event.Introduced)
				active = ok && cmp >= 0
			}
		}
		if event.Fixed != "" {
			cmp, ok := compareSemver(version, event.Fixed)
			if active && ok && cmp < 0 {
				out = appendUnique(out, event.Fixed)
			}
			active = false
		}
		if event.LastAffected != "" || event.Limit != "" {
			active = false
		}
	}
	return out
}

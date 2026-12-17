package vuln

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

type nodeVersion [3]int64

func parseNodeRelease(s string) (nodeVersion, bool) {
	var v nodeVersion
	p := strings.Split(s, ".")
	if len(p) != 3 {
		return v, false
	}
	for i, x := range p {
		n, e := strconv.ParseInt(x, 10, 32)
		if e != nil || n < 0 || strconv.FormatInt(n, 10) != x {
			return v, false
		}
		v[i] = n
	}
	return v, true
}
func (a nodeVersion) cmp(b nodeVersion) int {
	for i := 0; i < 3; i++ {
		if a[i] < b[i] {
			return -1
		}
		if a[i] > b[i] {
			return 1
		}
	}
	return 0
}
func (v nodeVersion) String() string { return fmt.Sprintf("%d.%d.%d", v[0], v[1], v[2]) }

type nodeConstraint struct {
	op string
	v  nodeVersion
}
type nodeClause []nodeConstraint

var nodeOperatorSpace = regexp.MustCompile(`([<>]=?|=|\^)\s+([0-9])`)

// Only this explicitly implemented subset of the official feed's range grammar
// is accepted. An unknown clause makes the entire expression unknown, including
// when another OR clause happens to match.
func parseNodeRanges(text string) ([]nodeClause, bool) {
	if len(text) > 2048 || strings.TrimSpace(text) == "" {
		return nil, false
	}
	parts := strings.Split(text, "||")
	if len(parts) > 32 {
		return nil, false
	}
	out := []nodeClause{}
	for _, part := range parts {
		tokens := strings.Fields(nodeOperatorSpace.ReplaceAllString(strings.TrimSpace(part), "${1}${2}"))
		if len(tokens) == 0 || len(tokens) > 16 {
			return nil, false
		}
		clause := nodeClause{}
		for _, token := range tokens {
			if token == "*" || token == "x" {
				clause = append(clause, nodeConstraint{">=", nodeVersion{}})
				continue
			}
			if strings.HasSuffix(token, ".x") {
				p := strings.Split(strings.TrimSuffix(token, ".x"), ".")
				if len(p) > 2 {
					return nil, false
				}
				var lo nodeVersion
				for i, x := range p {
					n, e := strconv.ParseInt(x, 10, 32)
					if e != nil || n < 0 || strconv.FormatInt(n, 10) != x {
						return nil, false
					}
					lo[i] = n
				}
				hi := lo
				hi[len(p)-1]++
				clause = append(clause, nodeConstraint{">=", lo}, nodeConstraint{"<", hi})
				continue
			}
			op := "="
			value := token
			for _, prefix := range []string{">=", "<=", ">", "<", "=", "^"} {
				if strings.HasPrefix(token, prefix) {
					op, value = prefix, strings.TrimPrefix(token, prefix)
					break
				}
			}
			v, ok := parseNodeRelease(value)
			if !ok {
				return nil, false
			}
			if op == "^" {
				hi := v
				if v[0] > 0 {
					hi = nodeVersion{v[0] + 1, 0, 0}
				} else if v[1] > 0 {
					hi = nodeVersion{0, v[1] + 1, 0}
				} else {
					hi[2]++
				}
				clause = append(clause, nodeConstraint{">=", v}, nodeConstraint{"<", hi})
			} else {
				clause = append(clause, nodeConstraint{op, v})
			}
		}
		out = append(out, clause)
	}
	return out, true
}

func nodeRangeContains(clauses []nodeClause, v nodeVersion) bool {
	for _, clause := range clauses {
		hit := true
		for _, p := range clause {
			n := v.cmp(p.v)
			switch p.op {
			case "=":
				hit = hit && n == 0
			case ">=":
				hit = hit && n >= 0
			case ">":
				hit = hit && n > 0
			case "<=":
				hit = hit && n <= 0
			case "<":
				hit = hit && n < 0
			default:
				return false
			}
		}
		if hit {
			return true
		}
	}
	return false
}

func nodePatchTarget(clauses []nodeClause, v nodeVersion) string {
	best := ""
	for _, clause := range clauses {
		for _, p := range clause {
			if (p.op == ">=" || p.op == "=") && p.v[0] == v[0] && (v[0] != 0 || p.v[1] == v[1]) && p.v.cmp(v) > 0 && nodeRangeContains(clauses, p.v) && (best == "" || CompareDeb(p.v.String(), best) < 0) {
				best = p.v.String()
			}
		}
	}
	return best
}

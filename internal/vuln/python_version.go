package vuln

import (
	"regexp"
	"strings"
)

// PEP 440 public/local version ordering; no interpreter or package manager runs.
// Numeric segments stay bounded strings, avoiding architecture-dependent overflow.
var pythonVersionPattern = regexp.MustCompile(`(?i)^v?(?:([0-9]+)!)?([0-9]+(?:\.[0-9]+)*)(?:[-_.]?(alpha|beta|preview|pre|rc|a|b|c)[-_.]?([0-9]*))?(?:(?:-([0-9]+))|(?:[-_.]?(post|rev|r)[-_.]?([0-9]*)))?(?:[-_.]?(dev)[-_.]?([0-9]*))?(?:\+([a-z0-9]+(?:[-_.][a-z0-9]+)*))?$`)
var pythonLocalSeparators = regexp.MustCompile(`[-_.]`)

type pythonVersion struct {
	epoch             string
	release           []string
	pre               int
	preN, postN, devN string
	post, dev         bool
	local             []string
}

func normalizedInteger(s string) string {
	v := strings.TrimLeft(s, "0")
	if v == "" {
		return "0"
	}
	return v
}

func parsePythonVersion(s string) (pythonVersion, bool) {
	v := pythonVersion{}
	if len(s) > 200 {
		return v, false
	}
	m := pythonVersionPattern.FindStringSubmatch(strings.TrimSpace(s))
	if m == nil {
		return v, false
	}
	v.epoch = normalizedInteger(m[1])
	v.release = strings.Split(m[2], ".")
	if len(v.release) > 32 {
		return v, false
	}
	for i := range v.release {
		v.release[i] = normalizedInteger(v.release[i])
	}
	v.post = m[5] != "" || m[6] != ""
	v.dev = m[8] != ""
	v.pre = 3
	switch strings.ToLower(m[3]) {
	case "alpha", "a":
		v.pre = 0
	case "beta", "b":
		v.pre = 1
	case "rc", "c", "pre", "preview":
		v.pre = 2
	case "":
		if v.dev && !v.post {
			v.pre = -1
		}
	}
	v.preN = normalizedInteger(m[4])
	v.postN = normalizedInteger(m[7])
	if m[5] != "" {
		v.postN = normalizedInteger(m[5])
	}
	v.devN = normalizedInteger(m[9])
	if m[10] != "" {
		v.local = pythonLocalSeparators.Split(strings.ToLower(m[10]), -1)
		for i, p := range v.local {
			if numeric(p) {
				v.local[i] = normalizedInteger(p)
			}
		}
	}
	return v, true
}

func comparePythonVersion(a, b string) (int, bool) {
	x, xok := parsePythonVersion(a)
	y, yok := parsePythonVersion(b)
	if !xok || !yok {
		return 0, false
	}
	if c := integerOrder(x.epoch, y.epoch); c != 0 {
		return c, true
	}
	for i := 0; i < max(len(x.release), len(y.release)); i++ {
		xp, yp := "0", "0"
		if i < len(x.release) {
			xp = x.release[i]
		}
		if i < len(y.release) {
			yp = y.release[i]
		}
		if c := integerOrder(xp, yp); c != 0 {
			return c, true
		}
	}
	if x.pre != y.pre {
		if x.pre < y.pre {
			return -1, true
		}
		return 1, true
	}
	if c := integerOrder(x.preN, y.preN); c != 0 {
		return c, true
	}
	if x.post != y.post {
		if !x.post {
			return -1, true
		}
		return 1, true
	}
	if c := integerOrder(x.postN, y.postN); c != 0 {
		return c, true
	}
	if x.dev != y.dev {
		if x.dev {
			return -1, true
		}
		return 1, true
	}
	if c := integerOrder(x.devN, y.devN); c != 0 {
		return c, true
	}
	for i := 0; i < min(len(x.local), len(y.local)); i++ {
		xp, yp := x.local[i], y.local[i]
		xn, yn := numeric(xp), numeric(yp)
		if xn != yn {
			if xn {
				return 1, true
			}
			return -1, true
		}
		c := strings.Compare(xp, yp)
		if xn {
			c = integerOrder(xp, yp)
		}
		if c != 0 {
			return c, true
		}
	}
	if len(x.local) < len(y.local) {
		return -1, true
	}
	if len(x.local) > len(y.local) {
		return 1, true
	}
	return 0, true
}

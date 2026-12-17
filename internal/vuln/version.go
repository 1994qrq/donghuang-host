package vuln

import (
	"math/big"
	"regexp"
	"strings"
)

var debVersion = regexp.MustCompile(`^(?:[0-9]+:)?[0-9][A-Za-z0-9.+:~\-]*$`)

// CompareDeb follows dpkg's epoch:upstream-revision ordering, including '~'.
func CompareDeb(a, b string) int {
	ae, au, ar := splitDeb(a)
	be, bu, br := splitDeb(b)
	x, y := new(big.Int), new(big.Int)
	x.SetString(ae, 10)
	y.SetString(be, 10)
	if n := x.Cmp(y); n != 0 {
		return n
	}
	if n := verrevcmp(au, bu); n != 0 {
		return n
	}
	return verrevcmp(ar, br)
}
func splitDeb(s string) (string, string, string) {
	e := "0"
	if i := strings.IndexByte(s, ':'); i >= 0 {
		e, s = s[:i], s[i+1:]
	}
	r := "0"
	if i := strings.LastIndexByte(s, '-'); i >= 0 {
		r, s = s[i+1:], s[:i]
	}
	return e, s, r
}
func digit(c byte) bool { return c >= '0' && c <= '9' }
func order(s string, i int) int {
	if i == len(s) {
		return 0
	}
	c := s[i]
	if c == '~' {
		return -1
	}
	if digit(c) {
		return 0
	}
	if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
		return int(c)
	}
	return int(c) + 256
}
func verrevcmp(a, b string) int {
	i, j := 0, 0
	for i < len(a) || j < len(b) {
		for (i < len(a) && !digit(a[i])) || (j < len(b) && !digit(b[j])) {
			x, y := order(a, i), order(b, j)
			if x < y {
				return -1
			}
			if x > y {
				return 1
			}
			if i < len(a) {
				i++
			}
			if j < len(b) {
				j++
			}
		}
		for i < len(a) && a[i] == '0' {
			i++
		}
		for j < len(b) && b[j] == '0' {
			j++
		}
		d := 0
		for i < len(a) && j < len(b) && digit(a[i]) && digit(b[j]) {
			if d == 0 {
				d = int(a[i]) - int(b[j])
			}
			i++
			j++
		}
		if i < len(a) && digit(a[i]) {
			return 1
		}
		if j < len(b) && digit(b[j]) {
			return -1
		}
		if d < 0 {
			return -1
		}
		if d > 0 {
			return 1
		}
	}
	return 0
}
func SourcePackage(name, version, source string) (string, string) {
	f := strings.Fields(source)
	if len(f) == 0 {
		return name, version
	}
	name = f[0]
	if len(f) == 2 && strings.HasPrefix(f[1], "(") && strings.HasSuffix(f[1], ")") {
		version = strings.Trim(f[1], "()")
	}
	return name, version
}

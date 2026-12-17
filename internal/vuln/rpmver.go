package vuln

import (
	"fmt"
	"strconv"
	"strings"
)

// RPMEVR keeps the distributor release separate from the upstream version.
// Version strings from RPM metadata are not semantic versions.
type RPMEVR struct {
	Epoch   uint32
	Version string
	Release string
}

func ParseRPMEVR(raw string) (RPMEVR, error) {
	var result RPMEVR
	invalid := func() (RPMEVR, error) { return RPMEVR{}, fmt.Errorf("invalid RPM epoch/version/release") }
	if raw == "" || len(raw) > 512 {
		return invalid()
	}
	if epoch, rest, found := strings.Cut(raw, ":"); found {
		if epoch == "" || len(epoch) > 10 {
			return invalid()
		}
		for i := range epoch {
			if !rpmDigit(epoch[i]) {
				return invalid()
			}
		}
		n, err := strconv.ParseUint(epoch, 10, 32)
		if err != nil {
			return invalid()
		}
		result.Epoch, raw = uint32(n), rest
	}
	if cut := strings.LastIndexByte(raw, '-'); cut >= 0 {
		result.Version, result.Release = raw[:cut], raw[cut+1:]
		if !validRPMPart(result.Release) {
			return invalid()
		}
	} else {
		result.Version = raw
	}
	if !validRPMPart(result.Version) {
		return invalid()
	}
	return result, nil
}

func validRPMPart(s string) bool {
	if s == "" || len(s) > 256 {
		return false
	}
	alnum := false
	for i := range s {
		c := s[i]
		if rpmDigit(c) || rpmAlpha(c) {
			alnum = true
			continue
		}
		if c != '.' && c != '_' && c != '+' && c != '~' && c != '^' {
			return false
		}
	}
	return alnum
}

func rpmDigit(c byte) bool { return c >= '0' && c <= '9' }
func rpmAlpha(c byte) bool { return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' }

// CompareRPM returns -1, 0 or 1, or rejects malformed evidence. In particular,
// an invalid version must not be interpreted as an already patched package.
func CompareRPM(a, b string) (int, error) {
	x, err := ParseRPMEVR(a)
	if err != nil {
		return 0, err
	}
	y, err := ParseRPMEVR(b)
	if err != nil {
		return 0, err
	}
	if x.Epoch < y.Epoch {
		return -1, nil
	}
	if x.Epoch > y.Epoch {
		return 1, nil
	}
	if order := compareRPMPart(x.Version, y.Version); order != 0 {
		return order, nil
	}
	return compareRPMPart(x.Release, y.Release), nil
}

type rpmSegment struct {
	kind byte
	text string
}

func rpmSegments(s string) []rpmSegment {
	result := []rpmSegment{}
	for i := 0; i < len(s); {
		c := s[i]
		if c == '~' || c == '^' {
			result = append(result, rpmSegment{kind: c})
			i++
			continue
		}
		kind := byte(0)
		if rpmDigit(c) {
			kind = 'n'
		} else if rpmAlpha(c) {
			kind = 'a'
		} else {
			i++
			continue
		}
		start := i
		i++
		for i < len(s) && (kind == 'n' && rpmDigit(s[i]) || kind == 'a' && rpmAlpha(s[i])) {
			i++
		}
		text := s[start:i]
		if kind == 'n' {
			text = strings.TrimLeft(text, "0")
		}
		result = append(result, rpmSegment{kind: kind, text: text})
	}
	return result
}

func compareRPMPart(a, b string) int {
	x, y := rpmSegments(a), rpmSegments(b)
	for i, j := 0, 0; i < len(x) || j < len(y); {
		left, right := rpmSegment{}, rpmSegment{}
		if i < len(x) {
			left = x[i]
		}
		if j < len(y) {
			right = y[j]
		}
		// A tilde precedes every other segment, including the end of a version.
		if left.kind == '~' || right.kind == '~' {
			if left.kind != '~' {
				return 1
			}
			if right.kind != '~' {
				return -1
			}
			i++
			j++
			continue
		}
		// A caret follows the base version but precedes a subsequent segment.
		if left.kind == '^' || right.kind == '^' {
			if left.kind == 0 {
				return -1
			}
			if right.kind == 0 {
				return 1
			}
			if left.kind != '^' {
				return 1
			}
			if right.kind != '^' {
				return -1
			}
			i++
			j++
			continue
		}
		if left.kind == 0 {
			return -1
		}
		if right.kind == 0 {
			return 1
		}
		if left.kind != right.kind {
			if left.kind == 'n' {
				return 1
			}
			return -1
		}
		if left.kind == 'n' && len(left.text) != len(right.text) {
			if len(left.text) < len(right.text) {
				return -1
			}
			return 1
		}
		if order := strings.Compare(left.text, right.text); order != 0 {
			return order
		}
		i++
		j++
	}
	return 0
}

package vuln

import (
	"strings"
	"testing"
)

func TestRPMOrdering(t *testing.T) {
	cases := []struct {
		a, b  string
		order int
	}{
		{"1.0-1", "0:1.0-1", 0}, {"1:1.0-1", "0:99.0-99", 1},
		{"1.09-1", "1.9-1", 0}, {"1.9-1", "1.10-1", -1},
		{"1.0a-1", "1.0.a-1", 0}, {"1.0a-1", "1.0.1-1", -1},
		{"1.0~rc1-1", "1.0-1", -1}, {"1.0~~x-1", "1.0~x-1", -1},
		{"1.0^git1-1", "1.0-1", 1}, {"1.0^git1-1", "1.0.1-1", -1},
		{"1.0^git1-1", "1.0^git2-1", -1}, {"1.0~rc1-1", "1.0^git1-1", -1},
		{"1.0-1.al8", "1.0-2.al8", -1}, {"1.0-1.al8", "1.0-1.1.al8", -1},
		{"0:1.1.1k-12.al8", "0:1.1.1k-13.al8", -1},
		{"0:5.10.134-17.1.al8", "0:5.10.134-17.2.al8", -1},
		{"1.0_A-1", "1.0_a-1", -1}, {"1.0+0-1", "1.0.00-1", 0},
	}
	for _, tc := range cases {
		got, err := CompareRPM(tc.a, tc.b)
		if err != nil || got != tc.order {
			t.Errorf("%q vs %q: %d %v", tc.a, tc.b, got, err)
		}
		reverse, err := CompareRPM(tc.b, tc.a)
		if err != nil || reverse != -tc.order {
			t.Errorf("reverse %q vs %q: %d %v", tc.b, tc.a, reverse, err)
		}
	}
}

func TestRPMRejectsMalformedEvidence(t *testing.T) {
	for _, bad := range []string{"", ":1.0-1", "x:1.0-1", "1:2:3-1", "4294967296:1.0-1", "1.0-", "-1", "1.0/1", "1.0 1", "1.0\n1", "1.0;echo", "é1.0", "...", strings.Repeat("1", 513)} {
		if _, err := CompareRPM(bad, "0:1.0-1"); err == nil {
			t.Errorf("invalid evidence accepted: %q", bad)
		}
	}
}

package vuln

import "testing"

func TestOfficialNodeRangesAreThreeValuedAndBranchAware(t *testing.T) {
	for _, tc := range []struct {
		rangeText, version string
		valid, hit         bool
	}{
		{"22.x || 24.x", "22.16.0", true, true},
		{"^22.17.1 || ^24.4.1", "22.16.0", true, false},
		{"^22.17.1 || ^24.4.1", "22.17.1", true, true},
		{"^0.12.3", "0.13.0", true, false},
		{"^0.0.3", "0.0.4", true, false},
		{"0.12.x", "0.12.9", true, true},
		{">= 22.0.0 < 22.17.1", "22.17.1", true, false},
		{"*", "22.17.1", true, true},
		{"", "22.17.1", false, false},
		{"^22.17", "22.17.1", false, false},
		{"22.x || broken", "22.17.1", false, false},
		{"22.x || ", "22.17.1", false, false},
		{"~22.17.1", "22.17.1", false, false},
		{"22.17.1-rc.1", "22.17.1", false, false},
	} {
		clauses, ok := parseNodeRanges(tc.rangeText)
		version, _ := parseNodeRelease(tc.version)
		if ok != tc.valid || ok && nodeRangeContains(clauses, version) != tc.hit {
			t.Fatal(tc, clauses, ok)
		}
	}
}

func TestNodePatchRecommendationMustSatisfyTheWholeRange(t *testing.T) {
	v, _ := parseNodeRelease("22.16.0")
	for _, text := range []string{">=22.18.0 <22.17.1", "=22.17.1 >=22.18.0"} {
		clauses, ok := parseNodeRanges(text)
		if !ok || nodePatchTarget(clauses, v) != "" {
			t.Fatal(text, clauses)
		}
	}
	clauses, _ := parseNodeRanges("^0.12.3")
	v, _ = parseNodeRelease("0.10.9")
	if nodePatchTarget(clauses, v) != "" {
		t.Fatal("suggested different pre-1.0 branch")
	}
}

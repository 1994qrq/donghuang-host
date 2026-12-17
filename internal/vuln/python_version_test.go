package vuln

import (
	"encoding/json"
	"os"
	"testing"
)

func TestPythonVersionMatchesIndependentPyPACorpus(t *testing.T) {
	b, err := os.ReadFile("testdata/python-version-oracle.json")
	if err != nil {
		t.Fatal(err)
	}
	var corpus struct {
		Groups [][]string `json:"ordered_equal_groups"`
	}
	if err = json.Unmarshal(b, &corpus); err != nil {
		t.Fatal(err)
	}
	if len(corpus.Groups) < 30 {
		t.Fatal("incomplete oracle corpus")
	}
	for i, left := range corpus.Groups {
		for j, right := range corpus.Groups {
			for _, a := range left {
				for _, b := range right {
					got, ok := comparePythonVersion(a, b)
					if !ok || i < j && got >= 0 || i > j && got <= 0 || i == j && got != 0 {
						t.Fatalf("PyPA reference mismatch: %q vs %q got %d/%t groups %d/%d", a, b, got, ok, i, j)
					}
				}
			}
		}
	}
}

func TestPythonVersionOrdering(t *testing.T) {
	ordered := []string{"1.0.dev1", "1.0a1.dev1", "1.0a1", "1.0a1.post1.dev1", "1.0a1.post1", "1.0b1", "1.0rc1", "1.0", "1.0+abc", "1.0+abc.1", "1.0+1", "1.0.post1.dev1", "1.0.post1", "1.1", "1!0.1"}
	for i, a := range ordered {
		for j, b := range ordered {
			c, ok := comparePythonVersion(a, b)
			if !ok || i == j && c != 0 || i < j && c >= 0 || i > j && c <= 0 {
				t.Fatal(i, j, a, b, c, ok)
			}
		}
	}
	for _, pair := range [][2]string{{"01.02.0", "1.2"}, {"v1.0preview2", "1.0rc2"}, {"1.0-r4", "1.0.post4"}, {"1.0-2", "1.0.post2"}, {"1.0alpha", "1.0a0"}, {"1.0DEV", "1.0.dev0"}, {"1.0+Ab_C-01", "1.0+ab.c.1"}, {"0!1.0", "1"}} {
		if c, ok := comparePythonVersion(pair[0], pair[1]); !ok || c != 0 {
			t.Fatal(pair, c, ok)
		}
	}
	for _, v := range []string{"", "banana", "1..0", "1.0.*", "1.0+", "1.0~rc1", "1.0!1", "-1.0", "1.0.dev--1", "1.0+abc!x"} {
		if _, ok := parsePythonVersion(v); ok {
			t.Fatal("invalid version accepted", v)
		}
	}
}

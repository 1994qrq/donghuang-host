package vuln

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// The advice is a fixed list written in Chinese, and the console translates it
// by exact text. A sentence changed here alone would show Chinese in English.
func TestNextActionsHaveEnglish(t *testing.T) {
	source := []byte{}
	for _, name := range []string{"groups.go", "runtime_fix.go"} {
		text, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		source = append(source, text...)
	}
	table, err := os.ReadFile("../../hostweb/ui/src/next-action.ts")
	if err != nil {
		t.Fatal(err)
	}
	found := regexp.MustCompile(`NextAction = "([^"]+)"`).FindAllStringSubmatch(string(source), -1)
	if len(found) < 15 {
		t.Fatalf("only %d actions found", len(found))
	}
	for _, action := range found {
		if !strings.Contains(string(table), `"`+action[1]+`": "`) {
			t.Errorf("no English text for %q", action[1])
		}
	}
}

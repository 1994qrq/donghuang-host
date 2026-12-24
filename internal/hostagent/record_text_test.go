package hostagent

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"unicode"
)

// What the agent says is written here in Chinese and read in English through the
// tables in hostweb/ui/src. A sentence added on one side only would leave an
// English console half in Chinese, and nobody would be told.
func TestEverythingTheAgentSaysHasAnEnglishReading(t *testing.T) {
	known := englishReadings(t)
	// A runtime's findings are written for PHP and renamed for the others, so
	// their readings have a value where the text here says PHP.
	covered := func(fragment string) bool {
		for _, zh := range known {
			if strings.Contains(zh, fragment) || strings.Contains(zh, strings.ReplaceAll(fragment, "PHP", "\x00")) {
				return true
			}
		}
		return false
	}
	value, checked := regexp.MustCompile(`%[a-z]|%\.\d+f|\{\}`), 0
	for _, sentence := range agentSentences(t) {
		for _, fragment := range value.Split(sentence.text, -1) {
			// The console reads text part by part, and a part ends at 。 or ；.
			fragment = strings.TrimSpace(strings.TrimLeft(strings.TrimSpace(fragment), "；。"))
			if !hasHan(fragment) {
				continue
			}
			checked++
			if !covered(fragment) && !coveredInParts(fragment, covered) {
				t.Errorf("%s: no English reading for %q in hostweb/ui/src/*-text.ts", sentence.at, fragment)
			}
		}
	}
	if checked < 2500 {
		t.Fatalf("only %d sentences were found; the search no longer matches the code", checked)
	}
}

// englishReadings lists the Chinese side of every table, with \x00 for a value.
func englishReadings(t *testing.T) (known []string) {
	t.Helper()
	console := filepath.Join("..", "..", "hostweb", "ui", "src")
	tables, _ := filepath.Glob(filepath.Join(console, "*-text.ts"))
	if len(tables) == 0 {
		t.Skip("the console source is not part of this checkout")
	}
	pair, slot := regexp.MustCompile(`(?:\[|  )"((?:[^"\\]|\\.)*)"[,:] "`), regexp.MustCompile(`\{\d+\}`)
	for _, name := range append(tables, filepath.Join(console, "readings.ts"), filepath.Join(console, "next-action.ts")) {
		table, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range pair.FindAllStringSubmatch(string(table), -1) {
			if zh, err := strconv.Unquote(`"` + m[1] + `"`); err == nil {
				known = append(known, slot.ReplaceAllString(zh, "\x00"))
			}
		}
	}
	return known
}

// A fragment may be two table entries joined: a sentence and its ending.
func coveredInParts(text string, covered func(string) bool) bool {
	for i, r := range text {
		if i == 0 || !strings.ContainsRune("；，：。", r) || !covered(text[:i]) {
			continue
		}
		rest := strings.TrimLeft(text[i:], "；。")
		if rest == "" || covered(rest) || coveredInParts(rest, covered) {
			return true
		}
	}
	return false
}

func hasHan(s string) bool {
	return strings.IndexFunc(s, func(r rune) bool { return unicode.Is(unicode.Han, r) }) >= 0
}

// notForTheOwner names what never reaches a console: prompts and evidence for the
// AI, and the errors of stores that end up in the service log. A whole file, or
// one declaration in it.
var notForTheOwner = map[string]bool{
	// Stores whose errors go to the service log
	"autonomy_cursor.go":         true,
	"autonomy_delta.go":          true,
	"state_delta.go":             true,
	"state_persist.go":           true,
	"../vuln/evidence_files.go":  true,
	"../vuln/evidence_groups.go": true,
	"../vuln/evidence_store.go":  true,
	"../vuln/evidence_view.go":   true,
	// Service log and command line
	"vulnerabilities.go shadowPublishVulnerabilityEvidence": true,
	"../vuln/engine.go load":                                true,
	"../vuln/snapshot_load.go CheckHistory":                 true,
	"../vuln/snapshot_stage_linux.go discardOwnStage":       true,
	// Prompts, tool descriptions and evidence for the AI
	"../inventory/profile.go profileInstructions":     true,
	"autonomy.go autonomyModelContext":                true,
	"autonomy.go reviseAutonomyPlan":                  true,
	"autonomy.go startAutonomyConversation":           true,
	"autonomy_tasks.go hostAutonomyInstructions":      true,
	"autonomy_tasks.go hostAutonomyModelContext":      true,
	"autonomy_tasks.go reconcileAutonomyTasksLocked":  true,
	"autonomy_tasks.go startHostAutonomyConversation": true,
	"chat.go chatContextLocked":                       true,
	"chat.go hostOverviewLocked":                      true,
	"chat.go workMeaning":                             true,
	"chat_api.go askModel":                            true,
	"chat_network.go networkActionOffers":             true,
	"explore.go runAssessment":                        true,
	"explore.go unverifiedRuntimes":                   true,
	"investigate.go checkTools":                       true,
	"investigate.go maskSecrets":                      true,
	"investigate.go masked":                           true,
	"remedy.go remedyOffers":                          true,
	"request_facts.go queryFacts":                     true,
	// Messages to a chat robot
	"notify.go notifyText":  true,
	"notify.go serveNotify": true,
	// Compared, never shown
	"strategy_catalog.go containsModuleBlock": true,
}

type agentSentence struct{ at, text string }

// agentSentences collects the Chinese text of the packages behind the console.
func agentSentences(t *testing.T) (out []agentSentence) {
	t.Helper()
	set := token.NewFileSet()
	for _, dir := range []string{"", "../vuln/", "../inventory/", "../workload/"} {
		files, err := filepath.Glob(dir + "*.go")
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range files {
			name = filepath.ToSlash(name)
			if strings.HasSuffix(name, "_test.go") || notForTheOwner[name] {
				continue
			}
			file, err := parser.ParseFile(set, name, nil, 0)
			if err != nil {
				t.Fatal(err)
			}
			for _, decl := range file.Decls {
				if notForTheOwner[name+" "+declName(decl)] {
					continue
				}
				everySentence(decl, func(e ast.Expr) {
					// Text over several lines is a prompt.
					if text := sentenceText(e); hasHan(text) && !strings.Contains(strings.TrimSpace(text), "\n") {
						out = append(out, agentSentence{set.Position(e.Pos()).String() + " " + declName(decl), text})
					}
				})
			}
		}
	}
	return out
}

func declName(decl ast.Decl) string {
	switch d := decl.(type) {
	case *ast.FuncDecl:
		return d.Name.Name
	case *ast.GenDecl:
		for _, spec := range d.Specs {
			if v, ok := spec.(*ast.ValueSpec); ok {
				return v.Names[0].Name
			}
		}
	}
	return ""
}

// everySentence passes on each piece of text below n, joined ones as a whole.
func everySentence(n ast.Node, add func(ast.Expr)) {
	ast.Inspect(n, func(n ast.Node) bool {
		switch v := n.(type) {
		case *ast.BinaryExpr:
			if v.Op == token.ADD {
				add(v)
				return false
			}
		case *ast.BasicLit:
			add(v)
		}
		return true
	})
}

// sentenceText joins the literal parts of an expression, with {} for the rest.
func sentenceText(e ast.Expr) string {
	switch v := e.(type) {
	case *ast.BasicLit:
		if text, err := strconv.Unquote(v.Value); err == nil {
			return text
		}
	case *ast.BinaryExpr:
		return sentenceText(v.X) + sentenceText(v.Y)
	case *ast.CallExpr:
		if f, ok := v.Fun.(*ast.SelectorExpr); ok && f.Sel.Name == "Sprintf" && len(v.Args) > 0 {
			return sentenceText(v.Args[0])
		}
	}
	return "{}"
}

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

// Sentences the console shows are written here in Chinese and read in English
// through hostweb/ui/src/record-text.ts. A sentence added on one side only would
// leave an English console half in Chinese, and nobody would be told.
func TestEveryAlertSentenceHasAnEnglishReading(t *testing.T) {
	var table []byte
	for _, name := range []string{"record-text.ts", "matter-text.ts", "posture-text.ts"} {
		part, err := os.ReadFile(filepath.Join("..", "..", "hostweb", "ui", "src", name))
		if err != nil {
			t.Skip("the console source is not part of this checkout")
		}
		table = append(table, part...)
	}
	var known []string
	for _, m := range regexp.MustCompile(`\["((?:[^"\\]|\\.)*)", "`).FindAllStringSubmatch(string(table), -1) {
		if zh, err := strconv.Unquote(`"` + m[1] + `"`); err == nil {
			known = append(known, zh)
		}
	}
	covered := func(fragment string) bool {
		for _, zh := range known {
			if strings.Contains(zh, fragment) {
				return true
			}
		}
		return false
	}
	checked := 0
	for _, sentence := range alertSentences(t) {
		for _, fragment := range regexp.MustCompile(`%[a-z]|\{\}`).Split(sentence.text, -1) {
			if !hasHan(fragment) {
				continue
			}
			checked++
			// A fragment may be two table entries joined: a sentence and its ending.
			if whole := strings.TrimSpace(fragment); !covered(whole) && !coveredInParts(whole, covered) {
				t.Errorf("%s: no English reading for %q in record-text.ts, matter-text.ts or posture-text.ts", sentence.at, whole)
			}
		}
	}
	if checked < 200 {
		t.Fatalf("only %d sentences were found; the search no longer matches the code", checked)
	}
}

func coveredInParts(text string, covered func(string) bool) bool {
	for i, r := range text {
		if i > 0 && strings.ContainsRune("；，：", r) && covered(text[:i]) && covered(text[i:]) {
			return true
		}
	}
	return false
}

func hasHan(s string) bool {
	return strings.IndexFunc(s, func(r rune) bool { return unicode.Is(unicode.Han, r) }) >= 0
}

type alertSentence struct{ at, text string }

// alertSentences collects what is assigned to the fields the console prints.
func alertSentences(t *testing.T) (out []alertSentence) {
	t.Helper()
	fields := map[string]bool{"Summary": true, "ActionDetail": true}
	makers := map[string]bool{"reconSummary": true, "webErrorSummary": true, "describeProcessEvent": true, "bindScopeLabel": true, "serviceLabel": true}
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	set := token.NewFileSet()
	for _, name := range files {
		// Investigation results are read by the AI, not shown as records.
		if strings.HasSuffix(name, "_test.go") || strings.HasPrefix(name, "investigat") {
			continue
		}
		file, err := parser.ParseFile(set, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		add := func(e ast.Expr) {
			if text := sentenceText(e); hasHan(text) {
				at := set.Position(e.Pos())
				out = append(out, alertSentence{at.Filename + ":" + strconv.Itoa(at.Line), text})
			}
		}
		for _, decl := range file.Decls {
			if pageText(name, decl) {
				everySentence(decl, add)
			}
			f, ok := decl.(*ast.FuncDecl)
			if !ok || f.Body == nil {
				continue
			}
			// A sentence is often built in a variable first.
			built := map[string]bool{}
			use := func(value ast.Expr) {
				if name, ok := value.(*ast.Ident); ok {
					built[name.Name] = true
				}
				add(value)
			}
			ast.Inspect(f.Body, func(n ast.Node) bool {
				switch v := n.(type) {
				case *ast.KeyValueExpr:
					if key, ok := v.Key.(*ast.Ident); ok && fields[key.Name] {
						use(v.Value)
					}
				case *ast.AssignStmt:
					for i, left := range v.Lhs {
						if target, ok := left.(*ast.SelectorExpr); ok && fields[target.Sel.Name] && len(v.Lhs) == len(v.Rhs) {
							use(v.Rhs[i])
						}
					}
				}
				return true
			})
			ast.Inspect(f.Body, func(n ast.Node) bool {
				switch v := n.(type) {
				case *ast.ReturnStmt:
					for _, result := range v.Results {
						if makers[f.Name.Name] {
							add(result)
						}
					}
				case *ast.AssignStmt:
					for i, left := range v.Lhs {
						if name, ok := left.(*ast.Ident); ok && len(v.Lhs) == len(v.Rhs) && (built[name.Name] || makers[f.Name.Name]) {
							add(v.Rhs[i])
						}
					}
				}
				return true
			})
		}
	}
	return out
}

// pageText tells where everything the pending list and the security check say is
// written. What chatPlaces writes is read by the AI.
func pageText(file string, decl ast.Decl) bool {
	if strings.HasPrefix(file, "posture") {
		return true
	}
	switch d := decl.(type) {
	case *ast.FuncDecl:
		return file == "inbox.go" || file == "web_egress.go" || file == "alert_places.go" && d.Name.Name != "chatPlaces"
	case *ast.GenDecl:
		for _, spec := range d.Specs {
			if v, ok := spec.(*ast.ValueSpec); ok && (file == "inbox.go" || v.Names[0].Name == "kindLabels") {
				return true
			}
		}
	}
	return false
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

package hostagent

import (
	"os"
	"strings"
	"testing"
)

// A model is asked for the language of the console last opened, also after a
// restart, and an answer in it still names the real address and its target.
func TestAModelAnswersInTheLanguageOfTheConsole(t *testing.T) {
	c, model, _ := chatSetup(t, map[string]any{
		"title":       "外部地址A guessed passwords for one account all night",
		"analysis":    "外部地址A keeps guessing the login of 账号A.",
		"suggestions": []map[string]any{{"title": "Block 外部地址A", "detail": "Block it for an hour first.", "action": map[string]string{"kind": "block", "target": "外部地址A"}}},
	})
	system := func() string {
		model.mu.Lock()
		defer model.mu.Unlock()
		return model.system
	}
	ask := func() map[string]any {
		t.Helper()
		code, conv := c.call("POST", "/api/v1/conversations", `{"kind":"alert","id":"al-1","question":"what is this"}`)
		if code != 200 {
			t.Fatalf("conversation refused: %d %v", code, conv)
		}
		return c.settled(conv["id"].(string))
	}
	ask()
	if got := system(); got != chatPrompt {
		t.Fatalf("a Chinese console must not change the prompt: %d bytes instead of %d", len(got), len(chatPrompt))
	}
	if _, err := os.Stat(c.a.consoleLanguageFile()); !os.IsNotExist(err) {
		t.Fatalf("nothing changed, so nothing may be written: %v", err)
	}

	if code, out := c.call("PUT", "/api/v1/console-language", `{"language":"en"}`); code != 200 {
		t.Fatalf("language refused: %d %v", code, out)
	}
	conv := ask()
	if got := system(); got != chatPrompt+answerInEnglish {
		t.Fatalf("the model was not asked for English: …%s", got[max(0, len(got)-80):])
	}
	title, _ := conv["title"].(string)
	if title != "240.0.0.142 guessed passwords for one account all night" {
		t.Fatalf("title %q", title)
	}
	messages := conv["messages"].([]any)
	answer := messages[len(messages)-1].(map[string]any)
	action := answer["suggestions"].([]any)[0].(map[string]any)["action"].(map[string]any)
	if !strings.HasPrefix(answer["text"].(string), "240.0.0.142 keeps guessing") || action["kind"] != "block" {
		t.Fatalf("answer %v action %v", answer["text"], action)
	}

	restarted := &Agent{path: c.a.path}
	restarted.loadConsoleLanguage()
	if restarted.answerNote() != answerInEnglish {
		t.Fatal("the language was forgotten by a restart")
	}
	if code, _ := c.call("PUT", "/api/v1/console-language", `{"language":"fr"}`); code == 200 {
		t.Fatal("an unknown language was accepted")
	}
	if code, _ := c.call("PUT", "/api/v1/console-language", `{"language":"zh-CN"}`); code != 200 || c.a.answerNote() != "" {
		t.Fatal("the owner cannot go back to Chinese")
	}
}

// The code names in the note are the ones the aliaser makes; a model told to
// keep other names would hand the owner names nobody can resolve.
func TestTheEnglishNoteNamesTheCodeNamesInUse(t *testing.T) {
	z := newAliaser(nil, []string{"devuser"})
	text := z.text("240.0.0.142 10.0.0.8 192.0.2.7 devuser") + " " + z.name("example.test", "站点")
	for _, name := range strings.Fields(text) {
		category := strings.TrimRight(name, "ABCDEFGHIJKLMNOPQRSTUVWXYZ")
		if !strings.Contains(answerInEnglish, category) {
			t.Errorf("the note does not name %q", category)
		}
	}
}

func TestAnEnglishAnswerIsNotCutAtTheChineseLength(t *testing.T) {
	for text, want := range map[string]string{
		strings.Repeat("a", 72):       strings.Repeat("a", 72),
		strings.Repeat("a", 73):       strings.Repeat("a", 72) + "…",
		strings.Repeat("字", 24):       strings.Repeat("字", 24),
		strings.Repeat("字", 25):       strings.Repeat("字", 24) + "…",
		"a" + strings.Repeat("字", 24): "a" + strings.Repeat("字", 23) + "…",
	} {
		if got := clipAnswer(text, 24); got != want {
			t.Errorf("%q became %q", text, got)
		}
	}
}

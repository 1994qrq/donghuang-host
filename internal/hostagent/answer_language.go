package hostagent

import (
	"net/http"
	"path/filepath"
	"strings"
	"unicode/utf8"
)

// The agent writes Chinese and an English console reads it through its tables.
// What a model writes is in no table, so the model has to answer in the owner's
// language itself. Much of that is written with no console open, which is why
// the language last read is kept in a file of its own: the configuration refuses
// fields it does not know, and an older version must still be able to load it.
const (
	consoleChinese = "zh-CN"
	consoleEnglish = "en"
)

const answerInEnglish = `

LANGUAGE OF THE ANSWER: the administrator reads English. Wherever the instructions above ask for Chinese or 简体中文, write plain English instead. This covers every text a person reads, such as title, analysis, detail, seen, why, steps, summary, reason and purpose. Where they limit a text to N characters or N 字, use at most N/2 English words.
Copy unchanged, never translate: JSON field names and fixed values, commands, paths, versions, quoted sources, and the code names 外部地址A, 内网地址B, 测试地址C, 账号A and 站点A with their letters, because the console puts the real value in their place. The same goes for handles such as 告警1 wherever a target is asked for; in running text write "alert 1", "asset 1" or "vulnerability 1". Never replace [已隐藏] in file content; in running text call it a hidden value.
Put quoted words in 'single quotes' instead of 「」.
This note changes the language only. What you may do, what you must check and how you must decide stay exactly as written above.`

func (a *Agent) consoleLanguageFile() string {
	return filepath.Join(filepath.Dir(a.path), "console-language")
}

func (a *Agent) loadConsoleLanguage() {
	b, err := readLimited(a.consoleLanguageFile(), 16)
	a.englishConsole.Store(err == nil && strings.TrimSpace(string(b)) == consoleEnglish)
}

// answerNote is what every model call for the owner carries besides its prompt.
func (a *Agent) answerNote() string {
	if a.englishConsole.Load() {
		return answerInEnglish
	}
	return ""
}

func (a *Agent) serveConsoleLanguage(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Language string `json:"language"`
	}
	if err := decodeBody(w, r, &body); err != nil {
		apiError(w, err)
		return
	}
	if body.Language != consoleChinese && body.Language != consoleEnglish {
		apiError(w, chatError("界面语言无效"))
		return
	}
	// Every console says its language when it opens; only a change is written.
	english := body.Language == consoleEnglish
	if a.englishConsole.Load() != english {
		if err := a.writeConfigBytes(a.consoleLanguageFile(), []byte(body.Language)); err != nil {
			apiError(w, configOperation("界面语言保存失败", err, false))
			return
		}
		a.englishConsole.Store(english)
	}
	writeAPI(w, map[string]any{"language": body.Language})
}

// clipAnswer cuts what a model wrote to the room n Chinese characters take. A
// text in English needs about three letters for each of them, and a mixed one,
// such as an English sentence with a code name in it, falls in between.
func clipAnswer(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= 3*n {
		return s
	}
	cut := 3 * n
	for !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "…"
}

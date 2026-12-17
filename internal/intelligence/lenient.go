package intelligence

import "strings"

// Models asked for JSON often return almost-JSON: wrapped in a code fence or a
// sentence, with raw line breaks or bare quotes inside long text, or a trailing
// comma. These are surface faults, so they are repaired before the reply is
// judged; what the reply says is still validated by each caller.

func isSpace(c byte) bool { return c == ' ' || c == '\n' || c == '\r' || c == '\t' }

// RepairJSON fixes control characters and unescaped quotes inside strings and
// drops trailing commas. A quote ends a string only when what follows could
// follow a string in JSON.
func RepairJSON(s string) string {
	var out strings.Builder
	out.Grow(len(s) + 16)
	inString, escaped := false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !inString {
			if c == ',' {
				j := i + 1
				for j < len(s) && isSpace(s[j]) {
					j++
				}
				if j < len(s) && (s[j] == '}' || s[j] == ']') {
					continue
				}
			}
			if c == '"' {
				inString = true
			}
			out.WriteByte(c)
			continue
		}
		switch {
		case escaped:
			escaped = false
			out.WriteByte(c)
		case c == '\\':
			escaped = true
			out.WriteByte(c)
		case c == '"':
			j := i + 1
			for j < len(s) && isSpace(s[j]) {
				j++
			}
			if j >= len(s) || s[j] == ',' || s[j] == '}' || s[j] == ']' || s[j] == ':' {
				inString = false
				out.WriteByte(c)
			} else {
				out.WriteString(`\"`)
			}
		case c == '\n':
			out.WriteString(`\n`)
		case c == '\t':
			out.WriteString(`\t`)
		case c < 0x20:
		default:
			out.WriteByte(c)
		}
	}
	return out.String()
}

// JSONBody returns the outermost JSON object in a reply, or "" when there is
// none.
func JSONBody(content string) string {
	start, end := strings.IndexByte(content, '{'), strings.LastIndexByte(content, '}')
	if start < 0 || end <= start {
		return ""
	}
	return content[start : end+1]
}

var refusalPhrases = []string{
	"i can't", "i can’t", "i cannot", "i'm sorry", "i’m sorry", "i am sorry", "i'm unable", "i am unable", "i won't", "unable to assist", "unable to help", "can't help", "cannot help", "can't assist", "cannot assist", "not able to help", "against my", "violates",
	"无法协助", "无法帮助", "不能协助", "不能帮助", "无法提供", "不能提供", "无法满足", "无法回答", "不便回答", "抱歉", "对不起", "很遗憾",
}

// Declined reports whether a reply without a JSON object reads as the model
// declining the task. Security evidence regularly trips content review on
// hosted models, and a refusal should move the task to another model rather
// than be filed as a formatting fault.
func Declined(content string) bool {
	if JSONBody(content) != "" {
		return false
	}
	text := strings.ToLower(content)
	if len(text) > 2000 {
		text = text[:2000]
	}
	for _, phrase := range refusalPhrases {
		if strings.Contains(text, phrase) {
			return true
		}
	}
	return false
}

var policyMarkers = []string{"content_policy", "content policy", "content_filter", "content filter", "content management", "responsibleai", "responsible_ai", "safety", "moderation", "flagged", "prohibited", "sensitive", "内容安全", "安全审核", "审核", "违规", "敏感"}

// policyRejection reports whether an error body from the provider says the
// request was turned down by content review, as opposed to being malformed.
func policyRejection(body []byte) bool {
	text := strings.ToLower(string(body))
	for _, marker := range policyMarkers {
		if strings.Contains(text, marker) {
			return true
		}
	}
	return false
}

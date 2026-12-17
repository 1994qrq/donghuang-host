package hostagent

import (
	"strings"
	"testing"
)

func TestParseChatReplyRepairsWhatRealModelsReturn(t *testing.T) {
	cases := map[string]string{
		"strict":         `{"title":"探测","analysis":"第一段","suggestions":[{"title":"封禁","detail":"先封一小时","action":{"kind":"block","target":"外部地址A"}}]}`,
		"code fence":     "```json\n{\"title\":\"探测\",\"analysis\":[\"第一段\",\"第二段\"],\"suggestions\":[{\"title\":\"封禁\",\"detail\":\"\",\"action\":{\"kind\":\"block\",\"target\":\"外部地址A\"}}]}\n```",
		"raw newlines":   "{\"title\":\"探测\",\"analysis\":\"第一段\n第二段\",\"suggestions\":[{\"title\":\"封禁\",\"detail\":\"步骤：\n\t1. 封禁\",\"action\":{\"kind\":\"block\",\"target\":\"外部地址A\"}}]}",
		"bare quotes":    `{"title":"探测","analysis":"请点击"是我们做的"按钮，然后观察","suggestions":[{"title":"封禁","detail":"在"处置"页操作","action":{"kind":"block","target":"外部地址A"}}]}`,
		"trailing comma": `{"title":"探测","analysis":["第一段",],"suggestions":[{"title":"封禁","detail":"","action":{"kind":"block","target":"外部地址A"},},],}`,
		"extra fields":   `说明如下：{"title":"探测","confidence":0.9,"analysis":"第一段","suggestions":[{"title":"封禁","detail":"","priority":1,"action":{"kind":"block","target":"外部地址A","ttl":3600}}]} 以上。`,
	}
	for name, content := range cases {
		reply, err := parseChatReply(content)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if reply.Title != "探测" || !strings.Contains(reply.Analysis, "第一段") && !strings.Contains(reply.Analysis, "是我们做的") {
			t.Fatalf("%s: title or analysis lost: %+v", name, reply)
		}
		if len(reply.Suggestions) != 1 || reply.Suggestions[0].Action == nil || reply.Suggestions[0].Action.Target != "外部地址A" {
			t.Fatalf("%s: suggestion lost: %+v", name, reply.Suggestions)
		}
	}
	if reply, _ := parseChatReply(cases["raw newlines"]); !strings.Contains(reply.Analysis, "\n") {
		t.Fatal("paragraph breaks must survive the repair")
	}
	if reply, _ := parseChatReply(cases["bare quotes"]); !strings.Contains(reply.Analysis, `"是我们做的"`) {
		t.Fatal("quoted words must survive the repair", reply.Analysis)
	}
}

func TestParseChatReplyKeepsManualStepsAndReportsGarbage(t *testing.T) {
	reply, err := parseChatReply(`{"title":"t","analysis":"a","suggestions":[{"title":"改密码","detail":"passwd","action":null},{"title":"升级","detail":"apt","action":"无"}]}`)
	if err != nil || len(reply.Suggestions) != 2 || reply.Suggestions[0].Action != nil || reply.Suggestions[1].Action != nil {
		t.Fatal("manual steps carry no action", err, reply)
	}
	if _, err := parseChatReply("抱歉，我无法回答。"); err == nil {
		t.Fatal("prose without an object must fail")
	}
	if _, err := parseChatReply(`{"title":"t","analysis":{{]}`); err == nil || !strings.Contains(err.Error(), "malformed JSON") {
		t.Fatal("unrepairable output must say where it broke", err)
	}
}

func TestParseChatReplyKeepsCopyableCommands(t *testing.T) {
	reply, err := parseChatReply(`{"title":"修复","analysis":"a","suggestions":[{"title":"升级","detail":"d","commands":["$ sudo apt update","  sudo apt install --only-upgrade openssl  ",""],"action":null},{"title":"确认","detail":"d","commands":"openssl version
# dpkg -l openssl","action":null},{"title":"无命令","detail":"d","commands":[]}]}`)
	if err != nil || len(reply.Suggestions) != 3 {
		t.Fatal(err, reply)
	}
	if got := strings.Join(reply.Suggestions[0].Commands, "|"); got != "sudo apt update|sudo apt install --only-upgrade openssl" {
		t.Fatal("prompt marks and blank lines must be stripped", got)
	}
	if got := strings.Join(reply.Suggestions[1].Commands, "|"); got != "openssl version|dpkg -l openssl" {
		t.Fatal("a single string is split per line", got)
	}
	if len(reply.Suggestions[2].Commands) != 0 {
		t.Fatal("no commands")
	}
}

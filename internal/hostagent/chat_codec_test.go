package hostagent

import (
	"bytes"
	"compress/gzip"
	"donghuang/internal/storage"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

func TestChatGzipDualReadExactLogicalHistoryAndCRC(t *testing.T) {
	a, _ := newConfiguredAgent(t)
	a.chats = []Conversation{{ID: "synthetic-codec", Title: "retained", Updated: time.Now().UTC(), Aliases: map[string]string{"synthetic": "no private host"}, Messages: []ChatMessage{{ID: "message", Role: "assistant", Text: strings.Repeat("lossless <>& 中文 evidence ", 100)}}}}
	if err := a.persistChatsLocked(); err != nil {
		t.Fatal(err)
	}
	encoded, err := os.ReadFile(a.chatFile())
	if err != nil || !bytes.HasPrefix(encoded, []byte{0x1f, 0x8b}) {
		t.Fatal("chat not compressed", err)
	}
	plain, err := storage.ReadStateJSON(a.chatFile(), 16<<20)
	if err != nil {
		t.Fatal(err)
	}
	var expected []Conversation
	if err = json.Unmarshal(plain, &expected); err != nil {
		t.Fatal(err)
	}
	for _, source := range [][]byte{plain, encoded} {
		if err = os.WriteFile(a.chatFile(), source, 0600); err != nil {
			t.Fatal(err)
		}
		a.loadChats()
		if len(a.chats) != 1 || a.chats[0].Messages[0].Text != expected[0].Messages[0].Text {
			t.Fatal("dual read lost full text")
		}
	}
	bad := append([]byte(nil), encoded...)
	bad[len(bad)-8] ^= 1
	if err = os.WriteFile(a.chatFile(), bad, 0600); err != nil {
		t.Fatal(err)
	}
	a.loadChats()
	if a.inboxChatState() != "unavailable" {
		t.Fatal("CRC damage hidden")
	}
	if err = a.persistChatsLocked(); err == nil {
		t.Fatal("invalid history was overwritten")
	}
}

func TestChatLogicalByteLimitDoesNotDependOnCompressedSize(t *testing.T) {
	a, _ := newConfiguredAgent(t)
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	_, _ = z.Write([]byte(`[{"id":"oversized","messages":[{"text":"`))
	for i := 0; i < 17; i++ {
		_, _ = z.Write(bytes.Repeat([]byte("x"), 1<<20))
	}
	_, _ = z.Write([]byte(`"}]}]`))
	_ = z.Close()
	if err := os.WriteFile(a.chatFile(), b.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	a.loadChats()
	if a.inboxChatState() != "unavailable" {
		t.Fatal("compressed bomb bypassed 16 MiB logical admission")
	}
}

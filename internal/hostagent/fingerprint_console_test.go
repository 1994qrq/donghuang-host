package hostagent

import (
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"donghuang/hostweb"
)

// Real handlers and file reads with a deterministic model fixture. No kernel
// executor or real model credentials are involved.
func TestFingerprintConsoleFixture(t *testing.T) {
	name := os.Getenv("DONGHUANG_HASH_CONSOLE_FIXTURE")
	if name == "" {
		t.Skip("isolated browser acceptance only")
	}
	c, model := singleOutputChat(t)
	model.script = []string{`{"investigate":[{"tool":"file_info","path":"/binary"}]}`, `{"investigate":[{"tool":"file_info","path":"/binary"}]}`}
	model.reply = `{"title":"文件指纹验收","analysis":"已取得完整文件 SHA256。此处为模型替身验收，没有执行修复。"}`
	f, err := os.Create(filepath.Join(c.a.sensorRoot, "binary"))
	if err != nil {
		t.Fatal(err)
	}
	block := make([]byte, 1<<20)
	copy(block, []byte("\x7fELFsynthetic-browser-acceptance"))
	for range 64 {
		if _, err = f.Write(block); err != nil {
			t.Fatal(err)
		}
	}
	f.Close()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	b, _ := json.Marshal(map[string]any{"address": listener.Addr().String(), "token": c.token, "pid": os.Getpid()})
	if err = os.WriteFile(name, b, 0600); err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: hostHandler(c.a, c.token, listener.Addr().String(), hostweb.Assets, nil), ReadHeaderTimeout: time.Second}
	if err = srv.Serve(listener); err != nil && err != http.ErrServerClosed {
		t.Fatal(err)
	}
}

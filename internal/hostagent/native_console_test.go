package hostagent

import (
	"encoding/json"
	"io"
	"os"
	"testing"
)

// Native scanner snapshots are replayed only to check rendering. This helper
// never turns the browser fixture into a claimed live collection or execution.
func seedNativeConsoleReplay(t *testing.T, a *Agent) {
	t.Helper()
	read := func(path string, target any, limit int64) {
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		d := json.NewDecoder(io.LimitReader(f, limit+1))
		if err = d.Decode(target); err != nil {
			t.Fatal(err)
		}
		var extra any
		if err = d.Decode(&extra); err != io.EOF {
			t.Fatal("invalid snapshot trailer", err)
		}
	}
	if path := os.Getenv("DONGHUANG_CONSOLE_NATIVE_INVENTORY"); path != "" {
		read(path, &a.inventory, 8<<20)
		a.inventoryState = a.inventory.Status
		a.inventoryDetail = "原生采集快照的界面回放；保留原采集时间，不代表本次重新扫描"
	}
	if path := os.Getenv("DONGHUANG_CONSOLE_NATIVE_VULNERABILITIES"); path != "" {
		read(path, &a.vulnState, 48<<20)
	}
}

package diagnostic

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestBoundedDiagnosticsAndExpiration(t *testing.T) {
	d := t.TempDir()
	w, e := open(d, 1024, 4)
	if e != nil {
		t.Fatal(e)
	}
	for i := 0; i < 100; i++ {
		if _, e = w.Write([]byte(strings.Repeat("x", 400))); e != nil {
			t.Fatal(e)
		}
	}
	w.Close()
	entries, e := os.ReadDir(d)
	if e != nil {
		t.Fatal(e)
	}
	if len(entries) != 4 {
		t.Fatal(len(entries))
	}
	var size int64
	for _, p := range entries {
		st, _ := p.Info()
		size += st.Size()
	}
	if size > 4096 {
		t.Fatal(size)
	}
	old := time.Now().Add(-8 * 24 * time.Hour)
	os.Chtimes(filepath.Join(d, "agent.log.3"), old, old)
	w, e = open(d, 1024, 4)
	if e != nil {
		t.Fatal(e)
	}
	w.Close()
	if _, e = os.Stat(filepath.Join(d, "agent.log.3")); !os.IsNotExist(e) {
		t.Fatal("expired log retained", e)
	}
}

func TestDiagnosticsRejectSpecialFile(t *testing.T) {
	d := t.TempDir()
	os.Mkdir(filepath.Join(d, "agent.log"), 0700)
	if w, e := Open(d); e == nil {
		w.Close()
		t.Fatal("accepted directory as log")
	}
}

package inventory

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestNativeSSAndProcAgreeOnLocalListener(t *testing.T) {
	l, e := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.ParseIP("127.0.0.1")})
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	f, e := l.File()
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	s, e := os.Readlink("/proc/self/fd/" + strconv.FormatUint(uint64(f.Fd()), 10))
	if e != nil {
		t.Fatal(e)
	}
	inode := strings.TrimSuffix(strings.TrimPrefix(s, "socket:["), "]")
	a := []Asset{{ID: "private", Protocol: "tcp", Address: "127.0.0.1", Port: uint16(l.Addr().(*net.TCPAddr).Port), Inode: inode}}
	root, e := os.OpenRoot("/")
	if e != nil {
		t.Fatal(e)
	}
	defer root.Close()
	state := collectSocketEvidence(context.Background(), root, a)
	if state == "not_installed" {
		t.Skip("iproute2 ss not installed")
	}
	exe, _ := os.Executable()
	if state != "read" || a[0].Listener().Basis != "ss_proc_socket_exe" || a[0].Listener().Program != filepath.Base(exe) {
		t.Fatalf("ss=%s identity=%+v", state, a[0].Listener())
	}
}

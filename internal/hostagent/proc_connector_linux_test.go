//go:build linux

package hostagent

import (
	"context"
	"os/exec"
	"testing"
	"time"
)

// Needs CAP_NET_ADMIN and a kernel with process events; skipped elsewhere.
func TestConnectorSeesARealProcessStart(t *testing.T) {
	fd, err := openProcConnector()
	if err != nil {
		t.Skip("process connector unavailable:", err)
	}
	a := &Agent{kernelEvents: make(chan Event, 256)}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	go a.watchProcConnector(ctx, fd, "/")
	want, err := exec.LookPath("sleep")
	if err != nil {
		t.Skip(err)
	}
	command := exec.Command(want, "1")
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	defer command.Wait()
	for {
		select {
		case ev := <-a.kernelEvents:
			if ev.PID == command.Process.Pid && ev.Kind == "process_exec" {
				return
			}
		case <-ctx.Done():
			t.Fatal("the start of a real process was not reported")
		}
	}
}

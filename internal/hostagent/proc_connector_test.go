package hostagent

import (
	"encoding/binary"
	"strings"
	"testing"
	"time"
)

func connectorMessage(kind, ack, first, second uint32) []byte {
	b := make([]byte, connectorHeader+40)
	le := binary.LittleEndian
	le.PutUint32(b, uint32(len(b)))
	le.PutUint32(b[16:], 1)
	le.PutUint32(b[20:], 1)
	le.PutUint32(b[28:], ack)
	le.PutUint32(b[connectorHeader:], kind)
	le.PutUint32(b[connectorHeader+16:], first)
	le.PutUint32(b[connectorHeader+20:], second)
	return b
}

func TestConnectorMessagesAreReadOrRefused(t *testing.T) {
	// An exec from a thread is reported under its process.
	if got, ok := parseConnectorEvent(connectorMessage(connectorExec, 9, 4243, 4242)); !ok || got.Value != 4242 {
		t.Fatalf("exec = %+v %v", got, ok)
	}
	if got, ok := parseConnectorEvent(connectorMessage(connectorAck, 77, 1, 0)); !ok || got.Ack != 77 || got.Value != 1 {
		t.Fatalf("receipt = %+v %v", got, ok)
	}
	foreign := connectorMessage(connectorExec, 1, 2, 3)
	foreign[16] = 9
	oversized := connectorMessage(connectorExec, 1, 2, 3)
	binary.LittleEndian.PutUint32(oversized, 4000)
	for name, b := range map[string][]byte{
		"empty": nil, "truncated": connectorMessage(connectorExec, 1, 2, 3)[:connectorHeader+18],
		"exec without a thread group": connectorMessage(connectorExec, 1, 2, 3)[:connectorHeader+20],
		"another connector":           foreign, "longer than received": oversized,
		"fork": connectorMessage(1, 1, 2, 3),
	} {
		if len(b) >= 4 && name != "longer than received" {
			binary.LittleEndian.PutUint32(b, uint32(len(b)))
		}
		if got, ok := parseConnectorEvent(b); ok {
			t.Errorf("%s accepted as %+v", name, got)
		}
	}
}

func TestConnectorExecKeepsTheProgramAndSaysWhenItIsGone(t *testing.T) {
	at := time.Unix(1700000000, 0)
	kept := connectorExecEvent(7, "/usr/bin/id", at)
	gone := connectorExecEvent(7, "/tmp/x (deleted)", at)
	if kept.Kind != "process_exec" || kept.Path != "/usr/bin/id" || kept.PID != 7 || strings.Contains(kept.Detail, "已被删除") {
		t.Fatalf("kept = %+v", kept)
	}
	if gone.Path != "/tmp/x" || !strings.Contains(gone.Detail, "已被删除") {
		t.Fatalf("gone = %+v", gone)
	}
}

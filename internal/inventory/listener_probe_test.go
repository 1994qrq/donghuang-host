package inventory

import (
	"context"
	"io"
	"net"
	"testing"
	"time"
)

func TestLocalProtocolHandshake(t *testing.T) {
	for _, tc := range []struct {
		name     string
		response []byte
		banner   bool
		want     string
	}{
		{"rdp", []byte{3, 0, 0, 19, 14, 0xd0, 0, 0, 0, 0, 0, 2, 0, 8, 0, 2, 0, 0, 0}, false, "RDP"},
		{"rdp-failure", []byte{3, 0, 0, 19, 14, 0xd0, 0, 0, 0, 0, 0, 3, 0, 8, 0, 5, 0, 0, 0}, false, "RDP"},
		{"malformed", []byte{3, 0, 0, 19, 14, 0xd0, 0, 0, 0, 0, 0, 2, 0, 7, 0, 2, 0, 0, 0}, false, ""},
		{"ssh", []byte("SSH-2.0-OpenSSH_9.0\r\n"), true, "SSH"},
		{"vnc", []byte("RFB 003.008\n"), true, "VNC"},
		{"http", []byte("HTTP/1.1 400 Bad Request\r\n"), true, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			done := make(chan struct{})
			go func() {
				defer close(done)
				c, e := l.Accept()
				if e != nil {
					return
				}
				defer c.Close()
				c.SetDeadline(time.Now().Add(2 * time.Second))
				if !tc.banner {
					b := make([]byte, 19)
					if _, e = io.ReadFull(c, b); e != nil {
						return
					}
				}
				for _, b := range tc.response {
					c.Write([]byte{b})
				}
			}()
			got := probeListener(context.Background(), l.Addr().String())
			<-done
			if got.Application != tc.want {
				t.Fatalf("got %+v, want %q", got, tc.want)
			}
		})
	}
}

func TestProbeOnlyObservedLocalRelay(t *testing.T) {
	a := Asset{Namespace: "host", Protocol: "tcp", Address: "0.0.0.0", Port: 15648, ListenerEvidence: &ListenerIdentity{Program: "frps", Application: "unverified"}}
	if addr, ok := probeTarget(a); !ok || addr != "127.0.0.1:15648" {
		t.Fatal(addr, ok)
	}
	a.Address = "198.51.100.9"
	if _, ok := probeTarget(a); ok {
		t.Fatal("external target accepted")
	}
	a.Address = "127.0.0.1"
	a.ListenerEvidence.Application = "FRP control"
	if _, ok := probeTarget(a); ok {
		t.Fatal("control listener probed")
	}
	a.ListenerEvidence.Application = "unverified"
	a.Namespace = "container"
	if _, ok := probeTarget(a); ok {
		t.Fatal("container socket sent to host namespace")
	}
}

func TestProtocolCacheAndDisabledProbes(t *testing.T) {
	c := &Collector{}
	l, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	port := uint16(l.Addr().(*net.TCPAddr).Port)
	asset := Asset{ID: "socket", Inode: "1", Namespace: "host", Protocol: "tcp", Address: "127.0.0.1", Port: port, ListenerEvidence: &ListenerIdentity{Program: "frps", Application: "unverified"}}
	s := Snapshot{Assets: []Asset{asset}}
	c.ProbeListeners(context.Background(), &s, true)
	if s.Assets[0].Listener().Application != "unverified" {
		t.Fatal("disabled probe changed evidence")
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := l.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		conn.Write([]byte("SSH-2.0-TestFixture\r\n"))
	}()
	c.ProbeListeners(context.Background(), &s, false)
	<-done
	l.Close()
	if got := s.Assets[0].Listener(); got.Application != "SSH" || got.ApplicationObservedAt.IsZero() {
		t.Fatal(got)
	}
	original := s.Assets[0].Listener().ApplicationObservedAt
	s.Assets = []Asset{asset}
	c.ProbeListeners(context.Background(), &s, false)
	if got := s.Assets[0].Listener(); got.Application != "SSH" || !got.ApplicationObservedAt.Equal(original) {
		t.Fatal("cached evidence refreshed or reconnected", got)
	}
}

func TestProtocolRefreshDoesNotSpendAnotherAIRequest(t *testing.T) {
	id := ListenerIdentity{Program: "frps", Application: "RDP", ApplicationBasis: "local_protocol_handshake", ApplicationObservedAt: time.Now()}
	a := Asset{ID: "a", ListenerEvidence: &id}
	before := EvidenceHash(a)
	id.ApplicationObservedAt = id.ApplicationObservedAt.Add(10 * time.Minute)
	if EvidenceHash(a) != before {
		t.Fatal("unchanged protocol timestamp invalidates AI profile")
	}
	id.Application = "SSH"
	if EvidenceHash(a) == before {
		t.Fatal("real protocol change ignored")
	}
}

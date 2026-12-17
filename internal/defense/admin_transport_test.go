package defense

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"donghuang/web"
)

func TestAdminRejectionSurvivesDelayedRequestBody(t *testing.T) {
	e, _ := testEngine(t, nil)
	server := httptest.NewUnstartedServer(nil)
	address := server.Listener.Addr().String()
	server.Config.Handler = AdminWithRoles(e, "admin-token", "viewer-token", "", address, "127.0.0.1:7778", web.Assets, false)
	server.Start()
	t.Cleanup(server.Close)
	for i := 0; i < 20; i++ {
		conn, err := net.DialTimeout("tcp", address, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		_, err = fmt.Fprintf(conn, "POST /api/deployment/check HTTP/1.1\r\nHost: %s\r\nAuthorization: Bearer viewer-token\r\nContent-Length: 2\r\nConnection: close\r\n\r\n", address)
		if err == nil {
			// Make the complete body unavailable when the authorization check rejects.
			time.Sleep(10 * time.Millisecond)
			_, err = io.WriteString(conn, "{}")
		}
		if err != nil {
			conn.Close()
			t.Fatalf("rejection reset the client upload: %v", err)
		}
		response, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			conn.Close()
			t.Fatalf("client could not receive rejection: %v", err)
		}
		body, err := io.ReadAll(response.Body)
		response.Body.Close()
		conn.Close()
		if err != nil || response.StatusCode != 403 || !strings.Contains(string(body), "只读权限") {
			t.Fatalf("lost rejection response: %d %q %v", response.StatusCode, body, err)
		}
	}
}

func TestAdminRejectionDoesNotWaitIndefinitelyForBody(t *testing.T) {
	e, _ := testEngine(t, nil)
	server := httptest.NewUnstartedServer(nil)
	address := server.Listener.Addr().String()
	server.Config.Handler = AdminWithRoles(e, "admin-token", "viewer-token", "", address, "127.0.0.1:7778", web.Assets, false)
	server.Start()
	t.Cleanup(server.Close)
	conn, err := net.DialTimeout("tcp", address, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := fmt.Fprintf(conn, "POST /api/deployment/check HTTP/1.1\r\nHost: %s\r\nAuthorization: Bearer viewer-token\r\nContent-Length: 2\r\nConnection: close\r\n\r\n", address); err != nil {
		t.Fatal(err)
	}
	response, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("slow upload prevented bounded rejection: %v", err)
	}
	defer response.Body.Close()
	if response.StatusCode != 403 {
		t.Fatalf("slow upload changed authorization result: %d", response.StatusCode)
	}
}

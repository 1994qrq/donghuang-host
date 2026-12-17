package inventory

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sort"
	"strings"
	"time"
)

// These probes never authenticate, fetch a URL, execute a discovered program,
// or connect to an event's source. Targets come only from host socket inventory.
// RDP: MS-RDPBCGR 2.2.1.1/2 (X.224 connection + security negotiation).
var rdpNegotiation = []byte{3, 0, 0, 19, 14, 0xe0, 0, 0, 0, 0, 0, 1, 0, 8, 0, 3, 0, 0, 0}

type protocolObservation struct {
	Application, State string
	At                 time.Time
}

func listenerProbeKey(a Asset) string {
	k := a.ID + "|" + a.Inode
	for _, p := range a.Processes {
		k += fmt.Sprintf("|%d:%s:%s", p.PID, p.StartTicks, p.Executable)
	}
	return k
}

func probeTarget(a Asset) (string, bool) {
	if a.Namespace != "host" || a.Protocol != "tcp" || a.Port == 0 {
		return "", false
	}
	id := a.Listener()
	// A declared FRP control/dashboard/vhost listener is not a TCP relay.
	if id.Application != "" && id.Application != "unverified" {
		return "", false
	}
	switch id.Program {
	case "frps", "frpc", "haproxy", "socat", "docker-proxy", "xrdp", "x11vnc", "xvnc":
	default:
		return "", false
	}
	ip, err := netip.ParseAddr(a.Address)
	if err != nil || ip.Zone() != "" || ip.IsMulticast() {
		return "", false
	}
	if ip.IsUnspecified() {
		if ip.Is4() {
			ip = netip.MustParseAddr("127.0.0.1")
		} else {
			ip = netip.IPv6Loopback()
		}
	}
	if !ip.IsLoopback() {
		local := false
		addrs, e := net.InterfaceAddrs()
		if e != nil {
			return "", false
		}
		for _, addr := range addrs {
			p, e := netip.ParsePrefix(addr.String())
			if e == nil && p.Addr().Unmap() == ip.Unmap() {
				local = true
				break
			}
		}
		if !local {
			return "", false
		}
	}
	return net.JoinHostPort(ip.String(), fmt.Sprint(a.Port)), true
}

// ProbeListeners serializes with inventory. At most eight connections / six
// seconds per collection, one per target; results expire after ten minutes.
// Negative results also cool down. No per-alert retries or port-number guesses.
func (c *Collector) ProbeListeners(ctx context.Context, s *Snapshot, disabled bool) {
	if disabled {
		return
	}
	c.once.Do(func() { c.slot = make(chan struct{}, 1) })
	select {
	case c.slot <- struct{}{}:
	case <-ctx.Done():
		return
	}
	defer func() { <-c.slot }()
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	if c.protocols == nil {
		c.protocols = map[string]protocolObservation{}
	}
	now := time.Now()
	indices := []int{}
	for i, a := range s.Assets {
		if _, ok := probeTarget(a); ok {
			indices = append(indices, i)
		}
	}
	sort.SliceStable(indices, func(i, j int) bool {
		return c.protocols[listenerProbeKey(s.Assets[indices[i]])].At.Before(c.protocols[listenerProbeKey(s.Assets[indices[j]])].At)
	})
	attempts := 0
	for _, i := range indices {
		a := &s.Assets[i]
		key := listenerProbeKey(*a)
		result, cached := c.protocols[key]
		if !cached || now.Sub(result.At) >= 10*time.Minute {
			if attempts >= 8 || ctx.Err() != nil {
				continue
			}
			target, ok := probeTarget(*a)
			if !ok {
				continue
			}
			attempts++
			result = probeListener(ctx, target)
			if len(c.protocols) >= 256 {
				oldest := ""
				var at time.Time
				for k, v := range c.protocols {
					if oldest == "" || v.At.Before(at) {
						oldest, at = k, v.At
					}
				}
				delete(c.protocols, oldest)
			}
			c.protocols[key] = result
		}
		id := a.Listener()
		id.ProbeState = result.State
		id.ApplicationObservedAt = result.At
		if result.Application != "" {
			id.Application = result.Application
			id.ApplicationBasis = "local_protocol_handshake"
		}
		a.ListenerEvidence = &id
	}
}

func probeListener(ctx context.Context, target string) protocolObservation {
	result := protocolObservation{State: "no_protocol_response", At: time.Now().UTC()}
	ctx, cancel := context.WithTimeout(ctx, 750*time.Millisecond)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", target)
	if err != nil {
		result.State = "connect_failed"
		return result
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	_ = conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	reader := bufio.NewReaderSize(conn, 512)
	first, err := reader.Peek(1)
	if err == nil && len(first) > 0 {
		_ = conn.SetReadDeadline(deadline)
		b := make([]byte, 12)
		n, _ := io.ReadFull(reader, b)
		text := string(b[:n])
		if strings.HasPrefix(text, "SSH-2.0-") || strings.HasPrefix(text, "SSH-1.99-") {
			result.Application = "SSH"
		}
		if len(text) >= 12 && strings.HasPrefix(text, "RFB 003.") && text[11] == '\n' {
			result.Application = "VNC"
		}
		// MySQL server greeting: packet sequence 0 followed by protocol version 10.
		packetLength := int(b[0]) | int(b[1])<<8 | int(b[2])<<16
		if n >= 6 && b[3] == 0 && b[4] == 10 && packetLength >= 20 && packetLength <= 65536 {
			result.Application = "MySQL"
		}
		if result.Application != "" {
			result.State = "verified"
		}
		return result
	}
	if ctx.Err() != nil {
		return result
	}
	_ = conn.SetDeadline(deadline)
	if _, err = conn.Write(rdpNegotiation); err != nil {
		return result
	}
	// The buffered reader retains a timeout. Read directly after the empty banner
	// wait; Peek did not consume any bytes when it timed out.
	header := make([]byte, 4)
	if _, err = io.ReadFull(conn, header); err != nil || header[0] != 3 || header[1] != 0 {
		return result
	}
	n := int(binary.BigEndian.Uint16(header[2:]))
	if n != 19 {
		return result
	}
	b := make([]byte, 15)
	if _, err = io.ReadFull(conn, b); err != nil {
		return result
	}
	if b[0] != 14 || b[1] != 0xd0 || b[6] != 0 || binary.LittleEndian.Uint16(b[9:11]) != 8 {
		return result
	}
	value := binary.LittleEndian.Uint32(b[11:15])
	if b[7] == 2 && (value == 0 || value == 1 || value == 2 || value == 8) || b[7] == 3 && value >= 1 && value <= 6 {
		result.Application, result.State = "RDP", "verified"
	}
	return result
}

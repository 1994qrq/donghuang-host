package inventory

import (
	"bytes"
	"encoding/json"
	"io"
	"math"
	"net"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

// An existing Zeek sensor can identify the application inside an frp relay.
// Consume its observations, never install a packet tap or initiate a connection.
type zeekFlow struct {
	TS        float64 `json:"ts"`
	Addr      string  `json:"id.resp_h"`
	Port      uint16  `json:"id.resp_p"`
	Transport string  `json:"proto"`
	Service   string  `json:"service"`
	Local     bool    `json:"local_resp"`
}

var zeekServices = map[string]string{"http": "HTTP", "ssl": "TLS", "tls": "TLS", "ssh": "SSH", "dns": "DNS", "ftp": "FTP", "smtp": "SMTP", "mysql": "MySQL", "postgresql": "PostgreSQL", "rdp": "RDP", "smb": "SMB", "ntp": "NTP", "quic": "QUIC", "imap": "IMAP", "pop3": "POP3", "mqtt": "MQTT", "kerberos": "Kerberos", "dhcp": "DHCP"}

func zeekFields(head []byte) map[string]int {
	for row := range bytes.SplitSeq(head, []byte{'\n'}) {
		f := strings.Split(strings.TrimSuffix(string(row), "\r"), "\t")
		if len(f) > 1 && f[0] == "#fields" {
			m := map[string]int{}
			for i, k := range f[1:] {
				m[k] = i
			}
			return m
		}
	}
	return nil
}
func readZeekFlow(row []byte, fields map[string]int) (v zeekFlow, ok bool) {
	if len(row) == 0 || len(row) > 8192 || row[0] == '#' {
		return
	}
	if row[0] == '{' {
		err := json.Unmarshal(row, &v)
		return v, err == nil
	}
	f := strings.Split(strings.TrimSuffix(string(row), "\r"), "\t")
	val := func(k string) string {
		i, ok := fields[k]
		if !ok || i >= len(f) {
			return ""
		}
		return f[i]
	}
	p, err := strconv.ParseUint(val("id.resp_p"), 10, 16)
	if err != nil {
		return
	}
	ts, err := strconv.ParseFloat(val("ts"), 64)
	if err != nil || math.IsNaN(ts) || math.IsInf(ts, 0) {
		return
	}
	return zeekFlow{ts, val("id.resp_h"), uint16(p), val("proto"), val("service"), val("local_resp") == "T"}, true
}
func applyZeekRows(assets []Asset, own map[netip.Addr]bool, head, tail []byte, now time.Time) {
	fields := zeekFields(head)
	type socket struct {
		port  uint16
		proto string
	}
	byPort := map[socket][]int{}
	for i, a := range assets {
		if a.Port != 0 {
			key := socket{a.Port, a.Protocol}
			byPort[key] = append(byPort[key], i)
		}
	}
	hits := map[int]map[string]bool{}
	for row := range bytes.SplitSeq(tail, []byte{'\n'}) {
		v, ok := readZeekFlow(row, fields)
		if !ok || !v.Local || v.TS < float64(now.Add(-5*time.Minute).Unix()) || v.TS > float64(now.Unix()+1) {
			continue
		}
		ip, err := netip.ParseAddr(v.Addr)
		if err != nil || !own[ip.Unmap()] {
			continue
		}
		idx := -1
		for _, i := range byPort[socket{v.Port, v.Transport}] {
			a := assets[i]
			addr, e := netip.ParseAddr(a.Address)
			if e != nil || !(addr.Unmap() == ip.Unmap() || addr.IsUnspecified() && addr.Is4() == ip.Is4()) {
				continue
			}
			if idx != -1 {
				idx = -1
				break
			}
			idx = i
		}
		if idx < 0 {
			continue
		}
		for p := range strings.SplitSeq(v.Service, ",") {
			if s := zeekServices[p]; s != "" {
				if hits[idx] == nil {
					hits[idx] = map[string]bool{}
				}
				hits[idx][s] = true
			}
		}
	}
	for idx, protocols := range hits {
		labels := []string{}
		for s := range protocols {
			labels = append(labels, s)
		}
		sort.Strings(labels)
		id := assets[idx].Listener()
		id.Application = strings.Join(labels, " / ")
		id.ApplicationBasis = "zeek_local_flow"
		assets[idx].ListenerEvidence = &id
	}
}
func collectPassiveServices(root *os.Root, assets []Asset, now time.Time) string {
	for _, name := range []string{"opt/zeek/logs/current/conn.log", "var/log/zeek/current/conn.log", "var/log/zeek/conn.log"} {
		f, err := root.OpenFile(name, inventoryReadFlags, 0)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return "unreadable"
		}
		defer f.Close()
		st, err := f.Stat()
		if err != nil || !st.Mode().IsRegular() {
			return "unreadable"
		}
		if now.Sub(st.ModTime()) > 5*time.Minute {
			return "stale"
		}
		end := st.Size()
		head, err := io.ReadAll(io.NewSectionReader(f, 0, min(end, 8<<10)))
		if err != nil {
			return "unreadable"
		}
		off := max(int64(0), end-(128<<10))
		tail, err := io.ReadAll(io.NewSectionReader(f, off, end-off))
		if err != nil {
			return "unreadable"
		}
		if off > 0 {
			_, tail, _ = bytes.Cut(tail, []byte{'\n'})
		}
		if i := bytes.LastIndexByte(tail, '\n'); i >= 0 {
			tail = tail[:i]
		} else {
			return "no_complete_rows"
		}
		addrs, err := net.InterfaceAddrs()
		if err != nil {
			return "unreadable"
		}
		own := map[netip.Addr]bool{}
		for _, a := range addrs {
			if p, e := netip.ParsePrefix(a.String()); e == nil {
				own[p.Addr().Unmap()] = true
			}
		}
		applyZeekRows(assets, own, head, tail, now)
		return "sampled"
	}
	return "not_present"
}
